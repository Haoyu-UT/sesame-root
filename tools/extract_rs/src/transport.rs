//! The canonical native transport document for a generated profile.
//!
//! The extractor builds the v4 profile `document::Node`; the native probe and
//! run paths read the resolved transport JSON that Kotlin's `profile-core`
//! renders today (`ProfileMerger.resolveMerged` + `ProfileTransport.render` +
//! `ProfileDocument.renderJson`). This module is the Rust half of that contract:
//! resolve the generated document (devices reduction, execution tuning and
//! route presets, `mode`/`safe_mode`) and write it in the exact canonical JSON
//! format, so `--probe-stride` can be fed without Kotlin.

use crate::document::{self, Node};
use crate::error::{ExtractError, Result};

/// Kotlin `ProfileDocument.MAX_EXACT`: integers above this magnitude are
/// emitted as `"0x..."` strings.
const MAX_EXACT: i64 = 1 << 53;

/// The common execution tuning (`app/src/main/assets/kernel_profiles/
/// execution-tuning.conf`). Kept as typed constants; a unit test reads the
/// asset and fails when the two drift.
struct Tuning {
    heap: &'static [(&'static str, i64)],
    race: &'static [(&'static str, i64)],
    stages: &'static [(&'static str, i64)],
    handoff: &'static [(&'static str, i64)],
}

const COMMON_TUNING: Tuning = Tuning {
    heap: &[
        ("prepare_max_attempts", 4),
        ("prepare_timeout_ms", 240000),
        ("kernelsnitch_timeout_ms", 60000),
    ],
    race: &[
        ("route_wait_ms", 1000),
        ("route_done_timeout_ms", 300000),
        ("setup_settle_us", 50000),
        ("state_poll_interval_us", 1000),
    ],
    stages: &[
        ("w1_attempts", 15),
        ("w1_settle_us", 100000),
        ("w1_scratch_repair_attempts", 3),
        ("w2_attempts", 15),
        ("w2_settle_us", 100000),
        ("w3_chain_rounds", 3),
        ("w3_attempts", 6),
        ("w3_settle_us", 50000),
    ],
    handoff: &[
        ("pre_dispatch_settle_ms", 2000),
        ("module_poll_attempts", 30),
        ("module_poll_interval_ms", 100),
        ("enforce_poll_attempts", 200),
        ("enforce_poll_interval_ms", 100),
    ],
};

/// The per-device execution defaults (`device_defaults.conf`).
struct DeviceDefaults {
    device: &'static str,
    race: &'static [(&'static str, i64)],
    routes: &'static [(&'static str, &'static [(&'static str, i64)])],
}

const DEVICE_DEFAULTS: &[DeviceDefaults] = &[DeviceDefaults {
    device: "diting",
    race: &[("route_wait_ms", 30), ("setup_settle_us", 10000)],
    routes: &[("select_stack", &[("enter_delay_us", 5000)])],
}];

/// Route presets (`execution-<route>.conf`); `multicast_waiter` has no asset
/// and therefore no preset.
const ROUTE_PRESETS: &[(&str, &[(&str, i64)])] = &[
    (
        "select_stack",
        &[
            ("enter_delay_us", 50000),
            ("timeout_us", 200000),
            ("consumer_max_calls", 1),
            ("consumer_burst_calls", 1),
        ],
    ),
    (
        "tcp_zerocopy",
        &[
            ("attempts", 2000),
            ("arm_sequence", 16),
            ("post_receive_hold_iterations", 20000),
        ],
    ),
    (
        "sigreturn",
        &[("consumer_max_calls", 1), ("consumer_burst_calls", 1)],
    ),
];

fn object(entries: Vec<(&str, Node)>) -> Node {
    Node::Obj(
        entries
            .into_iter()
            .map(|(key, value)| (key.to_string(), value))
            .collect(),
    )
}

fn int_entries(entries: &[(&str, i64)]) -> Node {
    Node::Obj(
        entries
            .iter()
            .map(|(key, value)| ((*key).to_string(), Node::Int(*value)))
            .collect(),
    )
}

fn member<'a>(node: &'a Node, key: &str) -> Option<&'a Node> {
    match node {
        Node::Obj(entries) => entries
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value),
        _ => None,
    }
}

fn member_mut<'a>(node: &'a mut Node, key: &str) -> Option<&'a mut Node> {
    match node {
        Node::Obj(entries) => entries
            .iter_mut()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value),
        _ => None,
    }
}

fn set_member(node: &mut Node, key: &str, value: Node) {
    if let Node::Obj(entries) = node {
        match entries.iter_mut().find(|(name, _)| name == key) {
            Some((_, slot)) => *slot = value,
            None => entries.push((key.to_string(), value)),
        }
    }
}

fn as_int(node: Option<&Node>) -> i64 {
    match node {
        Some(Node::Int(value)) => *value,
        _ => 0,
    }
}

fn tuning_node() -> Node {
    object(vec![(
        "heap",
        int_entries(COMMON_TUNING.heap),
    ), (
        "race",
        int_entries(COMMON_TUNING.race),
    ), (
        "stages",
        int_entries(COMMON_TUNING.stages),
    ), (
        "handoff",
        int_entries(COMMON_TUNING.handoff),
    )])
}

fn device_preset_node(defaults: &DeviceDefaults) -> Node {
    let mut entries = vec![("race".to_string(), int_entries(defaults.race))];
    if !defaults.routes.is_empty() {
        let routes = defaults
            .routes
            .iter()
            .map(|(route, values)| ((*route).to_string(), int_entries(values)))
            .collect();
        entries.push(("routes".to_string(), Node::Obj(routes)));
    }
    Node::Obj(entries)
}

/// The merged execution tuning for [device]: common tuning plus the matching
/// device preset (`execution-tuning.conf` merged with `device_defaults.conf`).
pub fn execution_tuning(device: Option<&str>) -> Node {
    let devices: Vec<String> = device
        .map(|name| vec![name.to_string()])
        .unwrap_or_default();
    execution_tuning_for(&devices)
}

/// The merged execution tuning for the device identity candidates, in order
/// (the app's `readDeviceExecutionDefaults`): the first candidate matching a
/// `device_defaults` entry wins.
pub fn execution_tuning_for(devices: &[String]) -> Node {
    let mut tuning = tuning_node();
    for candidate in devices {
        let name = candidate.trim();
        if name.is_empty() {
            continue;
        }
        if let Some(defaults) = DEVICE_DEFAULTS
            .iter()
            .find(|entry| entry.device.eq_ignore_ascii_case(name))
        {
            document::merge(&mut tuning, &device_preset_node(defaults));
            break;
        }
    }
    tuning
}

fn ensure_object(node: &mut Node) -> &mut Vec<(String, Node)> {
    if !matches!(node, Node::Obj(_)) {
        *node = Node::Obj(Vec::new());
    }
    match node {
        Node::Obj(entries) => entries,
        _ => unreachable!(),
    }
}

/// Fill `execution.routes.<route>` from the route presets, preserving values
/// the document already set (the preset fills missing/null keys only).
fn fill_route_presets(execution: &mut Node) {
    let entries = ensure_object(execution);
    let routes_index = match entries.iter().position(|(name, _)| name == "routes") {
        Some(index) => index,
        None => {
            entries.push(("routes".to_string(), Node::Obj(Vec::new())));
            entries.len() - 1
        }
    };
    let routes = ensure_object(&mut entries[routes_index].1);
    for (route, defaults) in ROUTE_PRESETS {
        let preset = int_entries(defaults);
        match routes.iter_mut().find(|(name, _)| name == route) {
            Some((_, existing)) if matches!(existing, Node::Obj(_)) => {
                let existing_entries = ensure_object(existing);
                if let Node::Obj(preset_entries) = &preset {
                    for (key, value) in preset_entries {
                        match existing_entries.iter_mut().find(|(name, _)| name == key) {
                            Some((_, slot)) if matches!(slot, Node::Null) => {
                                *slot = value.clone();
                            }
                            Some(_) => {}
                            None => existing_entries.push((key.clone(), value.clone())),
                        }
                    }
                }
            }
            Some((_, slot)) => *slot = preset,
            None => routes.push(((*route).to_string(), preset)),
        }
    }
}

/// The native's normalized `ghostlock.execution` shape
/// (`ProfileTransport.execution`): every key present; missing values are 0.
fn normalize_execution(execution: &Node, syscall: Option<&str>) -> Node {
    let routes = member(execution, "routes");
    let route = |name: &str| -> Option<&Node> {
        let candidate = routes.and_then(|routes| member(routes, name))?;
        matches!(candidate, Node::Obj(_)).then_some(candidate)
    };
    let selected = syscall.and_then(route);
    let select = route("select_stack");
    let tcp = route("tcp_zerocopy");
    let long = |map: Option<&Node>, key: &str| as_int(map.and_then(|map| member(map, key)));
    let consumer = |key: &str| -> i64 {
        for source in [selected, select] {
            let value = long(source, key);
            if value != 0 {
                return value;
            }
        }
        0
    };
    let heap = member(execution, "heap");
    let race = member(execution, "race");
    let stages = member(execution, "stages");
    let handoff = member(execution, "handoff");
    object(vec![
        (
            "recommended_cpus",
            object(vec![
                ("main", Node::Int(0)),
                ("consumer", Node::Int(1)),
            ]),
        ),
        (
            "heap",
            object(vec![
                (
                    "prepare_max_attempts",
                    Node::Int(long(heap, "prepare_max_attempts")),
                ),
                (
                    "prepare_timeout_ms",
                    Node::Int(long(heap, "prepare_timeout_ms")),
                ),
                (
                    "kernelsnitch_timeout_ms",
                    Node::Int(long(heap, "kernelsnitch_timeout_ms")),
                ),
            ]),
        ),
        (
            "race",
            object(vec![
                ("route_wait_ms", Node::Int(long(race, "route_wait_ms"))),
                (
                    "route_done_timeout_ms",
                    Node::Int(long(race, "route_done_timeout_ms")),
                ),
                (
                    "setup_settle_us",
                    Node::Int(long(race, "setup_settle_us")),
                ),
                (
                    "state_poll_interval_us",
                    Node::Int(long(race, "state_poll_interval_us")),
                ),
            ]),
        ),
        (
            "stages",
            object(vec![
                ("w1_attempts", Node::Int(long(stages, "w1_attempts"))),
                ("w1_settle_us", Node::Int(long(stages, "w1_settle_us"))),
                (
                    "w1_scratch_repair_attempts",
                    Node::Int(long(stages, "w1_scratch_repair_attempts")),
                ),
                ("w2_attempts", Node::Int(long(stages, "w2_attempts"))),
                ("w2_settle_us", Node::Int(long(stages, "w2_settle_us"))),
                (
                    "w3_chain_rounds",
                    Node::Int(long(stages, "w3_chain_rounds")),
                ),
                ("w3_attempts", Node::Int(long(stages, "w3_attempts"))),
                ("w3_settle_us", Node::Int(long(stages, "w3_settle_us"))),
            ]),
        ),
        (
            "handoff",
            object(vec![
                (
                    "pre_dispatch_settle_ms",
                    Node::Int(long(handoff, "pre_dispatch_settle_ms")),
                ),
                (
                    "module_poll_attempts",
                    Node::Int(long(handoff, "module_poll_attempts")),
                ),
                (
                    "module_poll_interval_ms",
                    Node::Int(long(handoff, "module_poll_interval_ms")),
                ),
                (
                    "enforce_poll_attempts",
                    Node::Int(long(handoff, "enforce_poll_attempts")),
                ),
                (
                    "enforce_poll_interval_ms",
                    Node::Int(long(handoff, "enforce_poll_interval_ms")),
                ),
            ]),
        ),
        (
            "consumer",
            object(vec![
                (
                    "max_calls",
                    Node::Int(consumer("consumer_max_calls")),
                ),
                (
                    "burst_calls",
                    Node::Int(consumer("consumer_burst_calls")),
                ),
            ]),
        ),
        (
            "routes",
            object(vec![
                (
                    "select_stack",
                    object(vec![
                        (
                            "enter_delay_us",
                            Node::Int(long(select, "enter_delay_us")),
                        ),
                        ("timeout_us", Node::Int(long(select, "timeout_us"))),
                    ]),
                ),
                (
                    "tcp_zerocopy",
                    object(vec![
                        ("attempts", Node::Int(long(tcp, "attempts"))),
                        (
                            "arm_sequence",
                            Node::Int(long(tcp, "arm_sequence")),
                        ),
                        (
                            "post_receive_hold_iterations",
                            Node::Int(long(tcp, "post_receive_hold_iterations")),
                        ),
                    ]),
                ),
            ]),
        ),
    ])
}

/// Reduce `devices` to the running device's entry, mirroring
/// `PerDevicePhys.resolveFor`: a null/absent map is the native default, an
/// empty object is left alone, and a map that does not name one of the
/// [devices] candidates is a refusal. Returns the matched entry key (None when
/// the document carries no device map).
pub fn reduce_devices(document: &mut Node, devices: &[String]) -> Result<Option<String>> {
    let Some(devices_node) = member(document, "devices") else {
        return Ok(None);
    };
    match devices_node {
        Node::Null => return Ok(None),
        Node::Obj(entries) if entries.is_empty() => return Ok(None),
        Node::Obj(_) => {}
        _ => return Err(ExtractError::new("devices: not an object")),
    }
    let candidates: Vec<String> = {
        let mut seen: Vec<String> = Vec::new();
        for candidate in devices {
            let trimmed = candidate.trim();
            if trimmed.is_empty() || seen.iter().any(|entry| entry.eq_ignore_ascii_case(trimmed)) {
                continue;
            }
            seen.push(trimmed.to_string());
        }
        seen
    };
    let entries = match member(document, "devices") {
        Some(Node::Obj(entries)) => entries,
        _ => unreachable!("checked above"),
    };
    let matched = candidates.iter().find_map(|candidate| {
        entries
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(candidate))
            .map(|(key, entry)| (key.clone(), entry.clone()))
    });
    let Some((key, entry)) = matched else {
        let label = if candidates.is_empty() {
            "this device".to_string()
        } else {
            candidates.join("/")
        };
        return Err(ExtractError::new(format!(
            "the profile's devices map does not name {label}"
        )));
    };
    let reduced = Node::Obj(vec![(key.clone(), entry)]);
    set_member(document, "devices", reduced);
    Ok(Some(key))
}

/// Reduce with a single optional device identity (the probe path).
fn reduce_devices_one(document: &mut Node, device: Option<&str>) -> Result<()> {
    let devices: Vec<String> = device
        .map(|name| vec![name.to_string()])
        .unwrap_or_default();
    reduce_devices(document, &devices).map(|_| ())
}

/// Fill `ghostlock.execution` from the bundled tuning + device defaults + route
/// presets, the document's own non-null values winning (mirrors
/// `ProfileMerger.fillExecutionDefaults`). No-op when `ghostlock` is not an
/// object.
pub fn fill_execution(document: &mut Node, devices: &[String]) -> Result<()> {
    let ghostlock = member_mut(document, "ghostlock");
    let Some(Node::Obj(_)) = ghostlock.as_deref() else {
        return Ok(());
    };
    let ghostlock = ghostlock.expect("checked above");
    let mut execution = execution_tuning_for(devices);
    if let Some(document_execution) = member(ghostlock, "execution") {
        if matches!(document_execution, Node::Obj(_)) {
            document::merge(&mut execution, &document_execution.clone());
        }
    }
    fill_route_presets(&mut execution);
    set_member(ghostlock, "execution", execution);
    Ok(())
}

/// Resolve a generated v4 profile document into the native transport tree
/// (`ProfileTransport.render(merged, route = routeNameOf(merged))`).
pub fn transport_node(document: &Node, device: Option<&str>) -> Result<Node> {
    let Node::Obj(_) = document else {
        return Err(ExtractError::new("profile document is not an object"));
    };
    match member(document, "schema_version") {
        Some(Node::Int(4)) => {}
        other => {
            return Err(ExtractError::new(format!(
                "unsupported profile schema {}; this build reads schema 4",
                match other {
                    Some(Node::Int(value)) => value.to_string(),
                    _ => "absent".to_string(),
                }
            )));
        }
    }
    let mut resolved = document.clone();
    reduce_devices_one(&mut resolved, device)?;
    if matches!(
        member(&resolved, "kernel").and_then(|kernel| member(kernel, "kdp")),
        Some(Node::Bool(true))
    ) {
        set_member(&mut resolved, "timer", Node::Null);
    }
    let ghostlock = member_mut(&mut resolved, "ghostlock");
    let Some(Node::Obj(_)) = ghostlock.as_deref() else {
        return Err(ExtractError::new(
            "the profile has no ghostlock block; the stride probe needs a W1 profile",
        ));
    };
    let ghostlock = ghostlock.expect("checked above");
    let syscall = match member(ghostlock, "syscall") {
        Some(Node::Str(name)) => Some(name.clone()),
        _ => None,
    };
    let devices: Vec<String> = device
        .map(|name| vec![name.to_string()])
        .unwrap_or_default();
    let mut execution = execution_tuning_for(&devices);
    if let Some(document_execution) = member(ghostlock, "execution") {
        if matches!(document_execution, Node::Obj(_)) {
            document::merge(&mut execution, &document_execution.clone());
        }
    }
    fill_route_presets(&mut execution);
    let normalized = normalize_execution(&execution, syscall.as_deref());
    set_member(ghostlock, "execution", normalized);
    set_member(&mut resolved, "mode", Node::Null);
    set_member(&mut resolved, "safe_mode", Node::Bool(false));
    Ok(resolved)
}

/// Apply the run choices to a resolved document and render the canonical
/// transport JSON (the run path's `ProfileTransport.document`): pin the
/// syscall and carrier, normalize the execution block for the selected route
/// and write `mode`/`safe_mode`. The document must already have its devices
/// reduced and its execution defaults filled.
pub fn render_run_transport(
    document: &Node,
    route: Option<&str>,
    carrier: Option<&str>,
    pipeline: Option<&str>,
    safe_mode: bool,
) -> Result<String> {
    let mut resolved = document.clone();
    {
        let ghostlock = member_mut(&mut resolved, "ghostlock");
        let Some(Node::Obj(_)) = ghostlock.as_deref() else {
            return Err(ExtractError::new("the profile has no ghostlock block"));
        };
        let ghostlock = ghostlock.expect("checked above");
        let syscall = match route {
            Some(name) => Some(name.to_string()),
            None => match member(ghostlock, "syscall") {
                Some(Node::Str(name)) => Some(name.clone()),
                _ => None,
            },
        };
        if let Some(name) = route {
            set_member(ghostlock, "syscall", Node::Str(name.to_string()));
        }
        if let Some(name) = carrier {
            set_member(ghostlock, "carrier", Node::Str(name.to_string()));
        }
        if let Some(execution) = member(ghostlock, "execution") {
            if matches!(execution, Node::Obj(_)) {
                let normalized = normalize_execution(execution, syscall.as_deref());
                set_member(ghostlock, "execution", normalized);
            }
        }
    }
    set_member(
        &mut resolved,
        "mode",
        pipeline
            .map(|name| Node::Str(name.to_string()))
            .unwrap_or(Node::Null),
    );
    set_member(&mut resolved, "safe_mode", Node::Bool(safe_mode));
    Ok(render_canonical_json(&resolved))
}

/// Render a run-contract document: the resolved profile tree plus the run
/// envelope. When the document carries a `ghostlock` block, the selected
/// syscall/carrier are pinned and its execution block is normalized for the
/// route; `mode`, `safe_mode`, `endgame` and the envelope pairs are written as
/// top-level keys. A document without a `ghostlock` block (timer-only) renders
/// unchanged apart from the envelope.
pub fn render_run_document(
    document: &Node,
    route: Option<&str>,
    carrier: Option<&str>,
    mode: &str,
    safe_mode: bool,
    endgame: Option<&str>,
    envelope: &[(String, Node)],
) -> Result<String> {
    let mut resolved = document.clone();
    if let Some(ghostlock) = member_mut(&mut resolved, "ghostlock") {
        if matches!(ghostlock, Node::Obj(_)) {
            let syscall = match route {
                Some(name) => Some(name.to_string()),
                None => match member(ghostlock, "syscall") {
                    Some(Node::Str(name)) => Some(name.clone()),
                    _ => None,
                },
            };
            if let Some(name) = route {
                set_member(ghostlock, "syscall", Node::Str(name.to_string()));
            }
            if let Some(name) = carrier {
                set_member(ghostlock, "carrier", Node::Str(name.to_string()));
            }
            if let Some(execution) = member(ghostlock, "execution") {
                if matches!(execution, Node::Obj(_)) {
                    let normalized = normalize_execution(execution, syscall.as_deref());
                    set_member(ghostlock, "execution", normalized);
                }
            }
        }
    }
    set_member(&mut resolved, "mode", Node::Str(mode.to_string()));
    set_member(&mut resolved, "safe_mode", Node::Bool(safe_mode));
    if let Some(endgame) = endgame {
        set_member(&mut resolved, "endgame", Node::Str(endgame.to_string()));
    }
    for (key, value) in envelope {
        set_member(&mut resolved, key, value.clone());
    }
    Ok(render_canonical_json(&resolved))
}

/// Render the canonical transport JSON exactly like `ProfileDocument.renderJson`:
/// sorted object keys, two-space indent, Kotlin escaping, large integers as
/// `"0x..."` strings, trailing newline.
pub fn render_canonical_json(node: &Node) -> String {
    let mut out = String::new();
    write_value(&mut out, node, 0);
    out.push('\n');
    out
}

fn write_value(out: &mut String, node: &Node, depth: usize) {
    match node {
        Node::Null => out.push_str("null"),
        Node::Bool(value) => out.push_str(if *value { "true" } else { "false" }),
        Node::Int(value) => write_number(out, *value),
        Node::Str(value) => write_string(out, value),
        Node::Obj(entries) => {
            if entries.is_empty() {
                out.push_str("{}");
                return;
            }
            let mut sorted: Vec<&(String, Node)> = entries.iter().collect();
            sorted.sort_by(|left, right| left.0.cmp(&right.0));
            out.push_str("{\n");
            let pad = "  ".repeat(depth + 1);
            for (index, (key, value)) in sorted.iter().enumerate() {
                out.push_str(&pad);
                write_string(out, key);
                out.push_str(": ");
                write_value(out, value, depth + 1);
                if index != sorted.len() - 1 {
                    out.push(',');
                }
                out.push('\n');
            }
            out.push_str(&"  ".repeat(depth));
            out.push('}');
        }
        Node::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push_str("[\n");
            let pad = "  ".repeat(depth + 1);
            for (index, item) in items.iter().enumerate() {
                out.push_str(&pad);
                write_value(out, item, depth + 1);
                if index != items.len() - 1 {
                    out.push(',');
                }
                out.push('\n');
            }
            out.push_str(&"  ".repeat(depth));
            out.push(']');
        }
    }
}

fn write_number(out: &mut String, value: i64) {
    if value > MAX_EXACT || value < -MAX_EXACT {
        out.push('"');
        out.push_str(&format!("0x{:x}", value as u64));
        out.push('"');
    } else {
        out.push_str(&value.to_string());
    }
}

fn write_string(out: &mut String, value: &str) {
    out.push('"');
    for character in value.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            other if other < ' ' => {
                out.push_str(&format!("\\u{:04x}", other as u32));
            }
            other => out.push(other),
        }
    }
    out.push('"');
}

/// The canonical transport JSON for a generated profile document.
pub fn transport_json(document: &Node, device: Option<&str>) -> Result<String> {
    Ok(render_canonical_json(&transport_node(document, device)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    fn asset(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../app/src/main/assets/kernel_profiles")
            .join(name)
    }

    /// Flatten the simple `key = integer` HOCON assets into dotted paths.
    fn flatten_hocon(text: &str) -> BTreeMap<String, i64> {
        let mut stack: Vec<String> = Vec::new();
        let mut out = BTreeMap::new();
        for raw in text.lines() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            if line == "}" {
                stack.pop();
                continue;
            }
            if let Some(prefix) = line.strip_suffix('{') {
                stack.push(prefix.trim().to_string());
                continue;
            }
            let (key, value) = line.split_once('=').expect("key = value");
            let path = if stack.is_empty() {
                key.trim().to_string()
            } else {
                format!("{}.{}", stack.join("."), key.trim())
            };
            out.insert(path, value.trim().parse().expect("integer"));
        }
        out
    }

    fn flatten_node(prefix: &str, node: &Node, out: &mut BTreeMap<String, i64>) {
        match node {
            Node::Int(value) => {
                out.insert(prefix.to_string(), *value);
            }
            Node::Obj(entries) => {
                for (key, value) in entries {
                    let path = if prefix.is_empty() {
                        key.clone()
                    } else {
                        format!("{prefix}.{key}")
                    };
                    flatten_node(&path, value, out);
                }
            }
            _ => {}
        }
    }

    #[test]
    fn execution_tuning_matches_the_app_assets() {
        let common = flatten_hocon(
            &std::fs::read_to_string(asset("execution-tuning.conf")).unwrap(),
        );
        let common: BTreeMap<String, i64> = common
            .into_iter()
            .map(|(key, value)| (key.strip_prefix("execution.").unwrap().to_string(), value))
            .collect();
        let defaults_raw = flatten_hocon(
            &std::fs::read_to_string(asset("device_defaults.conf")).unwrap(),
        );
        let mut expected_diting = common.clone();
        for (key, value) in &defaults_raw {
            if let Some(rest) = key.strip_prefix("device_defaults.diting.execution.") {
                expected_diting.insert(rest.to_string(), *value);
            }
        }

        let mut generic = BTreeMap::new();
        flatten_node("", &execution_tuning(None), &mut generic);
        assert_eq!(generic, common, "execution-tuning.conf drifted from Rust");
        let mut diting = BTreeMap::new();
        flatten_node("", &execution_tuning(Some("DiTiNg")), &mut diting);
        assert_eq!(diting, expected_diting, "device_defaults.conf drifted from Rust");

        for (route, asset_name) in [
            ("select_stack", "execution-select-stack.conf"),
            ("tcp_zerocopy", "execution-tcp-zerocopy.conf"),
            ("sigreturn", "execution-sigreturn.conf"),
        ] {
            let raw = flatten_hocon(&std::fs::read_to_string(asset(asset_name)).unwrap());
            let expected: BTreeMap<String, i64> = raw
                .into_iter()
                .filter_map(|(key, value)| {
                    key.strip_prefix(&format!("execution.routes.{route}."))
                        .map(|rest| (rest.to_string(), value))
                })
                .collect();
            let preset = ROUTE_PRESETS
                .iter()
                .find(|(name, _)| *name == route)
                .map(|(_, values)| *values)
                .unwrap();
            let got: BTreeMap<String, i64> = preset
                .iter()
                .map(|(key, value)| ((*key).to_string(), *value))
                .collect();
            assert_eq!(got, expected, "{asset_name} drifted from Rust");
        }
    }

    #[test]
    fn canonical_json_matches_the_kotlin_writer_shape() {
        let node = object(vec![
            ("zeta", Node::Int(1)),
            ("alpha", Node::Str("a\"b\\c\n\t\u{0001}".into())),
            ("big", Node::Int(MAX_EXACT + 1)),
            ("exact", Node::Int(MAX_EXACT)),
            ("empty", Node::Obj(Vec::new())),
            (
                "nested",
                Node::Obj(vec![
                    ("b".to_string(), Node::Bool(true)),
                    ("a".to_string(), Node::Null),
                ]),
            ),
        ]);
        let expected = "{\n  \"alpha\": \"a\\\"b\\\\c\\n\\t\\u0001\",\n  \"big\": \"0x20000000000001\",\n  \"empty\": {},\n  \"exact\": 9007199254740992,\n  \"nested\": {\n    \"a\": null,\n    \"b\": true\n  },\n  \"zeta\": 1\n}\n";
        assert_eq!(render_canonical_json(&node), expected);
    }

    fn synthetic_document() -> Node {
        object(vec![
            ("schema_version", Node::Int(4)),
            ("release", Node::Str("5.10.236-test".into())),
            (
                "devices",
                object(vec![(
                    "Diting",
                    object(vec![(
                        "phys",
                        object(vec![
                            ("load", Node::Null),
                            ("offset", Node::Null),
                        ]),
                    )]),
                )]),
            ),
            (
                "kernel",
                object(vec![
                    ("image_base", Node::Null),
                    (
                        "symbols",
                        Node::Obj(Vec::new()),
                    ),
                    ("struct", Node::Obj(Vec::new())),
                    (
                        "heap",
                        object(vec![("stride", Node::Null), ("collisions", Node::Int(8))]),
                    ),
                    ("dirtyfrag", Node::Str("unknown".into())),
                    ("kdp", Node::Bool(false)),
                ]),
            ),
            (
                "ghostlock",
                object(vec![
                    ("syscall", Node::Str("select_stack".into())),
                    ("carrier", Node::Null),
                    ("anchor", Node::Null),
                    ("syscalls", Node::Obj(Vec::new())),
                    ("module", Node::Null),
                    ("execution", Node::Null),
                ]),
            ),
            ("timer", Node::Null),
        ])
    }

    #[test]
    fn transport_resolves_devices_execution_and_run_keys() {
        let resolved = transport_node(&synthetic_document(), Some("diting")).unwrap();
        assert!(matches!(member(&resolved, "mode"), Some(Node::Null)));
        assert!(matches!(
            member(&resolved, "safe_mode"),
            Some(Node::Bool(false))
        ));
        let devices = member(&resolved, "devices").unwrap();
        match devices {
            Node::Obj(entries) => {
                assert_eq!(entries.len(), 1);
                assert_eq!(entries[0].0, "Diting");
            }
            _ => panic!("devices"),
        }
        let execution = member(&resolved, "ghostlock")
            .and_then(|ghostlock| member(ghostlock, "execution"))
            .unwrap();
        let race = member(execution, "race").unwrap();
        assert_eq!(as_int(member(race, "route_wait_ms")), 30);
        assert_eq!(as_int(member(race, "setup_settle_us")), 10000);
        let routes = member(execution, "routes").unwrap();
        let select = member(routes, "select_stack").unwrap();
        assert_eq!(as_int(member(select, "enter_delay_us")), 5000);
        assert_eq!(as_int(member(select, "timeout_us")), 200000);
        let consumer = member(execution, "consumer").unwrap();
        assert_eq!(as_int(member(consumer, "max_calls")), 1);
        let engine_routes = member(execution, "routes").unwrap();
        assert_eq!(
            as_int(member(member(engine_routes, "tcp_zerocopy").unwrap(), "attempts")),
            2000
        );
        // The document can override the tuning; null values do not.
        let mut custom = synthetic_document();
        if let Some(ghostlock) = member_mut(&mut custom, "ghostlock") {
            set_member(
                ghostlock,
                "execution",
                object(vec![
                    (
                        "race",
                        object(vec![
                            ("route_wait_ms", Node::Int(77)),
                            ("route_done_timeout_ms", Node::Null),
                        ]),
                    ),
                    ("routes", object(vec![("select_stack", object(vec![("timeout_us", Node::Int(1234))]))])),
                ]),
            );
        }
        let resolved = transport_node(&custom, Some("diting")).unwrap();
        let execution = member(&resolved, "ghostlock")
            .and_then(|ghostlock| member(ghostlock, "execution"))
            .unwrap();
        assert_eq!(as_int(member(member(execution, "race").unwrap(), "route_wait_ms")), 77);
        assert_eq!(
            as_int(member(member(execution, "race").unwrap(), "route_done_timeout_ms")),
            300000
        );
        let select = member(member(execution, "routes").unwrap(), "select_stack").unwrap();
        assert_eq!(as_int(member(select, "timeout_us")), 1234);
        assert_eq!(as_int(member(select, "enter_delay_us")), 5000);
    }

    #[test]
    fn devices_must_name_the_running_device() {
        let document = synthetic_document();
        assert!(transport_node(&document, Some("other")).is_err());
        assert!(transport_node(&document, None).is_err());
        let mut neutral = synthetic_document();
        set_member(&mut neutral, "devices", Node::Null);
        let resolved = transport_node(&neutral, None).unwrap();
        assert!(matches!(member(&resolved, "devices"), Some(Node::Null)));
    }

    #[test]
    fn a_sigreturn_selection_keeps_its_consumer_cadence() {
        let mut document = synthetic_document();
        if let Some(ghostlock) = member_mut(&mut document, "ghostlock") {
            set_member(ghostlock, "syscall", Node::Str("sigreturn".into()));
        }
        let resolved = transport_node(&document, Some("diting")).unwrap();
        let execution = member(&resolved, "ghostlock")
            .and_then(|ghostlock| member(ghostlock, "execution"))
            .unwrap();
        let consumer = member(execution, "consumer").unwrap();
        assert_eq!(as_int(member(consumer, "max_calls")), 1);
        assert_eq!(as_int(member(consumer, "burst_calls")), 1);
    }
}
