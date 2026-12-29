//! `--resolve-profile`: turn a v4 HOCON profile into the canonical transport
//! JSON the native backend reads (`--load-prebuilt-profile`).
//!
//! This is the Rust half of the run-path cut Kotlin's
//! `AndroidProfileConfigController.nativeDocumentWithOverlay` performs:
//! select the running device's entry, fill `ghostlock.execution` from the
//! bundled tuning/defaults/route presets, validate the document, ask for the
//! run choices the profile leaves open (route, carrier, lock source) and render
//! the transport document with `mode = ghostlock`, `safe_mode = false`.

use std::io::{BufRead, Write};
use std::path::Path;

use crate::document::Node;
use crate::error::{ExtractError, Result};
use crate::hocon;
use crate::transport;
use crate::validate;

/// The fixed syscall vocabulary, in display order.
pub const SYSCALLS: &[&str] = &["select_stack", "sigreturn", "multicast_waiter", "tcp_zerocopy"];
/// The carrier pair every branch states.
pub const CARRIERS: &[&str] = &["native", "compat"];
/// Routes whose lock can live on a zeroed anchor.
pub const ANCHOR_CAPABLE: &[&str] = &["select_stack", "sigreturn", "multicast_waiter"];

/// One interactive question's answer source.
pub trait Prompter {
    /// Present [options] and return the 0-based selected index.
    fn choose(&mut self, title: &str, options: &[String], default: usize) -> Result<usize>;
}

/// Uses the default for every question (non-interactive callers and tests).
pub struct DefaultPrompter;

impl Prompter for DefaultPrompter {
    fn choose(&mut self, _title: &str, options: &[String], default: usize) -> Result<usize> {
        Ok(default.min(options.len().saturating_sub(1)))
    }
}

/// Reads choices from [reader], writing menus to [writer] (stderr in the CLI).
/// An empty line or EOF accepts the default.
pub struct TerminalPrompter<'a> {
    reader: &'a mut dyn BufRead,
    writer: &'a mut dyn Write,
}

impl<'a> TerminalPrompter<'a> {
    pub fn new(reader: &'a mut dyn BufRead, writer: &'a mut dyn Write) -> Self {
        Self { reader, writer }
    }
}

impl Prompter for TerminalPrompter<'_> {
    fn choose(&mut self, title: &str, options: &[String], default: usize) -> Result<usize> {
        writeln!(self.writer, "{title}").map_err(ExtractError::from)?;
        for (index, option) in options.iter().enumerate() {
            writeln!(self.writer, "  {}) {option}", index + 1).map_err(ExtractError::from)?;
        }
        let clamped_default = default.min(options.len().saturating_sub(1));
        loop {
            write!(self.writer, "Choice [{}]: ", clamped_default + 1)
                .map_err(ExtractError::from)?;
            self.writer.flush().map_err(ExtractError::from)?;
            let mut line = String::new();
            let read = self.reader.read_line(&mut line).map_err(ExtractError::from)?;
            if read == 0 {
                writeln!(self.writer).map_err(ExtractError::from)?;
                return Ok(clamped_default);
            }
            let answer = line.trim();
            if answer.is_empty() {
                return Ok(clamped_default);
            }
            if let Ok(number) = answer.parse::<usize>() {
                if (1..=options.len()).contains(&number) {
                    return Ok(number - 1);
                }
            }
            if let Some(index) = options.iter().position(|option| {
                option == answer
                    || option
                        .split_whitespace()
                        .next()
                        .is_some_and(|word| word == answer)
            }) {
                return Ok(index);
            }
            writeln!(self.writer, "invalid choice: {answer}").map_err(ExtractError::from)?;
        }
    }
}

/// Reads choices from stdin in the JSON-lines protocol (the UI frontend):
/// each question is one object on stdout
/// `{"type":"ask","id":N,"kind":"choose","title":"...","options":[...],"default":D}`
/// and the answer is one line on stdin: `{"id":N,"index":I}` (the 0-based
/// index; a `choice` string is accepted too: an index or an option name).
pub struct JsonPrompter<'a> {
    reader: &'a mut dyn BufRead,
    writer: &'a mut dyn Write,
    next_id: u64,
}

impl<'a> JsonPrompter<'a> {
    pub fn new(reader: &'a mut dyn BufRead, writer: &'a mut dyn Write) -> Self {
        Self { reader, writer, next_id: 0 }
    }
}

impl Prompter for JsonPrompter<'_> {
    fn choose(&mut self, title: &str, options: &[String], default: usize) -> Result<usize> {
        self.next_id += 1;
        let id = self.next_id;
        let clamped_default = default.min(options.len().saturating_sub(1));
        let frame = serde_json::json!({
            "type": "ask",
            "id": id,
            "kind": "choose",
            "title": title,
            "options": options,
            "default": clamped_default,
        });
        writeln!(self.writer, "{frame}").map_err(ExtractError::from)?;
        self.writer.flush().map_err(ExtractError::from)?;
        let mut line = String::new();
        let read = self.reader.read_line(&mut line).map_err(ExtractError::from)?;
        if read == 0 {
            return Err(ExtractError::new(
                "interactive protocol input closed before the question was answered",
            ));
        }
        let trimmed = line.trim();
        let value: serde_json::Value = serde_json::from_str(trimmed).map_err(|err| {
            ExtractError::new(format!("invalid protocol answer line ({err}): {trimmed}"))
        })?;
        if let Some(got) = value.get("id") {
            let got = got.as_u64().ok_or_else(|| {
                ExtractError::new(format!("protocol answer id is not an integer: {trimmed}"))
            })?;
            if got != id {
                return Err(ExtractError::new(format!(
                    "protocol answer id {got} does not match the pending question {id}"
                )));
            }
        }
        let index = if let Some(index) = value.get("index").and_then(|value| value.as_u64()) {
            index as usize
        } else if let Some(choice) = value.get("choice").and_then(|value| value.as_str()) {
            if let Ok(number) = choice.parse::<usize>() {
                number
            } else if let Some(position) = options.iter().position(|option| {
                option == choice
                    || option
                        .split_whitespace()
                        .next()
                        .is_some_and(|word| word == choice)
            }) {
                position
            } else {
                return Err(ExtractError::new(format!("invalid choice: {choice}")));
            }
        } else {
            return Err(ExtractError::new(format!(
                "protocol answer has no \"index\": {trimmed}"
            )));
        };
        if index >= options.len() {
            return Err(ExtractError::new(format!(
                "protocol answer index {index} is out of range ({} options)",
                options.len()
            )));
        }
        Ok(index)
    }
}

/// The run choices Kotlin supplies to the cut.
pub struct CutRequest {
    pub release: String,
    /// Device identity candidates in priority order (`ro.product.device`, then
    /// vendor/bootimage aliases).
    pub devices: Vec<String>,
    pub soc_family: String,
    /// The target is a vivo/iQOO phone (guard-neutralising routes need the
    /// kptr_restrict offset).
    pub vivo: bool,
    pub route: Option<String>,
    pub carrier: Option<String>,
    pub lock_source: Option<String>,
    pub safe_mode: bool,
    pub interactive: bool,
}

impl CutRequest {
    pub fn new(
        release: String,
        devices: Vec<String>,
        soc_family: String,
    ) -> Self {
        Self {
            release,
            devices,
            soc_family,
            vivo: false,
            route: None,
            carrier: None,
            lock_source: None,
            safe_mode: false,
            interactive: true,
        }
    }
}

#[derive(Debug)]
pub struct CutResult {
    pub json: String,
    pub device: Option<String>,
    pub route: String,
    pub carrier: String,
    pub lock_source: String,
}

/// Parse [path] (with `include` resolution) and resolve it to transport JSON.
pub fn resolve_profile_file(
    path: &Path,
    include_dir: Option<&Path>,
    request: &CutRequest,
    prompter: &mut dyn Prompter,
) -> Result<CutResult> {
    let node = hocon::parse_profile_file(path, include_dir)?;
    resolve_profile_node(node, request, prompter)
}

/// Resolve one parsed profile (object or array of entries) to transport JSON.
pub fn resolve_profile_node(
    node: Node,
    request: &CutRequest,
    prompter: &mut dyn Prompter,
) -> Result<CutResult> {
    let mut document = select_entry(node, &request.release)?;
    check_release(&document, &request.release)?;
    let kdp = matches!(
        member(&document, "kernel").and_then(|kernel| member(kernel, "kdp")),
        Some(Node::Bool(true))
    );
    if kdp {
        set_member(&mut document, "timer", Node::Null);
    }
    let device_key = transport::reduce_devices(&mut document, &request.devices)?;
    let ghostlock = member(&document, "ghostlock");
    let Some(Node::Obj(_)) = ghostlock else {
        return Err(ExtractError::new(
            "this profile has no GhostLock block (timer-only or facts-only); \
             the CLI executes the GhostLock direct pipeline only",
        ));
    };
    if matches!(
        member(ghostlock.expect("checked"), "module"),
        Some(Node::Obj(_))
    ) {
        return Err(ExtractError::new(
            "this profile selects the module pipeline; the CLI executes the \
             GhostLock direct pipeline only",
        ));
    }
    if kdp {
        return Err(ExtractError::new(
            "a KDP profile needs the app's DirtyFrag/UMH selection; the CLI \
             executes the GhostLock direct pipeline only",
        ));
    }
    transport::fill_execution(&mut document, &request.devices)?;
    let devices: Vec<String> = device_key.iter().cloned().collect();
    let errors = validate::verify_document(
        &document,
        true,
        Some(request.soc_family.as_str()),
        &devices,
        request.vivo,
    )
    .errors;
    if !errors.is_empty() {
        let detail = errors
            .iter()
            .map(|error| format!("  {error}"))
            .collect::<Vec<_>>()
            .join("\n");
        return Err(ExtractError::new(format!(
            "profile validation failed:\n{detail}"
        )));
    }

    let (route, carrier, lock_source) = choose_ghostlock_choices(
        &mut document,
        GhostlockChoiceInputs {
            route: request.route.as_deref(),
            carrier: request.carrier.as_deref(),
            lock_source: request.lock_source.as_deref(),
        },
        request.interactive,
        prompter,
    )?;

    let json = transport::render_run_transport(
        &document,
        Some(&route),
        Some(&carrier),
        Some("ghostlock"),
        request.safe_mode,
    )?;
    Ok(CutResult {
        json,
        device: device_key,
        route,
        carrier,
        lock_source,
    })
}

/// Validate the handoff targets and build the `handoff` envelope block
/// (`{ "targets": [ {kind, package, source, kmi} ] }`).
pub fn handoff_targets_node(targets: &[HandoffTargetInput]) -> Result<Node> {
    let mut nodes = Vec::with_capacity(targets.len());
    for target in targets {
        if target.kind != "ksu" && target.kind != "magisk" {
            return Err(ExtractError::new(format!(
                "handoff target kind '{}' is not ksu|magisk",
                target.kind
            )));
        }
        if target.package.is_empty() || target.source.is_empty() {
            return Err(ExtractError::new(
                "handoff target package and source are required",
            ));
        }
        for field in [&target.kind, &target.package, &target.source] {
            if field.contains('|') || !safe_script_text(field) {
                return Err(ExtractError::new(
                    "handoff target contains '|', a quote or a newline",
                ));
            }
        }
        if let Some(kmi) = &target.kmi {
            if kmi.contains('|') || !safe_script_text(kmi) {
                return Err(ExtractError::new(
                    "handoff target contains '|', a quote or a newline",
                ));
            }
        }
        nodes.push(Node::Obj(vec![
            ("kind".to_string(), Node::Str(target.kind.clone())),
            ("package".to_string(), Node::Str(target.package.clone())),
            ("source".to_string(), Node::Str(target.source.clone())),
            (
                "kmi".to_string(),
                match &target.kmi {
                    Some(kmi) => Node::Str(kmi.clone()),
                    None => Node::Null,
                },
            ),
        ]));
    }
    Ok(Node::Obj(vec![(
        "targets".to_string(),
        Node::Array(nodes),
    )]))
}

/// Overwrite the runner-filled parts of an existing run document: the `work`
/// block, `status_record` and `handoff.targets`; every other key is kept.
pub fn stamp_run_document(
    node: &Node,
    work: Option<&WorkPaths>,
    status_record: Option<bool>,
    handoff_targets: &[HandoffTargetInput],
) -> Result<String> {
    let mut resolved = node.clone();
    if let Some(work) = work {
        let leaf = |value: &Option<String>| match value {
            Some(text) => Node::Str(text.clone()),
            None => Node::Null,
        };
        set_member(
            &mut resolved,
            "work",
            Node::Obj(vec![
                ("dir".to_string(), Node::Str(work.dir.clone())),
                ("debug".to_string(), leaf(&work.debug)),
                ("ksu_log".to_string(), leaf(&work.ksu_log)),
                ("run_dir".to_string(), leaf(&work.run_dir)),
                ("tuning".to_string(), leaf(&work.tuning)),
                ("guard_assets".to_string(), leaf(&work.guard_assets)),
            ]),
        );
    }
    if let Some(status) = status_record {
        set_member(&mut resolved, "status_record", Node::Bool(status));
    }
    if !handoff_targets.is_empty() {
        if matches!(member(&resolved, "endgame"), Some(Node::Str(endgame)) if endgame == "shell")
        {
            return Err(ExtractError::new(
                "a run with endgame=shell carries no handoff targets",
            ));
        }
        let hnode = handoff_targets_node(handoff_targets)?;
        let targets_node = member(&hnode, "targets")
            .cloned()
            .unwrap_or_else(|| Node::Array(Vec::new()));
        // Preserve handoff.options (and sibling keys) stamped/cut earlier.
        let mut merged_handoff = match member(&resolved, "handoff") {
            Some(existing @ Node::Obj(_)) => existing.clone(),
            _ => Node::Obj(Vec::new()),
        };
        set_member(&mut merged_handoff, "targets", targets_node);
        set_member(&mut resolved, "handoff", merged_handoff);
    }
    Ok(transport::render_canonical_json(&resolved))
}

fn safe_script_text(value: &str) -> bool {
    !value.contains('\'') && !value.contains('\n') && !value.contains('\r')
}

fn check_release(document: &Node, release: &str) -> Result<()> {
    match member(document, "release") {
        Some(Node::Str(text)) if text == release => Ok(()),
        Some(Node::Str(text)) => Err(ExtractError::new(format!(
            "wrong_image: profile release {text} does not match running kernel {release}"
        ))),
        _ => Ok(()),
    }
}

/// The run choices a caller may force instead of prompting (answers supplied
/// on the command line or by a UI); `None` leaves the question to the
/// prompter.
#[derive(Default, Clone, Copy)]
pub struct GhostlockChoiceInputs<'a> {
    pub route: Option<&'a str>,
    pub carrier: Option<&'a str>,
    pub lock_source: Option<&'a str>,
}

/// Select the route, carrier and lock source for a GhostLock document and
/// apply the lock-source document edits (anchor/scratch nulling). Shared by
/// the legacy `--resolve-profile` cut and `--cut-run`.
pub fn choose_ghostlock_choices(
    document: &mut Node,
    inputs: GhostlockChoiceInputs<'_>,
    interactive: bool,
    prompter: &mut dyn Prompter,
) -> Result<(String, String, String)> {
    /* Route choices: every declared non-null syscall branch with its carriers. */
    let ghostlock = member(document, "ghostlock").ok_or_else(|| {
        ExtractError::new("this profile has no GhostLock block")
    })?;
    let syscalls = member(ghostlock, "syscalls");
    let mut routes: Vec<(String, Vec<String>)> = Vec::new();
    for name in SYSCALLS {
        let Some(Node::Obj(branch)) = syscalls.and_then(|map| member(map, name)) else {
            continue;
        };
        let carriers: Vec<String> = CARRIERS
            .iter()
            .filter(|carrier| {
                branch
                    .iter()
                    .any(|(key, value)| key == *carrier && matches!(value, Node::Obj(_)))
            })
            .map(|carrier| (*carrier).to_string())
            .collect();
        if carriers.is_empty() {
            continue;
        }
        routes.push(((*name).to_string(), carriers));
    }
    if routes.is_empty() {
        return Err(ExtractError::new(
            "the profile declares no runnable syscall branch",
        ));
    }
    let document_syscall = match member(ghostlock, "syscall") {
        Some(Node::Str(name)) => Some(name.clone()),
        _ => None,
    };
    let default_route = document_syscall
        .as_deref()
        .and_then(|name| routes.iter().position(|(route, _)| route == name))
        .unwrap_or(0);
    let route_index = if let Some(forced) = inputs.route {
        routes
            .iter()
            .position(|(route, _)| route == forced)
            .ok_or_else(|| {
                ExtractError::new(format!(
                    "route {forced} is not declared in this profile (available: {})",
                    routes
                        .iter()
                        .map(|(route, _)| route.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ))
            })?
    } else if routes.len() > 1 && interactive {
        let labels: Vec<String> = routes
            .iter()
            .map(|(route, carriers)| format!("{route} [{}]", carriers.join(", ")))
            .collect();
        prompter.choose("Select route (syscall):", &labels, default_route)?
    } else {
        default_route
    };
    let (route, carriers) = &routes[route_index];
    let route = route.clone();

    let default_carrier = carriers
        .iter()
        .position(|carrier| carrier == "native")
        .unwrap_or(0);
    let carrier_index = if let Some(forced) = inputs.carrier {
        carriers
            .iter()
            .position(|carrier| carrier == forced)
            .ok_or_else(|| {
                ExtractError::new(format!(
                    "carrier {forced} is not declared for {route} (available: {})",
                    carriers.join(", ")
                ))
            })?
    } else if carriers.len() > 1 && interactive {
        prompter.choose(
            &format!("Select carrier for {route}:"),
            carriers,
            default_carrier,
        )?
    } else {
        default_carrier
    };
    let carrier = carriers[carrier_index].clone();

    /* Lock source: the placements the document can express for this route. */
    let ghostlock = member(document, "ghostlock").ok_or_else(|| {
        ExtractError::new("this profile has no GhostLock block")
    })?;
    let anchor = member(ghostlock, "anchor");
    let (anchor_present, scratch_present) = match anchor {
        Some(Node::Obj(entries)) => {
            let present = |key: &str| {
                entries
                    .iter()
                    .find(|(name, _)| name == key)
                    .is_some_and(|(_, value)| !matches!(value, Node::Null))
            };
            (present("image"), present("scratch"))
        }
        _ => (false, false),
    };
    let lock_options: Vec<&str> = if !ANCHOR_CAPABLE.contains(&route.as_str()) {
        Vec::new()
    } else if anchor_present && scratch_present {
        vec!["page_free", "anchor_page", "page"]
    } else if anchor_present {
        vec!["anchor_page", "page"]
    } else {
        vec!["page"]
    };
    let lock_source = if lock_options.is_empty() {
        String::new()
    } else if let Some(forced) = inputs.lock_source {
        if !lock_options.contains(&forced) {
            return Err(ExtractError::new(format!(
                "lock source {forced} is not available for {route} (available: {})",
                lock_options.join(", ")
            )));
        }
        forced.to_string()
    } else if lock_options.len() > 1 && interactive {
        let labels: Vec<String> = lock_options
            .iter()
            .map(|option| match *option {
                "page_free" => "page_free — anchor lock + scratch W1 (no payload page)".to_string(),
                "anchor_page" => {
                    "anchor_page — anchor lock + page W1 (clears the anchor scratch)".to_string()
                }
                _ => "page — page lock + page W1 (clears the anchor)".to_string(),
            })
            .collect();
        let index = prompter.choose("Select lock source:", &labels, 0)?;
        lock_options[index].to_string()
    } else {
        lock_options[0].to_string()
    };
    match lock_source.as_str() {
        "anchor_page" => {
            if let Some(Node::Obj(entries)) = member_mut(document, "ghostlock")
                .and_then(|ghostlock| member_mut(ghostlock, "anchor"))
            {
                set_member_entries(entries, "scratch", Node::Null);
            }
        }
        "page" => {
            if let Some(ghostlock) = member_mut(document, "ghostlock") {
                set_member(ghostlock, "anchor", Node::Null);
            }
        }
        _ => {}
    }
    Ok((route, carrier, lock_source))
}

/// The backend operations of the run contract, in the order a document may
/// select them.
pub const OPERATIONS: &[&str] = &["ghostlock", "dirtyfrag", "dirtyfrag_stage", "timer", "timer_kdp"];

/// The backend artifact each operation runs on (the APK jniLib name).
pub fn backend_for_mode(mode: &str) -> Option<&'static str> {
    match mode {
        "ghostlock" | "dirtyfrag" | "dirtyfrag_stage" => Some("libghostlock.so"),
        "timer" | "timer_kdp" => Some("libtimer.so"),
        _ => None,
    }
}

/// The runner-filled runtime context (`work` in the run document): the paths a
/// backend receives instead of the old env/argv carriers.
#[derive(Clone, Debug, Default)]
pub struct WorkPaths {
    pub dir: String,
    pub debug: Option<String>,
    pub ksu_log: Option<String>,
    pub run_dir: Option<String>,
    pub tuning: Option<String>,
    pub guard_assets: Option<String>,
}

/// The run-cut request: the profile cut plus the run envelope.
/// One handoff target a caller already staged (the wire fields).
#[derive(Clone, Debug)]
pub struct HandoffTargetInput {
    pub kind: String,
    pub package: String,
    pub source: String,
    pub kmi: Option<String>,
}

pub struct CutRunRequest {
    pub release: String,
    pub devices: Vec<String>,
    pub soc_family: String,
    /// The target is a vivo/iQOO phone (guard-neutralising routes need the
    /// kptr_restrict offset).
    pub vivo: bool,
    /// Pipeline names the caller accepts (empty = the whole ladder plus timer
    /// when its block is supported).
    pub allowed_pipelines: Vec<String>,
    /// Explicit operation (`ghostlock`, `dirtyfrag`, `dirtyfrag_stage`,
    /// `timer`, `timer_kdp`); must be offered by the document and allowed.
    pub mode: Option<String>,
    pub endgame: String,
    pub route: Option<String>,
    pub carrier: Option<String>,
    pub lock_source: Option<String>,
    pub safe_mode: bool,
    pub interactive: bool,
    pub stage_plan: Option<String>,
    pub stage_variant: String,
    pub work: Option<WorkPaths>,
    pub status_record: bool,
    /// Feasible handoff targets the caller staged, in attempt order.
    pub handoff_targets: Vec<HandoffTargetInput>,
}

impl CutRunRequest {
    pub fn new(release: String, devices: Vec<String>, soc_family: String) -> Self {
        Self {
            release,
            devices,
            soc_family,
            vivo: false,
            allowed_pipelines: Vec::new(),
            mode: None,
            endgame: "handoff".to_string(),
            route: None,
            carrier: None,
            lock_source: None,
            safe_mode: false,
            interactive: true,
            stage_plan: None,
            stage_variant: "full".to_string(),
            work: None,
            status_record: false,
            handoff_targets: Vec::new(),
        }
    }
}

#[derive(Debug)]
pub struct CutRunResult {
    pub json: String,
    pub device: Option<String>,
    pub pipeline: String,
    pub mode: String,
    pub backend: String,
    pub endgame: String,
    pub route: String,
    pub carrier: String,
    pub lock_source: String,
}

fn allowed_pipeline(request: &CutRunRequest, pipeline: &str) -> bool {
    request.allowed_pipelines.is_empty()
        || request.allowed_pipelines.iter().any(|name| name == pipeline)
}

fn pipeline_runnable(pipeline: &str, timer_supported: bool) -> bool {
    match pipeline {
        "timer" => timer_supported,
        "ghostlock" | "dirtyfrag" | "module" => true,
        _ => false,
    }
}

fn validate_mode_rules(mode: &str, kdp: bool, request: &CutRunRequest) -> Result<()> {
    if mode == "timer" && kdp {
        return Err(ExtractError::new(
            "this KDP profile's timer runs as timer_kdp (kernel.kdp = true)",
        ));
    }
    if mode == "timer_kdp" && !kdp {
        return Err(ExtractError::new(
            "timer_kdp requires a KDP profile (kernel.kdp = true)",
        ));
    }
    if mode == "dirtyfrag_stage" {
        if request.stage_plan.as_deref().unwrap_or("").trim().is_empty() {
            return Err(ExtractError::new(
                "mode dirtyfrag_stage requires --stage-plan <path>",
            ));
        }
        if !matches!(
            request.stage_variant.as_str(),
            "full" | "noshell" | "noscript" | "aux-install" | "laterestore"
        ) {
            return Err(ExtractError::new(format!(
                "unknown stage variant {} (full|noshell|noscript|aux-install|laterestore)",
                request.stage_variant
            )));
        }
    } else if request.stage_plan.is_some() {
        return Err(ExtractError::new(
            "--stage-plan applies only to mode dirtyfrag_stage",
        ));
    }
    if request.endgame == "shell" && !matches!(mode, "ghostlock" | "timer") {
        return Err(ExtractError::new(format!(
            "endgame=shell is available for ghostlock and timer (not {mode})"
        )));
    }
    if !matches!(mode, "ghostlock" | "dirtyfrag")
        && (request.route.is_some() || request.carrier.is_some() || request.lock_source.is_some())
    {
        return Err(ExtractError::new(
            "--route, --carrier and --lock-source apply only to the ghostlock and dirtyfrag operations",
        ));
    }
    Ok(())
}

/// Parse [path] and cut it into the run-contract document.
pub fn cut_run_file(
    path: &Path,
    include_dir: Option<&Path>,
    request: &CutRunRequest,
    prompter: &mut dyn Prompter,
) -> Result<CutRunResult> {
    let node = hocon::parse_profile_file(path, include_dir)?;
    cut_run_node(node, request, prompter)
}

/// Cut one parsed profile (object or array of entries) into the run-contract
/// document: validate, select the pipeline/operation, ask the choices for the
/// selected pipeline, render the canonical JSON with the run envelope.
pub fn cut_run_node(
    node: Node,
    request: &CutRunRequest,
    prompter: &mut dyn Prompter,
) -> Result<CutRunResult> {
    if !matches!(request.endgame.as_str(), "handoff" | "shell") {
        return Err(ExtractError::new(format!(
            "unknown endgame {} (handoff|shell)",
            request.endgame
        )));
    }
    let mut document = select_entry(node, &request.release)?;
    check_release(&document, &request.release)?;
    let kdp = matches!(
        member(&document, "kernel").and_then(|kernel| member(kernel, "kdp")),
        Some(Node::Bool(true))
    );
    let device_key = transport::reduce_devices(&mut document, &request.devices)?;
    transport::fill_execution(&mut document, &request.devices)?;
    let devices: Vec<String> = device_key.iter().cloned().collect();
    let report = validate::verify_document(
        &document,
        true,
        Some(request.soc_family.as_str()),
        &devices,
        request.vivo,
    );
    if !report.errors.is_empty() {
        let detail = report
            .errors
            .iter()
            .map(|error| format!("  {error}"))
            .collect::<Vec<_>>()
            .join("\n");
        return Err(ExtractError::new(format!(
            "profile validation failed:\n{detail}"
        )));
    }
    let order = report.pipeline_order.clone();

    /* The viable pipelines: the profile's ladder filtered to the caller's
     * allowed set, plus the timer engine whenever its block is supported
     * (the app's route picker offers it beside a GhostLock ladder too). */
    let mut viable: Vec<String> = Vec::new();
    for pipeline in &order {
        if !allowed_pipeline(request, pipeline)
            || !pipeline_runnable(pipeline, report.timer_supported)
        {
            continue;
        }
        if !viable.iter().any(|name| name == pipeline) {
            viable.push(pipeline.clone());
        }
    }
    if allowed_pipeline(request, "timer")
        && report.timer_supported
        && !viable.iter().any(|name| name == "timer")
    {
        viable.push("timer".to_string());
    }

    let (mode, pipeline) = if let Some(mode) = request.mode.as_deref() {
        if backend_for_mode(mode).is_none() {
            return Err(ExtractError::new(format!(
                "unknown --mode {mode} (operations: {})",
                OPERATIONS.join(", ")
            )));
        }
        let (chosen, available) = match mode {
            "ghostlock" => (
                "ghostlock",
                order.iter().any(|name| name == "ghostlock")
                    && allowed_pipeline(request, "ghostlock"),
            ),
            "dirtyfrag" => (
                "dirtyfrag",
                order.iter().any(|name| name == "dirtyfrag")
                    && allowed_pipeline(request, "dirtyfrag"),
            ),
            "dirtyfrag_stage" => {
                if order.iter().any(|name| name == "module")
                    && allowed_pipeline(request, "module")
                {
                    ("module", true)
                } else if order.iter().any(|name| name == "dirtyfrag")
                    && allowed_pipeline(request, "dirtyfrag")
                {
                    ("dirtyfrag", true)
                } else {
                    ("", false)
                }
            }
            "timer" | "timer_kdp" => (
                "timer",
                allowed_pipeline(request, "timer") && report.timer_supported,
            ),
            _ => ("", false),
        };
        if !available {
            let explained: Vec<String> = order
                .iter()
                .map(|name| {
                    let why = if !allowed_pipeline(request, name) {
                        "not allowed here"
                    } else if name == "timer" && !report.timer_supported {
                        "timer block incomplete"
                    } else {
                        "not this operation"
                    };
                    format!("{name} ({why})")
                })
                .collect();
            return Err(ExtractError::new(format!(
                "--mode {mode} is not available for this profile: ladder [{}]{}",
                explained.join(", "),
                if order.is_empty() { " (empty)" } else { "" }
            )));
        }
        validate_mode_rules(mode, kdp, request)?;
        (mode.to_string(), chosen.to_string())
    } else {
        if viable.is_empty() {
            if order.is_empty() {
                return Err(ExtractError::new(
                    "the profile declares no runnable pipeline",
                ));
            }
            let explained: Vec<String> = order
                .iter()
                .map(|name| {
                    let why = if !allowed_pipeline(request, name) {
                        "not allowed here"
                    } else if name == "timer" && !report.timer_supported {
                        "timer block incomplete"
                    } else {
                        "not runnable"
                    };
                    format!("{name} ({why})")
                })
                .collect();
            return Err(ExtractError::new(format!(
                "no pipeline in this profile is runnable here: {}",
                explained.join(", ")
            )));
        }
        let chosen = if viable.len() > 1 && request.interactive {
            prompter.choose("Select pipeline:", &viable, 0)?
        } else {
            0
        };
        let pipeline = viable[chosen].clone();
        let mode = match pipeline.as_str() {
            "ghostlock" => "ghostlock".to_string(),
            "dirtyfrag" => "dirtyfrag".to_string(),
            "module" => {
                return Err(ExtractError::new(
                    "the module pipeline runs as a two-step chain: pass --mode dirtyfrag_stage --stage-plan <plan>",
                ))
            }
            "timer" => {
                if kdp {
                    "timer_kdp".to_string()
                } else {
                    "timer".to_string()
                }
            }
            other => return Err(ExtractError::new(format!("unknown pipeline {other}"))),
        };
        validate_mode_rules(&mode, kdp, request)?;
        (mode, pipeline)
    };

    if request.endgame == "shell" && !request.handoff_targets.is_empty() {
        return Err(ExtractError::new(
            "a run with endgame=shell carries no handoff targets",
        ));
    }
    let backend = backend_for_mode(&mode).expect("validated mode");
    let mut route = String::new();
    let mut carrier = String::new();
    let mut lock_source = String::new();
    if matches!(mode.as_str(), "ghostlock" | "dirtyfrag") {
        let (chosen_route, chosen_carrier, chosen_lock) = choose_ghostlock_choices(
            &mut document,
            GhostlockChoiceInputs {
                route: request.route.as_deref(),
                carrier: request.carrier.as_deref(),
                lock_source: request.lock_source.as_deref(),
            },
            request.interactive,
            prompter,
        )?;
        route = chosen_route;
        carrier = chosen_carrier;
        lock_source = chosen_lock;
    }

    let mut envelope: Vec<(String, Node)> = Vec::new();
    envelope.push(("backend".to_string(), Node::Str(backend.to_string())));
    envelope.push(("status_record".to_string(), Node::Bool(request.status_record)));
    if let Some(work) = &request.work {
        let leaf = |value: &Option<String>| match value {
            Some(text) => Node::Str(text.clone()),
            None => Node::Null,
        };
        envelope.push((
            "work".to_string(),
            Node::Obj(vec![
                ("dir".to_string(), Node::Str(work.dir.clone())),
                ("debug".to_string(), leaf(&work.debug)),
                ("ksu_log".to_string(), leaf(&work.ksu_log)),
                ("run_dir".to_string(), leaf(&work.run_dir)),
                ("tuning".to_string(), leaf(&work.tuning)),
                ("guard_assets".to_string(), leaf(&work.guard_assets)),
            ]),
        ));
    }
    if !request.handoff_targets.is_empty() {
        envelope.push((
            "handoff".to_string(),
            handoff_targets_node(&request.handoff_targets)?,
        ));
    }
    if mode == "dirtyfrag_stage" {
        envelope.push((
            "stage".to_string(),
            Node::Obj(vec![
                (
                    "plan".to_string(),
                    Node::Str(request.stage_plan.clone().unwrap_or_default()),
                ),
                (
                    "variant".to_string(),
                    Node::Str(request.stage_variant.clone()),
                ),
            ]),
        ));
    }
    let route_opt = if route.is_empty() {
        None
    } else {
        Some(route.as_str())
    };
    let carrier_opt = if carrier.is_empty() {
        None
    } else {
        Some(carrier.as_str())
    };
    let json = transport::render_run_document(
        &document,
        route_opt,
        carrier_opt,
        &mode,
        request.safe_mode,
        Some(request.endgame.as_str()),
        &envelope,
    )?;
    Ok(CutRunResult {
        json,
        device: device_key,
        pipeline,
        mode,
        backend: backend.to_string(),
        endgame: request.endgame.clone(),
        route,
        carrier,
        lock_source,
    })
}

fn select_entry(node: Node, release: &str) -> Result<Node> {
    match node {
        Node::Obj(_) => Ok(node),
        Node::Array(items) => {
            for item in items {
                if matches!(item, Node::Obj(_))
                    && matches!(member(&item, "release"), Some(Node::Str(text)) if text == release)
                {
                    return Ok(item);
                }
            }
            Err(ExtractError::new(format!(
                "the profile has no entry for release {release}"
            )))
        }
        _ => Err(ExtractError::new("profile document is not an object")),
    }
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
        set_member_entries(entries, key, value);
    }
}

fn set_member_entries(entries: &mut Vec<(String, Node)>, key: &str, value: Node) {
    match entries.iter_mut().find(|(name, _)| name == key) {
        Some((_, slot)) => *slot = value,
        None => entries.push((key.to_string(), value)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repo_profile() -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../app/src/main/assets/kernel_profiles/\
                   5.10.236-android12-9-00003-gfb24cf99ad97-ab14313284.conf")
    }

    fn request() -> CutRequest {
        CutRequest {
            release: "5.10.236-android12-9-00003-gfb24cf99ad97-ab14313284".to_string(),
            devices: vec!["diting".to_string()],
            soc_family: "qcom".to_string(),
            vivo: false,
            route: None,
            carrier: None,
            lock_source: None,
            safe_mode: false,
            interactive: false,
        }
    }

    #[test]
    fn resolves_the_shipped_diting_profile_with_defaults() {
        let result = resolve_profile_file(&repo_profile(), None, &request(), &mut DefaultPrompter)
            .unwrap();
        assert_eq!(result.device.as_deref(), Some("diting"));
        assert_eq!(result.route, "select_stack");
        assert_eq!(result.carrier, "native");
        assert_eq!(result.lock_source, "page_free");
        let node = serde_json::from_str::<serde_json::Value>(&result.json).unwrap();
        assert_eq!(node["mode"], "ghostlock");
        assert_eq!(node["safe_mode"], false);
        assert_eq!(node["ghostlock"]["syscall"], "select_stack");
        assert_eq!(node["ghostlock"]["carrier"], "native");
        assert_eq!(node["ghostlock"]["execution"]["race"]["route_wait_ms"], 30);
        assert_eq!(
            node["ghostlock"]["execution"]["routes"]["select_stack"]["enter_delay_us"],
            5000
        );
        assert_eq!(node["ghostlock"]["execution"]["consumer"]["max_calls"], 1);
    }

    #[test]
    fn sigreturn_carrier_route_and_lock_source_can_be_chosen() {
        let mut input = std::io::Cursor::new(b"2\n1\n1\n".to_vec());
        let mut output = Vec::new();
        let mut prompter = TerminalPrompter::new(&mut input, &mut output);
        let mut req = request();
        req.interactive = true;
        let result = resolve_profile_file(&repo_profile(), None, &req, &mut prompter).unwrap();
        assert_eq!(result.route, "sigreturn");
        assert_eq!(result.carrier, "native");
        assert_eq!(result.lock_source, "page_free");
        let node = serde_json::from_str::<serde_json::Value>(&result.json).unwrap();
        assert_eq!(node["ghostlock"]["syscall"], "sigreturn");
    }

    #[test]
    fn generated_style_anchor_without_scratch_offers_anchor_page_and_page() {
        let mut node = hocon::parse_profile_file(&repo_profile(), None).unwrap();
        {
            let ghostlock = member_mut(&mut node, "ghostlock").unwrap();
            if let Some(Node::Obj(anchor)) = member_mut(ghostlock, "anchor") {
                set_member_entries(anchor, "scratch", Node::Null);
            }
        }
        let mut req = request();
        req.interactive = true;
        let mut input = std::io::Cursor::new(b"\n".to_vec());
        let mut output = Vec::new();
        let mut prompter = TerminalPrompter::new(&mut input, &mut output);
        let result = resolve_profile_node(node, &req, &mut prompter).unwrap();
        assert_eq!(result.lock_source, "anchor_page");
        let text = String::from_utf8(output).unwrap();
        assert!(text.contains("anchor_page"), "{text}");
        assert!(!text.contains("1) page_free"), "{text}");
    }

    #[test]
    fn rejects_a_release_mismatch_and_missing_stride() {
        let mut req = request();
        req.release = "5.10.1".to_string();
        let err = resolve_profile_file(&repo_profile(), None, &req, &mut DefaultPrompter)
            .unwrap_err()
            .to_string();
        assert!(err.contains("wrong_image"), "{err}");

        let mut node = hocon::parse_profile_file(&repo_profile(), None).unwrap();
        {
            let kernel = member_mut(&mut node, "kernel").unwrap();
            if let Some(heap) = member_mut(kernel, "heap") {
                set_member(heap, "stride", Node::Null);
            }
        }
        let err = resolve_profile_node(node, &request(), &mut DefaultPrompter)
            .unwrap_err()
            .to_string();
        assert!(err.contains("kernel.heap.stride"), "{err}");
    }

    #[test]
    fn cuts_match_the_kotlin_run_path_goldens() {
        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/cut");
        let select = resolve_profile_file(&repo_profile(), None, &request(), &mut DefaultPrompter)
            .unwrap();
        let golden = std::fs::read_to_string(dir.join("diting__select_stack_page_free.golden.json"))
            .unwrap();
        assert_eq!(select.json, golden, "select_stack/page_free cut drifted");

        let mut req = request();
        req.route = Some("sigreturn".to_string());
        req.lock_source = Some("page".to_string());
        let page = resolve_profile_file(&repo_profile(), None, &req, &mut DefaultPrompter).unwrap();
        let golden = std::fs::read_to_string(dir.join("diting__sigreturn_page.golden.json"))
            .unwrap();
        assert_eq!(page.json, golden, "sigreturn/page cut drifted");
    }

    #[test]
    fn parses_every_bundled_profile() {
        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../app/src/main/assets/kernel_profiles");
        let mut count = 0;
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|ext| ext.to_str()) != Some("conf") {
                continue;
            }
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if name.starts_with("execution-") || name == "index.conf" || name == "device_defaults.conf" {
                continue;
            }
            hocon::parse_profile_file(&path, Some(&dir))
                .unwrap_or_else(|err| panic!("{name}: {err}"));
            count += 1;
        }
        assert!(count > 50, "only {count} profiles parsed");
    }

    fn timer_only_profile() -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../app/src/main/assets/kernel_profiles/\
                   5.15.194-android13-8-00038-g853eb7b6b965-ab15936612.conf")
    }

    fn timer_request() -> CutRunRequest {
        let mut request = CutRunRequest::new(
            "5.15.194-android13-8-00038-g853eb7b6b965-ab15936612".to_string(),
            vec!["dny-nx9".to_string()],
            "qcom".to_string(),
        );
        request.interactive = false;
        request
    }

    fn diting_run_request() -> CutRunRequest {
        let mut request = CutRunRequest::new(
            "5.10.236-android12-9-00003-gfb24cf99ad97-ab14313284".to_string(),
            vec!["diting".to_string()],
            "qcom".to_string(),
        );
        request.interactive = false;
        request
    }

    #[test]
    fn cut_run_timer_only_profile_selects_the_timer_backend() {
        let result = cut_run_file(
            &timer_only_profile(),
            None,
            &timer_request(),
            &mut DefaultPrompter,
        )
        .unwrap();
        assert_eq!(result.pipeline, "timer");
        assert_eq!(result.mode, "timer");
        assert_eq!(result.backend, "libtimer.so");
        assert_eq!(result.endgame, "handoff");
        assert_eq!(result.route, "");
        let node = serde_json::from_str::<serde_json::Value>(&result.json).unwrap();
        assert_eq!(node["mode"], "timer");
        assert_eq!(node["backend"], "libtimer.so");
        assert_eq!(node["endgame"], "handoff");
        assert_eq!(node["safe_mode"], false);
        assert_eq!(node["ghostlock"], serde_json::Value::Null);
        assert!(node["timer"].is_object());
        assert!(node.get("handoff").is_none());
        assert!(node.get("stage").is_none());
    }

    #[test]
    fn cut_run_timer_shell_endgame_carries_no_handoff() {
        let mut request = timer_request();
        request.endgame = "shell".to_string();
        let result = cut_run_file(
            &timer_only_profile(),
            None,
            &request,
            &mut DefaultPrompter,
        )
        .unwrap();
        assert_eq!(result.endgame, "shell");
        let node = serde_json::from_str::<serde_json::Value>(&result.json).unwrap();
        assert_eq!(node["endgame"], "shell");
        assert!(node.get("handoff").is_none());
    }

    #[test]
    fn cut_run_allowed_pipelines_filter_the_ladder() {
        /* The diting ladder is dirtyfrag first, then ghostlock. The CLI passes
         * ghostlock+timer: the timer engine is offered beside the ladder. */
        let mut request = diting_run_request();
        request.allowed_pipelines = vec!["ghostlock".to_string(), "timer".to_string()];
        let result = cut_run_file(&repo_profile(), None, &request, &mut DefaultPrompter).unwrap();
        assert_eq!(result.pipeline, "ghostlock");
        assert_eq!(result.mode, "ghostlock");
        assert_eq!(result.backend, "libghostlock.so");
        assert_eq!(result.route, "select_stack");

        let mut ghostlock_only = diting_run_request();
        ghostlock_only.allowed_pipelines = vec!["ghostlock".to_string()];
        let result =
            cut_run_file(&repo_profile(), None, &ghostlock_only, &mut DefaultPrompter).unwrap();
        assert_eq!(result.pipeline, "ghostlock");

        /* Nothing allowed that the ladder offers: refused with the reason. */
        let mut none = timer_request();
        none.allowed_pipelines = vec!["ghostlock".to_string()];
        let err = cut_run_file(&timer_only_profile(), None, &none, &mut DefaultPrompter)
            .unwrap_err()
            .to_string();
        assert!(err.contains("no pipeline in this profile is runnable"), "{err}");
        assert!(err.contains("timer (not allowed here)"), "{err}");
    }

    #[test]
    fn cut_run_explicit_mode_and_stage() {
        let mut request = diting_run_request();
        request.allowed_pipelines = vec!["dirtyfrag".to_string(), "ghostlock".to_string()];
        request.mode = Some("ghostlock".to_string());
        let result = cut_run_file(&repo_profile(), None, &request, &mut DefaultPrompter).unwrap();
        assert_eq!(result.mode, "ghostlock");
        assert_eq!(result.pipeline, "ghostlock");

        /* dirtyfrag_stage requires a plan and emits the stage block. */
        let mut stage = diting_run_request();
        stage.allowed_pipelines = vec!["dirtyfrag".to_string(), "ghostlock".to_string()];
        stage.mode = Some("dirtyfrag_stage".to_string());
        let err = cut_run_file(&repo_profile(), None, &stage, &mut DefaultPrompter)
            .unwrap_err()
            .to_string();
        assert!(err.contains("--stage-plan"), "{err}");
        stage.stage_plan = Some("/work/dirtyfrag-plan.json".to_string());
        let result = cut_run_file(&repo_profile(), None, &stage, &mut DefaultPrompter).unwrap();
        assert_eq!(result.mode, "dirtyfrag_stage");
        assert_eq!(result.pipeline, "dirtyfrag");
        assert_eq!(result.backend, "libghostlock.so");
        let node = serde_json::from_str::<serde_json::Value>(&result.json).unwrap();
        assert_eq!(node["stage"]["plan"], "/work/dirtyfrag-plan.json");
        assert_eq!(node["stage"]["variant"], "full");

        /* KDP rules: timer needs timer_kdp on a KDP document. */
        let mut kdp = timer_request();
        kdp.mode = Some("timer_kdp".to_string());
        let err = cut_run_file(&timer_only_profile(), None, &kdp, &mut DefaultPrompter)
            .unwrap_err()
            .to_string();
        assert!(err.contains("timer_kdp requires a KDP profile"), "{err}");

        /* endgame=shell is refused on a step without a shell. */
        let mut stage_shell = diting_run_request();
        stage_shell.mode = Some("dirtyfrag_stage".to_string());
        stage_shell.stage_plan = Some("/work/plan.json".to_string());
        stage_shell.endgame = "shell".to_string();
        let err = cut_run_file(&repo_profile(), None, &stage_shell, &mut DefaultPrompter)
            .unwrap_err()
            .to_string();
        assert!(err.contains("endgame=shell is available for"), "{err}");
    }

    #[test]
    fn cut_run_emits_work_and_status_record() {
        let mut request = timer_request();
        request.work = Some(WorkPaths {
            dir: "/data/local/tmp/ghostlock-app/work".to_string(),
            debug: Some("/data/local/tmp/ghostlock-app/work/debug".to_string()),
            ksu_log: Some("/data/local/tmp/ghostlock-app/work/ksu.log".to_string()),
            run_dir: None,
            tuning: None,
            guard_assets: Some("/data/local/tmp/ghostlock-app/work/guard-helper".to_string()),
        });
        request.status_record = true;
        let result = cut_run_file(
            &timer_only_profile(),
            None,
            &request,
            &mut DefaultPrompter,
        )
        .unwrap();
        let node = serde_json::from_str::<serde_json::Value>(&result.json).unwrap();
        assert_eq!(node["work"]["dir"], "/data/local/tmp/ghostlock-app/work");
        assert_eq!(node["work"]["run_dir"], serde_json::Value::Null);
        assert_eq!(
            node["work"]["guard_assets"],
            "/data/local/tmp/ghostlock-app/work/guard-helper"
        );
        assert_eq!(node["status_record"], true);
    }

    #[test]
    fn json_prompter_speaks_the_ask_protocol() {
        let mut input = std::io::Cursor::new(b"{\"id\":1,\"index\":1}\n{\"id\":2,\"choice\":\"timer\"}\n".to_vec());
        let mut output = Vec::new();
        {
            let mut prompter = JsonPrompter::new(&mut input, &mut output);
            let options = vec!["ghostlock".to_string(), "timer".to_string()];
            assert_eq!(prompter.choose("Select pipeline:", &options, 0).unwrap(), 1);
            assert_eq!(prompter.choose("Select pipeline again:", &options, 0).unwrap(), 1);
        }
        let lines: Vec<&str> = std::str::from_utf8(&output)
            .unwrap()
            .lines()
            .collect();
        assert_eq!(lines.len(), 2);
        let frame: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(frame["type"], "ask");
        assert_eq!(frame["id"], 1);
        assert_eq!(frame["kind"], "choose");
        assert_eq!(frame["options"][0], "ghostlock");
        assert_eq!(frame["default"], 0);
    }

    #[test]
    fn cut_run_prompts_for_the_pipeline_when_several_are_allowed() {
        let mut request = diting_run_request();
        request.allowed_pipelines = vec!["ghostlock".to_string(), "timer".to_string()];
        request.interactive = true;
        let mut input = std::io::Cursor::new(b"{\"id\":1,\"index\":1}\n".to_vec());
        let mut output = Vec::new();
        let result = {
            let mut prompter = JsonPrompter::new(&mut input, &mut output);
            cut_run_file(&repo_profile(), None, &request, &mut prompter).unwrap()
        };
        assert_eq!(result.pipeline, "timer");
        assert_eq!(result.mode, "timer");
        assert_eq!(result.backend, "libtimer.so");
        let text = std::str::from_utf8(&output).unwrap();
        assert!(text.contains("Select pipeline:"), "{text}");
    }

    #[test]
    fn cut_run_ghostlock_matches_the_legacy_cut_minus_the_envelope() {
        let mut legacy = request();
        legacy.carrier = Some("native".to_string());
        let old = resolve_profile_file(&repo_profile(), None, &legacy, &mut DefaultPrompter)
            .unwrap();
        let mut request = diting_run_request();
        request.allowed_pipelines = vec!["ghostlock".to_string()];
        request.mode = Some("ghostlock".to_string());
        request.carrier = Some("native".to_string());
        let new = cut_run_file(&repo_profile(), None, &request, &mut DefaultPrompter).unwrap();
        let old_value: serde_json::Value = serde_json::from_str(&old.json).unwrap();
        let mut new_value: serde_json::Value = serde_json::from_str(&new.json).unwrap();
        for key in ["backend", "endgame", "status_record", "work", "stage"] {
            new_value.as_object_mut().unwrap().remove(key);
        }
        assert_eq!(old_value, new_value);
    }

    #[test]
    fn stamp_run_sets_work_status_and_handoff() {
        let node = Node::Obj(vec![
            ("mode".to_string(), Node::Str("ghostlock".to_string())),
            ("endgame".to_string(), Node::Str("handoff".to_string())),
        ]);
        let work = WorkPaths {
            dir: "/work".to_string(),
            debug: Some("/work/debug".to_string()),
            ksu_log: None,
            run_dir: None,
            tuning: None,
            guard_assets: Some("/work/guard-assets".to_string()),
        };
        let targets = vec![HandoffTargetInput {
            kind: "ksu".to_string(),
            package: "me.weishu.kernelsu".to_string(),
            source: "/work/ksu-0".to_string(),
            kmi: Some("android12-5.10".to_string()),
        }];
        let json = stamp_run_document(&node, Some(&work), Some(true), &targets).unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["mode"], "ghostlock");
        assert_eq!(value["status_record"], true);
        assert_eq!(value["work"]["dir"], "/work");
        assert_eq!(value["work"]["ksu_log"], serde_json::Value::Null);
        assert_eq!(value["work"]["guard_assets"], "/work/guard-assets");
        assert_eq!(value["handoff"]["targets"][0]["source"], "/work/ksu-0");

        let with_opts = Node::Obj(vec![
            ("mode".to_string(), Node::Str("ghostlock".to_string())),
            ("endgame".to_string(), Node::Str("handoff".to_string())),
            ("handoff".to_string(), Node::Obj(vec![(
                "options".to_string(),
                Node::Obj(vec![("clean_late_load".to_string(), Node::Bool(true))]),
            )])),
        ]);
        let json2 = stamp_run_document(&with_opts, Some(&work), Some(true), &targets).unwrap();
        let value2: serde_json::Value = serde_json::from_str(&json2).unwrap();
        assert_eq!(value2["handoff"]["options"]["clean_late_load"], true);
        assert_eq!(value2["handoff"]["targets"][0]["source"], "/work/ksu-0");

        let shell = Node::Obj(vec![
            ("mode".to_string(), Node::Str("ghostlock".to_string())),
            ("endgame".to_string(), Node::Str("shell".to_string())),
        ]);
        assert!(stamp_run_document(&shell, None, None, &targets).is_err());
    }
}
