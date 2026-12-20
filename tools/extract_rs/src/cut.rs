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

/// The run choices Kotlin supplies to the cut.
pub struct CutRequest {
    pub release: String,
    /// Device identity candidates in priority order (`ro.product.device`, then
    /// vendor/bootimage aliases).
    pub devices: Vec<String>,
    pub soc_family: String,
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
    match member(&document, "release") {
        Some(Node::Str(release)) if release == &request.release => {}
        Some(Node::Str(release)) => {
            return Err(ExtractError::new(format!(
                "wrong_image: profile release {release} does not match running kernel {}",
                request.release
            )))
        }
        _ => {}
    }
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

    /* Route choices: every declared non-null syscall branch with its carriers. */
    let ghostlock = member(&document, "ghostlock").expect("checked above");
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
    let route_index = if let Some(forced) = request.route.as_deref() {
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
    } else if routes.len() > 1 && request.interactive {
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
    let carrier_index = if let Some(forced) = request.carrier.as_deref() {
        carriers
            .iter()
            .position(|carrier| carrier == forced)
            .ok_or_else(|| {
                ExtractError::new(format!(
                    "carrier {forced} is not declared for {route} (available: {})",
                    carriers.join(", ")
                ))
            })?
    } else if carriers.len() > 1 && request.interactive {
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
    let ghostlock = member(&document, "ghostlock").expect("checked above");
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
    } else if let Some(forced) = request.lock_source.as_deref() {
        if !lock_options.contains(&forced) {
            return Err(ExtractError::new(format!(
                "lock source {forced} is not available for {route} (available: {})",
                lock_options.join(", ")
            )));
        }
        forced.to_string()
    } else if lock_options.len() > 1 && request.interactive {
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
            if let Some(Node::Obj(entries)) = member_mut(&mut document, "ghostlock")
                .and_then(|ghostlock| member_mut(ghostlock, "anchor"))
            {
                set_member_entries(entries, "scratch", Node::Null);
            }
        }
        "page" => {
            if let Some(ghostlock) = member_mut(&mut document, "ghostlock") {
                set_member(ghostlock, "anchor", Node::Null);
            }
        }
        _ => {}
    }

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
}
