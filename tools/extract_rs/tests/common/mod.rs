//! Shared harness for the option-superset corpus.
//!
//! The store keeps one `options-<release>.json` per kernel; the tests run the
//! maximal extractor invocation (every sidecar, no route forced) and compare
//! the whole document. The corpus is meta-driven: every directory with a
//! `meta.txt` and an `Image-*` is a candidate, and `corpus = <kind>` takes it
//! out by policy (`excluded`, `btf-only`, `codegen`).

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::Ordering;

#[derive(Clone, Debug)]
pub struct Meta {
    pub dir: PathBuf,
    pub release: String,
    pub corpus: Option<String>,
    /// `profile_provenance` from meta.txt (`image-only`, `qemu-facts`, …).
    /// The golden-profile set is the candidates minus the non-shipping ones.
    pub profile_provenance: Option<String>,
    pub phys: Option<u64>,
    pub phys_offset: Option<u64>,
    /// The measured mm_struct slab stride recorded in meta.txt (`stride`), the
    /// device-side fact the store overlays on a W1 profile at ship time.
    pub stride: Option<u64>,
    /// Explicit SoC family for the physical-pair fail-closed rule. Derived
    /// from the entry's `soc` line when absent.
    pub soc_family: Option<String>,
    /// Phone codename the entry's sidecars belong to; drives the --device cut.
    /// This is the primary device (the first of [devices]).
    pub device: Option<String>,
    /// Every device sidecar set under `devices/<codename>/`, in meta order.
    /// Empty on a legacy root-sidecar entry.
    pub devices: Vec<String>,
    pub image: Option<PathBuf>,
    /// The stored Android boot container (`<entry>/boot.img`), when present.
    /// It carries the v3/v4 header (header_version + header cmdline) that the
    /// raw `Image-*` loses.
    pub boot_img: Option<PathBuf>,
}

impl Meta {
    pub fn image(&self) -> &Path {
        self.image.as_deref().expect("corpus entry has an image")
    }

    /// The extractor input: the stored `boot.img` when the entry carries one
    /// (the real Android boot container, with the header cmdline and
    /// `header_version` the command-line gate needs), else the raw `Image-*`.
    pub fn input(&self) -> &Path {
        self.boot_img.as_deref().unwrap_or_else(|| self.image())
    }
}

/// True when the entry carries a sidecar with one of the given file names,
/// either at its root or under `devices/<codename>/`.
fn glob_matches(dir: &Path, name: &str) -> bool {
    let name = name.trim_end_matches('*');
    let check = |dir: &Path| {
        std::fs::read_dir(dir)
            .map(|entries| {
                entries.flatten().any(|entry| {
                    entry
                        .file_name()
                        .to_str()
                        .is_some_and(|file| file.starts_with(name))
                })
            })
            .unwrap_or(false)
    };
    if check(dir) {
        return true;
    }
    std::fs::read_dir(dir.join("devices"))
        .map(|entries| {
            entries
                .flatten()
                .any(|entry| entry.path().is_dir() && check(&entry.path()))
        })
        .unwrap_or(false)
}

fn parse_phys(text: &str) -> Option<u64> {
    // meta values may carry a parenthetical derivation note after the number.
    let text = text.split_whitespace().next()?.trim();
    match text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
    {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => text.parse().ok(),
    }
}

/// Parse one entry directory's `meta.txt`. Returns `None` when it carries no
/// release line (not a kernel entry).
pub fn parse_meta(dir: &Path) -> Option<Meta> {
    let text = std::fs::read_to_string(dir.join("meta.txt")).ok()?;
    let mut release = None;
    let mut corpus = None;
    let mut profile_provenance = None;
    let mut phys = None;
    let mut phys_offset = None;
    let mut stride = None;
    let mut soc = None;
    let mut soc_family = None;
    let mut device = None;
    let mut devices: Vec<String> = Vec::new();
    let mut image = None;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim();
        match key.trim() {
            "release" => release = Some(value.trim_matches('"').to_string()),
            "corpus" => corpus = Some(value.to_string()),
            "profile_provenance" => {
                profile_provenance = Some(value.trim_matches('"').to_string())
            }
            "phys" => phys = parse_phys(value),
            "phys_offset" => phys_offset = parse_phys(value),
            "stride" => stride = parse_phys(value),
            "soc" => soc = Some(value.to_string()),
            "soc_family" => {
                soc_family = Some(value.trim_matches('"').to_string())
            }
            "device" => device = Some(value.trim_matches('"').to_string()),
            "devices" => devices.extend(
                value
                    .split(',')
                    .map(|part| part.trim().trim_matches('"').to_string())
                    .filter(|part| !part.is_empty()),
            ),
            "image" => image = Some(dir.join(value)),
            _ => {}
        }
    }
    let release = release?;
    if image.as_ref().is_none_or(|path| !path.is_file()) {
        image = None;
        if let Ok(entries) = std::fs::read_dir(dir) {
            let mut candidates: Vec<PathBuf> = entries
                .flatten()
                .map(|entry| entry.path())
                .filter(|path| {
                    path.file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| name.starts_with("Image-"))
                })
                .collect();
            candidates.sort();
            if candidates.len() == 1 {
                image = candidates.pop();
            }
        }
    }
    /* The directory shape is authoritative too: an entry migrated to
     * `devices/<codename>/` but whose meta has not gained the `devices` line
     * still runs every device set. */
    if devices.is_empty() {
        if let Ok(entries) = std::fs::read_dir(dir.join("devices")) {
            let mut names: Vec<String> = entries
                .flatten()
                .filter(|entry| entry.path().is_dir())
                .filter_map(|entry| entry.file_name().to_str().map(str::to_string))
                .collect();
            names.sort();
            devices = names;
        }
    }
    if let Some(primary) = &device {
        if !devices.iter().any(|name| name.eq_ignore_ascii_case(primary)) {
            devices.insert(0, primary.clone());
        }
    }
    let device = device.or_else(|| devices.first().cloned());
    /* A stored Android boot container is the real extractor input: it keeps
     * the v3/v4 header (`header_version`, `cmdline`) the raw Image loses. */
    let boot_img = {
        let default = dir.join("boot.img");
        if default.is_file() {
            Some(default)
        } else {
            None
        }
    };
    /* The corpus invocation passes the same family the app would pass. The
     * entry's `soc` line is the recorded witness; blank/old entries with a
     * Qualcomm sidecar are qcom; everything else is unknown. */
    if soc_family.is_none() {
        let lower = soc.unwrap_or_default().to_lowercase();
        let family = if lower.contains("unisoc")
            || lower.contains("sprd")
            || lower.contains("spreadtrum")
        {
            "unknown"
        } else if lower.contains("mediatek") || lower.contains("mtk") {
            "mtk"
        } else if lower.contains("google") {
            "google"
        } else if lower.contains("qualcomm") || lower.contains("qcom") || lower == "qc" {
            "qcom"
        } else if lower.contains("exynos") || lower.contains("s5e") {
            "exynos"
        } else if glob_matches(&dir, "xbl_config.*") || glob_matches(&dir, "uefi.img") {
            "qcom"
        } else {
            "unknown"
        };
        soc_family = Some(family.to_string());
    }
    Some(Meta {
        dir: dir.to_path_buf(),
        release,
        corpus,
        profile_provenance,
        phys,
        phys_offset,
        stride,
        soc_family,
        device,
        devices,
        image,
        boot_img,
    })
}

/// Every image-bearing entry under `root`, minus the ones whose `meta.txt`
/// marks them out of the profile corpus. The marker is the single policy;
/// filename prefixes are not.
pub fn collect_all(root: &Path) -> Vec<Meta> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(root) else {
        return out;
    };
    let mut dirs: Vec<PathBuf> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.is_dir())
        .collect();
    dirs.sort();
    for dir in dirs {
        if !dir.join("meta.txt").is_file() {
            continue;
        }
        let Some(meta) = parse_meta(&dir) else {
            continue;
        };
        if let Some(kind) = &meta.corpus {
            eprintln!("skip (corpus {kind}): {}", dir.display());
            continue;
        }
        if meta.image.is_none() && meta.boot_img.is_none() {
            eprintln!("skip (no image): {}", dir.display());
            continue;
        }
        out.push(meta);
    }
    out
}

/// The sidecars the entry carries, in the extractor's resolution order. The
/// extractor picks the one that carries the map and warns about the rest, so
/// passing every present file also exercises the fallback order.
pub fn sidecar_args(dir: &Path) -> Vec<std::ffi::OsString> {
    let mut args = Vec::new();
    for (file, flag) in [
        ("vendor_boot.img", "--vendor-boot"),
        ("xbl_config.img", "--xbl-config"),
        ("xbl_config.elf", "--xbl-config"),
        ("uefi.img", "--uefi"),
        ("dtbo.img", "--dtbo"),
    ] {
        let path = dir.join(file);
        if path.is_file() {
            args.push(flag.into());
            args.push(path.into_os_string());
        }
    }
    args
}

pub struct Run {
    pub exit: Option<i32>,
    pub stdout: String,
    /// The last device's stderr (single-device entries: the whole stderr).
    pub stderr: String,
    /// Every device run's stderr concatenated, for cross-device log checks.
    pub stderr_all: String,
    pub args: Vec<String>,
}

/// The sidecar directory for one device: `devices/<codename>/` when it exists,
/// else the entry root (a legacy or not-yet-migrated single set).
pub fn sidecar_dir_for(meta: &Meta, device: Option<&str>) -> PathBuf {
    if let Some(device) = device {
        let path = meta.dir.join("devices").join(device);
        if path.is_dir() {
            return path;
        }
    }
    meta.dir.clone()
}

fn build_command(bin: &str, meta: &Meta, sidecar_dir: &Path, accepted: Option<&Acceptance>) -> Command {
    let mut command = Command::new(bin);
    command.arg(meta.input());
    /* An entry may need both: a sidecar for the offset (dtbo) and a
     * meta-stated load the sidecar cannot prove (the tegu Pixel 9a). */
    if let Some(phys) = meta.phys {
        command.arg("--phys").arg(format!("0x{phys:x}"));
    }
    if let Some(offset) = meta.phys_offset {
        command.arg("--phys-offset").arg(format!("0x{offset:x}"));
    }
    if let Some(family) = &meta.soc_family {
        command.arg("--soc-family").arg(family);
    }
    command.args(sidecar_args(sidecar_dir));
    if let Some(accepted) = accepted {
        command
            .arg("--accept-conditioned")
            .arg(format!("{}/{}", accepted.anchor, accepted.scratch));
    }
    command
}

/// An operator acceptance of a conditioned page-free pair, recorded in the
/// device's `plan.txt` (or the entry's `meta.txt` for a legacy single set).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Acceptance {
    pub anchor: String,
    pub scratch: String,
}

/// The `accept = <anchor> + <scratch>` line of a plan record. The values are
/// never recorded here: the extractor re-derives them from the Image.
pub fn parse_acceptance(text: &str) -> Option<Acceptance> {
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if key.trim() != "accept" {
            continue;
        }
        let (anchor, scratch) = value.trim().split_once('+')?;
        let anchor = anchor.trim();
        let scratch = scratch.trim();
        if anchor.is_empty() || scratch.is_empty() {
            return None;
        }
        return Some(Acceptance {
            anchor: anchor.to_string(),
            scratch: scratch.to_string(),
        });
    }
    None
}

/// The acceptance recorded for one device: `devices/<codename>/plan.txt`,
/// then the entry root, then `meta.txt`.
pub fn plan_acceptance(meta: &Meta, device: Option<&str>) -> Option<Acceptance> {
    let mut candidates = Vec::new();
    if let Some(device) = device {
        candidates.push(meta.dir.join("devices").join(device).join("plan.txt"));
    }
    candidates.push(meta.dir.join("plan.txt"));
    for path in candidates {
        if let Ok(text) = std::fs::read_to_string(&path) {
            if let Some(acceptance) = parse_acceptance(&text) {
                return Some(acceptance);
            }
        }
    }
    std::fs::read_to_string(meta.dir.join("meta.txt"))
        .ok()
        .and_then(|text| parse_acceptance(&text))
}

/// The store's single golden per kernel: the option superset document.
pub fn options_path(meta: &Meta) -> PathBuf {
    meta.dir.join(format!("options-{}.json", meta.release))
}

/// Run the maximal invocation: every sidecar, `--options-out <out>`, and a
/// temporary conf profile. The route is left unforced, so an ambiguous image
/// exits 7 after writing the document.
///
/// An entry with `devices/<codename>/` sets runs the extractor once per device
/// and merges the per-device derivations into one superset: the first device's
/// run supplies the shared sections, `document.devices` collects every pair in
/// the schema shape, and `device_analysis` collects the per-pair evidence.
pub fn run_options(bin: &str, meta: &Meta, out: &Path) -> Run {
    run_options_extra(bin, meta, out, &[])
}

/// The app's generation invocation: the maximal superset pass plus
/// `--anchor` and `--feasible-out`, the flags `parseSource` passes.
pub fn run_generation(bin: &str, meta: &Meta, out: &Path, feasible_out: &Path) -> Run {
    let extra = [
        "--anchor".to_string(),
        "--feasible-out".to_string(),
        feasible_out.to_string_lossy().into_owned(),
    ];
    run_options_extra(bin, meta, out, &extra)
}

fn run_options_extra(bin: &str, meta: &Meta, out: &Path, extra: &[String]) -> Run {
    if meta.devices.is_empty() {
        return run_options_one(bin, meta, &meta.dir, None, out, extra);
    }
    /* The document carries one shared anchor/scratch, so an acceptance is a
     * claim about every device the document names. The merged shared sections
     * come from the first device's run, so the acceptance must be there and
     * the other devices must carry the same one. */
    let acceptances: Vec<Option<Acceptance>> = meta
        .devices
        .iter()
        .map(|device| plan_acceptance(meta, Some(device)))
        .collect();
    if let Some(first) = &acceptances[0] {
        for (device, acceptance) in meta.devices.iter().zip(&acceptances) {
            assert_eq!(
                acceptance.as_ref(),
                Some(first),
                "{}: device {device} does not carry the same page-free acceptance as {} \
                 (the document has one shared scratch)",
                meta.release,
                meta.devices[0]
            );
        }
    } else if let Some(index) = acceptances.iter().skip(1).position(|a| a.is_some()) {
        panic!(
            "{}: device {} carries a page-free acceptance but the first device ({}) does not; \
             the document's shared sections come from the first device",
            meta.release,
            meta.devices[index + 1],
            meta.devices[0]
        );
    }
    let mut base: Option<serde_json::Value> = None;
    let mut analysis: Vec<serde_json::Value> = Vec::new();
    /* The document is the one home of the physical pair, keyed by codename in
     * the schema shape. Each per-device run carries its own entry; the merged
     * document carries all of them. */
    let mut pairs = serde_json::Map::new();
    let mut last: Option<Run> = None;
    let mut all_stderr = String::new();
    for device in &meta.devices {
        let dir = sidecar_dir_for(meta, Some(device));
        let stem = out
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("options.json");
        let tmp = out.with_file_name(format!("{stem}.{device}.tmp"));
        let run = run_options_one(bin, meta, &dir, Some(device), &tmp, extra);
        if !run.stderr.is_empty() {
            all_stderr.push_str(&run.stderr);
            if !run.stderr.ends_with('\n') {
                all_stderr.push('\n');
            }
        }
        let ok = matches!(run.exit, Some(0) | Some(7));
        if !ok || !tmp.is_file() {
            let _ = std::fs::remove_file(&tmp);
            let mut run = run;
            run.stderr_all = all_stderr;
            return run;
        }
        let text = std::fs::read_to_string(&tmp).unwrap_or_else(|err| {
            panic!("{}: cannot read {device} superset: {err}", meta.release)
        });
        let _ = std::fs::remove_file(&tmp);
        let value: serde_json::Value = serde_json::from_str(&text).unwrap_or_else(|err| {
            panic!("{}: invalid {device} superset JSON: {err}", meta.release)
        });
        let entries = value
            .get("device_analysis")
            .and_then(|entries| entries.as_array())
            .cloned()
            .unwrap_or_default();
        analysis.extend(entries);
        /* A device with no derived pair still appears in the document map with
         * a null pair (the native's compiled default applies). */
        let doc_devices = value
            .get("document")
            .and_then(|document| document.get("devices"))
            .and_then(|devices| devices.as_object());
        let names: Vec<String> = value
            .get("device_analysis")
            .and_then(|entries| entries.as_array())
            .into_iter()
            .flatten()
            .filter_map(|entry| entry.get("device").and_then(|name| name.as_str()))
            .map(str::to_string)
            .collect();
        for name in names {
            let entry = doc_devices
                .and_then(|devices| devices.get(&name))
                .cloned()
                .unwrap_or_else(|| {
                    serde_json::json!({"phys": {"load": null, "offset": null}})
                });
            pairs.insert(name, entry);
        }
        match &base {
            None => base = Some(value),
            Some(base_value) => {
                for key in [
                    "release",
                    "kernel_major",
                    "routes",
                    "pipeline_facts",
                    "pipelines",
                ] {
                    assert_eq!(
                        base_value.get(key),
                        value.get(key),
                        "{}: superset section {key:?} differs between devices",
                        meta.release
                    );
                }
                /* The pair is the only per-device part of the document; every
                 * other block is image-level and must agree. */
                assert_eq!(
                    without_devices(base_value.get("document").unwrap_or(&base_value)),
                    without_devices(value.get("document").unwrap_or(&value)),
                    "{}: the document differs between devices outside `devices`",
                    meta.release
                );
            }
        }
        last = Some(run);
    }
    let mut base = base.expect("at least one device");
    base["device_analysis"] = serde_json::Value::Array(analysis);
    if !pairs.is_empty() {
        if let Some(document) = base.get_mut("document").and_then(|d| d.as_object_mut()) {
            document.insert("devices".to_string(), serde_json::Value::Object(pairs));
        }
    }
    let text = serde_json::to_string_pretty(&base).expect("serialize merged superset");
    std::fs::write(out, text + "\n").expect("write merged superset");
    let mut last = last.expect("at least one device run");
    last.stderr_all = all_stderr;
    last
}

/// A document with its per-device pair map blanked, for the cross-device
/// equality check. A non-object document is returned unchanged.
fn without_devices(document: &serde_json::Value) -> serde_json::Value {
    let mut document = document.clone();
    if let Some(map) = document.as_object_mut() {
        map.insert("devices".to_string(), serde_json::Value::Null);
    }
    document
}

fn run_options_one(
    bin: &str,
    meta: &Meta,
    sidecars: &Path,
    device: Option<&str>,
    out: &Path,
    extra: &[String],
) -> Run {
    let accepted = plan_acceptance(meta, device);
    let mut command = build_command(bin, meta, sidecars, accepted.as_ref());
    let profile = out.with_extension("conf.tmp");
    command
        .arg("--format")
        .arg("conf")
        .arg("--out")
        .arg(&profile)
        .arg("--options-out")
        .arg(out)
        .args(extra);
    if let Some(device) = device {
        command.arg("--device").arg(device);
    }
    let args: Vec<String> = command
        .get_args()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    let output = command.output().expect("run extractor");
    let _ = std::fs::remove_file(&profile);
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    Run {
        exit: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: stderr.clone(),
        stderr_all: stderr,
        args,
    }
}

/// The no-disassembly control for one route (negative test for a foreign
/// family constant leaking into another family's profile).
pub fn run_no_disasm(bin: &str, meta: &Meta, route: &str) -> Run {
    let dir = sidecar_dir_for(meta, meta.device.as_deref());
    /* The control forces a page W1: an acceptance must not leak into it. */
    let mut command = build_command(bin, meta, &dir, None);
    command
        .arg("--format")
        .arg("conf")
        .arg("--route")
        .arg(route)
        .arg("--no-disasm");
    let args: Vec<String> = command
        .get_args()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    let output = command.output().expect("run extractor");
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    Run {
        exit: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr_all: stderr.clone(),
        stderr,
        args,
    }
}

/// Run `f` over `items` on a small worker pool. Each entry's extractor
/// invocations are independent subprocesses, so the corpus tests parallelize
/// for the same reason the generator does. Panics propagate when the scope
/// joins, after the remaining items have finished.
pub fn par_for_each<T: Sync, F: Fn(&T) + Sync>(items: &[T], workers: usize, f: F) {
    use std::sync::atomic::AtomicUsize;
    let next = AtomicUsize::new(0);
    let workers = workers.min(items.len()).max(1);
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                let index = next.fetch_add(1, Ordering::Relaxed);
                let Some(item) = items.get(index) else {
                    break;
                };
                f(item);
            });
        }
    });
}

/// The value at a dotted path in the cleaned profile text. Blocks are
/// `name {` … `}`; leaves are `key = value`. Strings keep their quotes.
pub fn profile_value(text: &str, path: &str) -> Option<String> {
    let parts: Vec<&str> = path.split('.').collect();
    let mut stack: Vec<String> = Vec::new();
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line == "}" {
            stack.pop();
            continue;
        }
        if line.ends_with("{}") {
            continue;
        }
        if let Some(name) = line.strip_suffix('{') {
            stack.push(name.trim().to_string());
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if stack.len() + 1 == parts.len()
            && stack.iter().zip(parts.iter()).all(|(opened, wanted)| opened == wanted)
            && key.trim() == parts[parts.len() - 1]
        {
            return Some(value.trim().to_string());
        }
    }
    None
}

/// A dotted-path string value without its HOCON quotes.
pub fn profile_string(text: &str, path: &str) -> Option<String> {
    profile_value(text, path).map(|value| value.trim_matches('"').to_string())
}

/// Deep-merge a document fragment into a document; a null in the fragment is
/// "no opinion" and never overwrites, matching the app's `deepMergeValues`.
pub fn merge_document(base: &mut serde_json::Value, patch: &serde_json::Value) {
    let (Some(base), Some(patch)) = (base.as_object_mut(), patch.as_object()) else {
        return;
    };
    for (key, value) in patch {
        match base.get_mut(key) {
            Some(slot) => {
                if value.is_object() && slot.is_object() {
                    merge_document(slot, value);
                } else if !value.is_null() {
                    *slot = value.clone();
                }
            }
            None => {
                base.insert(key.clone(), value.clone());
            }
        }
    }
}
