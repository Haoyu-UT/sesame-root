//! The root-manager handoff resolver: one rule core for the app and the CLI.
//!
//! The front ends (the Android app via PackageManager, the CLI via
//! `pm list packages`) supply a manifest of the installed packages and their
//! APK / native-lib locations; this module scans the payloads, derives the
//! device KMI, applies the feasibility rules and returns the ordered attempt
//! list. The rules are the ones the app used to carry in Kotlin
//! (`ManagerScanner` + `HandoffResolver`).

use crate::apk_zip;
use crate::cut::Prompter;
use crate::error::{ExtractError, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

/// Built-in KernelSU-family managers, priority order.
pub const BUILTIN: &[&str] = &[
    "me.weishu.kernelsu.pr",
    "me.weishu.kernelsu",
    "com.rifsxd.ksunext",
    "com.resukisu.resukisu",
    "org.bakasu.bakasu",
    "com.kowx712.supermanager",
];
/// Known managers probed directly but not in the built-in priority list.
pub const EXTRA: &[&str] = &["com.sukisu.ultra"];
/// The Magisk manager packages, official first then the common alpha fork.
pub const MAGISK_PACKAGES: &[&str] = &["com.topjohnwu.magisk", "io.github.vvb2060.magisk"];
/// Required Magisk native libs: logical name and the APK/native-dir filename.
const MAGISK_REQUIRED: &[(&str, &str)] = &[
    ("magisk", "libmagisk.so"),
    ("magiskinit", "libmagiskinit.so"),
    ("magiskpolicy", "libmagiskpolicy.so"),
];
const MAX_SCAN_BYTES: u64 = 64 * 1024 * 1024;
const MAX_KMI_CHARS: usize = 32;
const MEMBER_SEP: &str = "!/";

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ManifestPackage {
    pub name: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub apk_path: Option<String>,
    #[serde(default)]
    pub split_apks: Vec<String>,
    #[serde(default)]
    pub native_lib_dir: Option<String>,
    #[serde(default)]
    pub system: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct HandoffManifest {
    pub release: String,
    #[serde(default)]
    pub vendor_modules_dir: Option<String>,
    #[serde(default)]
    pub stored_choice: Option<String>,
    #[serde(default)]
    pub self_package: Option<String>,
    #[serde(default)]
    pub packages: Vec<ManifestPackage>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HandoffTargetOut {
    pub kind: String,
    pub package: String,
    pub label: String,
    /// The payload origin: the ksud path or `<apk>!/lib/arm64-v8a/<member>`
    /// spec for KSU, the native-lib directory for Magisk. The caller stages it
    /// for its own uid before writing the wire list.
    pub source: String,
    pub kmi: Option<String>,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct HandoffVerdictOut {
    pub kind: String,
    pub package: String,
    pub label: String,
    pub path: Option<String>,
    pub kmis: Vec<String>,
    pub missing: Vec<String>,
    pub suitable: bool,
    pub kmi: Option<String>,
    pub feasible: bool,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CurrentKmiOut {
    pub value: Option<String>,
    pub source: String,
    pub failure: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HandoffReport {
    pub release: String,
    pub current_kmi: CurrentKmiOut,
    pub verdicts: Vec<HandoffVerdictOut>,
    pub feasible: Vec<HandoffTargetOut>,
}

#[derive(Debug, Clone, Default)]
struct Tokens {
    late_load: bool,
    allow_shell: bool,
    capsule: bool,
    bootstrap: bool,
    kernel_ko: bool,
    brand: bool,
    supported_kmis: bool,
}

impl Tokens {
    fn ksud_like(&self) -> bool {
        self.late_load || self.capsule || self.bootstrap || (self.brand && self.kernel_ko)
    }
}

#[derive(Debug, Clone)]
struct KsuCandidate {
    package: String,
    label: String,
    path: Option<String>,
    builtin: bool,
    late_load: bool,
    allow_shell: bool,
    supported_kmis: bool,
    kmis: Vec<String>,
}

impl KsuCandidate {
    fn suitable(&self) -> bool {
        self.path.is_some()
            && self.late_load
            && self.allow_shell
            && (!self.kmis.is_empty() || self.supported_kmis)
    }

    fn verdict(&self) -> String {
        if self.path.is_none() {
            "installed; no late-load-capable ksud in its libs".to_string()
        } else if self.suitable() && !self.kmis.is_empty() {
            format!(
                "static late-load candidate, {} KMI asset(s)",
                self.kmis.len()
            )
        } else if self.suitable() {
            "static late-load candidate, no KMI assets".to_string()
        } else {
            "not suitable".to_string()
        }
    }
}

#[derive(Debug, Clone)]
struct MagiskCandidate {
    package: String,
    label: String,
    native_lib_dir: Option<String>,
    missing: Vec<String>,
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if haystack.len() < needle.len() {
        return false;
    }
    let first = needle[0];
    let last_start = haystack.len() - needle.len();
    let mut at = 0usize;
    while at <= last_start {
        if haystack[at] == first && &haystack[at..at + needle.len()] == needle {
            return true;
        }
        at += 1;
    }
    false
}

fn u16le(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

fn u32le(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

fn u64le(bytes: &[u8], at: usize) -> u64 {
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&bytes[at..at + 8]);
    u64::from_le_bytes(raw)
}

/// ELF, little-endian aarch64, ET_DYN + PT_INTERP (PIE) or ET_EXEC.
fn is_executable_shaped(bytes: &[u8]) -> bool {
    if bytes.len() < 64 {
        return false;
    }
    let head = &bytes[..bytes.len().min(4096)];
    if &head[0..4] != b"\x7fELF" {
        return false;
    }
    if head[5] != 1 {
        return false;
    }
    let kind = u16le(head, 16);
    if u16le(head, 18) != 183 {
        return false;
    }
    if kind == 2 {
        return true;
    }
    if kind != 3 {
        return false;
    }
    let phoff = u64le(head, 32);
    let phentsize = u16le(head, 54) as u64;
    let phnum = u16le(head, 56) as u64;
    let mut index = 0u64;
    while index < phnum && index < 64 {
        let offset = phoff + index * phentsize;
        if offset + 4 > head.len() as u64 {
            break;
        }
        if u32le(head, offset as usize) == 3 {
            return true;
        }
        index += 1;
    }
    false
}

fn collect_kmis(bytes: &[u8], out: &mut Vec<String>) {
    let suffix = b"_kernelsu.ko";
    let tail = regex::bytes::Regex::new(r"android[0-9]+-[0-9]+\.[0-9]+$")
        .expect("KMI tail regex");
    if bytes.len() < suffix.len() {
        return;
    }
    let mut at = 0usize;
    while at + suffix.len() <= bytes.len() {
        if &bytes[at..at + suffix.len()] == suffix {
            let begin = at.saturating_sub(MAX_KMI_CHARS);
            let window = &bytes[begin..at];
            if let Some(found) = tail.find(window) {
                let name = String::from_utf8_lossy(found.as_bytes()).into_owned();
                if !out.iter().any(|existing| existing == &name) {
                    out.push(name);
                }
            }
            at += suffix.len();
        } else {
            at += 1;
        }
    }
}

fn scan_payload(bytes: &[u8]) -> (Tokens, Vec<String>) {
    let tokens = Tokens {
        late_load: contains_subslice(bytes, b"late-load"),
        allow_shell: contains_subslice(bytes, b"--allow-shell")
            || contains_subslice(bytes, b"allow_shell"),
        capsule: contains_subslice(bytes, b"KSULKM1"),
        bootstrap: contains_subslice(bytes, b"ksu_bootstrap"),
        kernel_ko: contains_subslice(bytes, b"kernelsu.ko"),
        brand: contains_subslice(bytes, b"KernelSU"),
        supported_kmis: contains_subslice(bytes, b"supported-kmis"),
    };
    let mut kmis = Vec::new();
    collect_kmis(bytes, &mut kmis);
    (tokens, kmis)
}

fn is_probed(name: &str) -> bool {
    BUILTIN.contains(&name) || EXTRA.contains(&name)
}

fn is_builtin(name: &str) -> bool {
    BUILTIN.contains(&name)
}

fn candidate_from(
    package: &str,
    label: &str,
    path: String,
    bytes: &[u8],
) -> Option<KsuCandidate> {
    if !is_executable_shaped(bytes) {
        return None;
    }
    let (tokens, kmis) = scan_payload(bytes);
    if !tokens.ksud_like() {
        return None;
    }
    Some(KsuCandidate {
        package: package.to_string(),
        label: label.to_string(),
        path: Some(path),
        builtin: is_builtin(package),
        late_load: tokens.late_load,
        allow_shell: tokens.allow_shell,
        supported_kmis: tokens.supported_kmis,
        kmis,
    })
}

fn candidates_for(package: &ManifestPackage) -> Vec<KsuCandidate> {
    let label = if package.label.is_empty() {
        package.name.as_str()
    } else {
        package.label.as_str()
    };
    let mut out = Vec::new();
    let mut ksud_found = false;
    if let Some(dir) = package.native_lib_dir.as_deref() {
        let mut files: Vec<_> = fs::read_dir(dir)
            .map(|read| read.flatten().map(|entry| entry.path()).collect())
            .unwrap_or_default();
        files.sort();
        for file in files {
            let Ok(meta) = fs::metadata(&file) else {
                continue;
            };
            if !meta.is_file() || meta.len() > MAX_SCAN_BYTES {
                continue;
            }
            let Ok(bytes) = fs::read(&file) else {
                continue;
            };
            let spec = file.to_string_lossy().into_owned();
            if let Some(candidate) = candidate_from(&package.name, label, spec, &bytes) {
                out.push(candidate);
                ksud_found = true;
            }
        }
    }
    if !ksud_found && is_probed(&package.name) {
        let mut apks: Vec<String> = Vec::new();
        if let Some(apk) = package.apk_path.as_deref() {
            apks.push(apk.to_string());
        }
        apks.extend(package.split_apks.iter().cloned());
        for apk in apks {
            let Ok(entries) = apk_zip::entries(Path::new(&apk)) else {
                continue;
            };
            for entry in entries {
                if !entry.name.starts_with("lib/arm64-v8a/") {
                    continue;
                }
                if entry.uncompressed_size == 0 || entry.uncompressed_size > MAX_SCAN_BYTES {
                    continue;
                }
                let Ok(bytes) = apk_zip::read_member(Path::new(&apk), &entry, MAX_SCAN_BYTES)
                else {
                    continue;
                };
                let spec = format!("{apk}{MEMBER_SEP}{}", entry.name);
                if let Some(candidate) = candidate_from(&package.name, label, spec, &bytes) {
                    out.push(candidate);
                    ksud_found = true;
                }
            }
        }
    }
    if !ksud_found && is_probed(&package.name) {
        out.push(KsuCandidate {
            package: package.name.clone(),
            label: label.to_string(),
            path: None,
            builtin: is_builtin(&package.name),
            late_load: false,
            allow_shell: false,
            supported_kmis: false,
            kmis: Vec::new(),
        });
    }
    out
}

fn apk_has(path: &str, member: &str) -> bool {
    apk_zip::entries(Path::new(path))
        .map(|entries| entries.iter().any(|entry| entry.name == member))
        .unwrap_or(false)
}

fn magisk_candidates(manifest: &HandoffManifest) -> Vec<MagiskCandidate> {
    let mut out = Vec::new();
    for package_name in MAGISK_PACKAGES {
        let Some(package) = manifest
            .packages
            .iter()
            .find(|package| &package.name == package_name)
        else {
            continue;
        };
        let label = if package.label.is_empty() {
            package.name.clone()
        } else {
            package.label.clone()
        };
        let missing: Vec<String> = MAGISK_REQUIRED
            .iter()
            .filter(|(logical, file)| {
                let extracted = package
                    .native_lib_dir
                    .as_deref()
                    .map(|dir| Path::new(dir).join(file).is_file())
                    .unwrap_or(false);
                let in_apk = package
                    .apk_path
                    .as_deref()
                    .map(|apk| apk_has(apk, &format!("lib/arm64-v8a/{file}")))
                    .unwrap_or(false);
                !(extracted || in_apk) && {
                    let _ = logical;
                    true
                }
            })
            .map(|(logical, _)| (*logical).to_string())
            .collect();
        out.push(MagiskCandidate {
            package: package.name.clone(),
            label,
            native_lib_dir: package.native_lib_dir.clone(),
            missing,
        });
    }
    out
}

/// KSU's `boot_patch::parse_kmi`: leftmost match of its regex,
/// `{android}-{major.minor}`.
pub fn parse_kmi(version: &str) -> Option<String> {
    let re = Regex::new(r"(.* )?(\d+\.\d+)(\S+)?(android\d+)(.*)").expect("kmi regex");
    let caps = re.captures(version)?;
    let kernel = caps.get(2)?.as_str();
    let android = caps.get(4)?.as_str();
    if kernel.is_empty() || android.is_empty() {
        return None;
    }
    Some(format!("{android}-{kernel}"))
}

/// KSU's `parse_kmi_from_modules`, read statically: the first `*.ko` (name
/// order) under the vendor module dir, its `vermagic=` value through the same
/// parser as the line `modinfo` would print.
fn vermagic_kmi(dir: &Path) -> Option<String> {
    let mut modules: Vec<_> = fs::read_dir(dir)
        .ok()?
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.is_file() && path.extension().and_then(|ext| ext.to_str()) == Some("ko")
        })
        .collect();
    modules.sort();
    let module = modules.first()?;
    if fs::metadata(module).ok()?.len() > MAX_SCAN_BYTES {
        return None;
    }
    let bytes = fs::read(module).ok()?;
    let needle = b"vermagic=";
    let at = bytes
        .windows(needle.len())
        .position(|window| window == needle)?
        + needle.len();
    let end = bytes[at..]
        .iter()
        .position(|byte| *byte == 0)
        .map(|len| at + len)
        .unwrap_or(bytes.len());
    let value = String::from_utf8_lossy(&bytes[at..end]);
    parse_kmi(&format!("vermagic: {value}"))
}

pub fn current_kmi(release: &str, vendor_modules_dir: Option<&str>) -> CurrentKmiOut {
    if let Some(kmi) = parse_kmi(release) {
        return CurrentKmiOut {
            value: Some(kmi),
            source: "uname".to_string(),
            failure: None,
        };
    }
    let dir = vendor_modules_dir.unwrap_or("/vendor/lib/modules");
    if let Some(kmi) = vermagic_kmi(Path::new(dir)) {
        return CurrentKmiOut {
            value: Some(kmi),
            source: "vermagic".to_string(),
            failure: None,
        };
    }
    CurrentKmiOut {
        value: None,
        source: "none".to_string(),
        failure: Some("Failed to get KMI from boot/modules".to_string()),
    }
}

struct Rule {
    feasible: bool,
    reason: String,
    kmi: Option<String>,
}

fn release_fallback(release: &str, current: Option<&str>) -> Rule {
    if let Some(current) = current {
        let line = current.split_once('-').map(|(_, rest)| rest).unwrap_or("");
        let major = line.split('.').next().and_then(|part| part.parse::<u32>().ok());
        let minor = line
            .split_once('.')
            .and_then(|(_, part)| part.split('.').next())
            .and_then(|part| part.parse::<u32>().ok());
        if let (Some(major), Some(minor)) = (major, minor) {
            if major < 5 || (major == 5 && minor < 10) {
                return Rule {
                    feasible: false,
                    reason: "kernel line <5.10 has no late-load module".to_string(),
                    kmi: None,
                };
            }
        }
        return Rule {
            feasible: true,
            reason: format!("release mirror (no KMI assets): {current}"),
            kmi: Some(current.to_string()),
        };
    }
    let version = release.split('-').next().unwrap_or(release);
    let mut parts = version.split('.');
    let major = parts.next().and_then(|part| part.parse::<u32>().ok());
    let minor = parts.next().and_then(|part| part.parse::<u32>().ok());
    let (major, minor) = match (major, minor) {
        (Some(major), Some(minor)) => (major, minor),
        _ => {
            return Rule {
                feasible: false,
                reason: "uname -r has no numeric <major>.<minor>".to_string(),
                kmi: None,
            }
        }
    };
    if major < 5 || (major == 5 && minor < 10) {
        return Rule {
            feasible: false,
            reason: "kernel line <5.10 has no late-load module".to_string(),
            kmi: None,
        };
    }
    let android_re = Regex::new(r"android[0-9]+").expect("android token regex");
    let Some(android) = android_re.find(release).map(|found| found.as_str().to_string()) else {
        return Rule {
            feasible: false,
            reason: "uname -r carries no android<NN> token".to_string(),
            kmi: None,
        };
    };
    let kmi = format!("{android}-{major}.{minor}");
    Rule {
        feasible: true,
        reason: format!("release fallback: {kmi}"),
        kmi: Some(kmi),
    }
}

fn ksu_rule(candidate: &KsuCandidate, release: &str, current: &CurrentKmiOut) -> Rule {
    if !candidate.kmis.is_empty() {
        let Some(kmi) = current.value.as_deref() else {
            return Rule {
                feasible: false,
                reason: current
                    .failure
                    .clone()
                    .unwrap_or_else(|| "Failed to get KMI from boot/modules".to_string()),
                kmi: None,
            };
        };
        if !candidate.kmis.iter().any(|listed| listed == kmi) {
            return Rule {
                feasible: false,
                reason: format!(
                    "provides {}; kernel is {kmi}",
                    candidate.kmis.join(", ")
                ),
                kmi: None,
            };
        }
        return Rule {
            feasible: true,
            reason: format!("provides {kmi}"),
            kmi: Some(kmi.to_string()),
        };
    }
    release_fallback(release, current.value.as_deref())
}

/// Resolve the manifest into the report: every verdict in detector order
/// (KSU candidates, then Magisk), and the feasible attempt order (the stored
/// choice's row first when feasible, the rest in detector order).
pub fn resolve(manifest: &HandoffManifest) -> HandoffReport {
    let current = current_kmi(&manifest.release, manifest.vendor_modules_dir.as_deref());
    let mut ksu_candidates: Vec<KsuCandidate> = Vec::new();
    for package in &manifest.packages {
        if manifest.self_package.as_deref() == Some(package.name.as_str()) {
            continue;
        }
        if package.system && !is_builtin(&package.name) {
            continue;
        }
        ksu_candidates.extend(candidates_for(package));
    }
    ksu_candidates.sort_by(|left, right| {
        (!left.suitable())
            .cmp(&!right.suitable())
            .then(left.kmis.is_empty().cmp(&right.kmis.is_empty()))
            .then((!left.builtin).cmp(&!right.builtin))
            .then(left.label.to_lowercase().cmp(&right.label.to_lowercase()))
    });
    let mut verdicts: Vec<HandoffVerdictOut> = Vec::new();
    for candidate in &ksu_candidates {
        let (feasible, reason, kmi) = if !candidate.suitable() {
            (false, candidate.verdict(), None)
        } else {
            let rule = ksu_rule(candidate, &manifest.release, &current);
            (rule.feasible, rule.reason, rule.kmi)
        };
        verdicts.push(HandoffVerdictOut {
            kind: "ksu".to_string(),
            package: candidate.package.clone(),
            label: candidate.label.clone(),
            path: candidate.path.clone(),
            kmis: candidate.kmis.clone(),
            missing: Vec::new(),
            suitable: candidate.suitable(),
            kmi,
            feasible,
            reason,
        });
    }
    for manager in magisk_candidates(manifest) {
        let feasible = manager.missing.is_empty();
        let reason = if feasible {
            "binaries present (magisk, magiskinit, magiskpolicy)".to_string()
        } else {
            format!(
                "native libs incomplete (missing {})",
                manager.missing.join(", ")
            )
        };
        verdicts.push(HandoffVerdictOut {
            kind: "magisk".to_string(),
            package: manager.package.clone(),
            label: manager.label.clone(),
            path: manager.native_lib_dir.clone(),
            kmis: Vec::new(),
            missing: manager.missing.clone(),
            suitable: feasible,
            kmi: None,
            feasible,
            reason,
        });
    }

    let mut feasible: Vec<HandoffTargetOut> = verdicts
        .iter()
        .filter(|verdict| verdict.feasible)
        .map(|verdict| HandoffTargetOut {
            kind: verdict.kind.clone(),
            package: verdict.package.clone(),
            label: verdict.label.clone(),
            source: verdict.path.clone().unwrap_or_default(),
            kmi: verdict.kmi.clone(),
            reason: verdict.reason.clone(),
        })
        .collect();
    if let Some(stored) = manifest.stored_choice.as_deref() {
        if let Some(index) = feasible
            .iter()
            .position(|target| target.package == stored)
        {
            if index > 0 {
                let chosen = feasible.remove(index);
                feasible.insert(0, chosen);
            }
        }
    }
    HandoffReport {
        release: manifest.release.clone(),
        current_kmi: current,
        verdicts,
        feasible,
    }
}

/// Resolve and, for an interactive caller with no stored choice and more than
/// one feasible target, ask which one to prefer (it moves to the head of the
/// attempt order; the rest keep detector order).
pub fn resolve_manifest(
    manifest: &HandoffManifest,
    prompter: &mut dyn Prompter,
    interactive: bool,
) -> Result<HandoffReport> {
    let mut report = resolve(manifest);
    let has_stored = manifest
        .stored_choice
        .as_deref()
        .is_some_and(|choice| !choice.trim().is_empty());
    if interactive && !has_stored && report.feasible.len() > 1 {
        let labels: Vec<String> = report
            .feasible
            .iter()
            .map(|target| {
                format!(
                    "{} {} ({}) — {}",
                    target.kind, target.label, target.package, target.reason
                )
            })
            .collect();
        let index = prompter.choose("Select handoff target:", &labels, 0)?;
        if index > 0 && index < report.feasible.len() {
            let chosen = report.feasible.remove(index);
            report.feasible.insert(0, chosen);
        }
    }
    Ok(report)
}

const MAGISK_NATIVE: &[(&str, &str)] = &[
    ("magisk", "libmagisk.so"),
    ("magiskinit", "libmagiskinit.so"),
    ("magiskpolicy", "libmagiskpolicy.so"),
    ("magiskboot", "libmagiskboot.so"),
    ("busybox", "libbusybox.so"),
    ("bootctl", "libbootctl.so"),
    ("init-ld", "libinit-ld.so"),
];
const MAGISK_REQUIRED_LOGICAL: &[&str] = &["magisk", "magiskinit", "magiskpolicy"];

/// One feasible target staged for the running uid (the wire's `source` is the
/// staged path now).
#[derive(Debug, Clone, Serialize)]
pub struct StagedTarget {
    pub kind: String,
    pub package: String,
    pub label: String,
    pub source: String,
    pub kmi: Option<String>,
    pub reason: String,
}

fn chmod_exec(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut permissions = fs::metadata(path)
        .map_err(|err| ExtractError::new(format!("{}: {err}", path.display())))?
        .permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(path, permissions)
        .map_err(|err| ExtractError::new(format!("{}: {err}", path.display())))
}

fn apk_member_bytes(apk: &str, member: &str) -> Option<Vec<u8>> {
    let entries = apk_zip::entries(Path::new(apk)).ok()?;
    let entry = entries.into_iter().find(|entry| entry.name == member)?;
    apk_zip::read_member(Path::new(apk), &entry, MAX_SCAN_BYTES).ok()
}

fn copy_payload(spec: &str, dest: &Path) -> Result<()> {
    if let Some((apk, member)) = spec.split_once(MEMBER_SEP) {
        let entries = apk_zip::entries(Path::new(apk))?;
        let entry = entries
            .iter()
            .find(|entry| entry.name == member)
            .ok_or_else(|| {
                ExtractError::new(format!("{apk}: no member {member}"))
            })?;
        let bytes = apk_zip::read_member(Path::new(apk), entry, MAX_SCAN_BYTES)?;
        fs::write(dest, bytes)
            .map_err(|err| ExtractError::new(format!("{}: {err}", dest.display())))?;
    } else {
        fs::copy(spec, dest).map_err(|err| {
            ExtractError::new(format!("{spec} -> {}: {err}", dest.display()))
        })?;
    }
    Ok(())
}

/// Stage every feasible target for this process: a ksud copy per KSU entry and
/// a Magisk libs directory per Magisk entry, under [stage_dir]. A target that
/// cannot be staged is dropped with a log line.
pub fn stage_targets(
    report: &HandoffReport,
    manifest: &HandoffManifest,
    stage_dir: &Path,
) -> Result<Vec<StagedTarget>> {
    fs::create_dir_all(stage_dir)
        .map_err(|err| ExtractError::new(format!("{}: {err}", stage_dir.display())))?;
    let mut out = Vec::new();
    for (index, target) in report.feasible.iter().enumerate() {
        if target.kind == "ksu" {
            let dest = stage_dir.join(format!("handoff-{index}-ksud"));
            match copy_payload(&target.source, &dest).and_then(|()| chmod_exec(&dest)) {
                Ok(()) => out.push(StagedTarget {
                    kind: "ksu".to_string(),
                    package: target.package.clone(),
                    label: target.label.clone(),
                    source: dest.to_string_lossy().into_owned(),
                    kmi: target.kmi.clone(),
                    reason: target.reason.clone(),
                }),
                Err(err) => eprintln!(
                    "handoff: dropped {} ({}: {err})",
                    target.package, target.source
                ),
            }
        } else if target.kind == "magisk" {
            let dest = stage_dir.join(format!("handoff-{index}-magisk"));
            let package = manifest
                .packages
                .iter()
                .find(|package| package.name == target.package);
            let native_dir = package.and_then(|package| package.native_lib_dir.as_deref());
            let mut apks: Vec<&str> = Vec::new();
            if let Some(package) = package {
                if let Some(apk) = package.apk_path.as_deref() {
                    apks.push(apk);
                }
                apks.extend(package.split_apks.iter().map(|apk| apk.as_str()));
            }
            let staged = (|| -> bool {
                if fs::create_dir_all(&dest).is_err() {
                    return false;
                }
                let mut staged_present: Vec<String> = Vec::new();
                for (name, lib) in MAGISK_NATIVE {
                    let file_dest = dest.join(name);
                    let copied = native_dir
                        .map(|dir| Path::new(dir).join(lib))
                        .filter(|path| path.is_file())
                        .map(|path| fs::copy(&path, &file_dest).is_ok())
                        .unwrap_or(false)
                        || apks
                            .iter()
                            .find_map(|apk| {
                                apk_member_bytes(apk, &format!("lib/arm64-v8a/{lib}"))
                            })
                            .map(|bytes| fs::write(&file_dest, bytes).is_ok())
                            .unwrap_or(false);
                    if copied {
                        let _ = chmod_exec(&file_dest);
                        staged_present.push((*name).to_string());
                    }
                }
                if let Some(bytes) = apks.iter().find_map(|apk| {
                    apk_member_bytes(apk, "lib/armeabi-v7a/libmagisk.so")
                }) {
                    let file_dest = dest.join("magisk32");
                    if fs::write(&file_dest, bytes).is_ok() {
                        let _ = chmod_exec(&file_dest);
                    }
                }
                MAGISK_REQUIRED_LOGICAL
                    .iter()
                    .all(|required| staged_present.iter().any(|name| name == required))
            })();
            if staged {
                out.push(StagedTarget {
                    kind: "magisk".to_string(),
                    package: target.package.clone(),
                    label: target.label.clone(),
                    source: dest.to_string_lossy().into_owned(),
                    kmi: None,
                    reason: target.reason.clone(),
                });
            } else {
                eprintln!(
                    "handoff: dropped {} (cannot stage the manager binaries)",
                    target.package
                );
            }
        }
    }
    Ok(out)
}

fn node_member<'a>(
    node: &'a crate::document::Node,
    key: &str,
) -> Option<&'a crate::document::Node> {
    if let crate::document::Node::Obj(entries) = node {
        entries
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value)
    } else {
        None
    }
}

fn node_set(node: &mut crate::document::Node, key: &str, value: crate::document::Node) {
    if let crate::document::Node::Obj(entries) = node {
        if let Some(slot) = entries.iter_mut().find(|(name, _)| name == key) {
            slot.1 = value;
        } else {
            entries.push((key.to_string(), value));
        }
    }
}

/// Write the staged attempt order into [run_path]'s `handoff.targets` (the
/// run contract's block), keeping the rest of the document intact.
pub fn apply_run(run_path: &Path, staged: &[StagedTarget]) -> Result<()> {
    use crate::document::Node;
    let text = fs::read_to_string(run_path)
        .map_err(|err| ExtractError::new(format!("{}: {err}", run_path.display())))?;
    let value: serde_json::Value = serde_json::from_str(&text)
        .map_err(|err| ExtractError::new(format!("{}: {err}", run_path.display())))?;
    let mut node = Node::from_json(&value);
    if matches!(node_member(&node, "endgame"), Some(Node::Str(endgame)) if endgame == "shell") {
        return Err(ExtractError::new(
            "the run document's endgame is shell; no handoff to apply",
        ));
    }
    let targets: Vec<Node> = staged
        .iter()
        .map(|target| {
            Node::Obj(vec![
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
            ])
        })
        .collect();
    node_set(
        &mut node,
        "handoff",
        Node::Obj(vec![("targets".to_string(), Node::Array(targets))]),
    );
    let rendered = crate::transport::render_canonical_json(&node);
    fs::write(run_path, rendered)
        .map_err(|err| ExtractError::new(format!("{}: {err}", run_path.display())))?;
    Ok(())
}

/// Parse a manifest from JSON text.
pub fn parse_manifest(text: &str) -> Result<HandoffManifest> {
    serde_json::from_str(text)
        .map_err(|err| ExtractError::new(format!("handoff manifest: {err}")))
}

pub fn report_json(report: &HandoffReport) -> Result<String> {
    serde_json::to_string_pretty(report)
        .map(|mut text| {
            text.push('\n');
            text
        })
        .map_err(|err| ExtractError::new(format!("handoff report: {err}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cut::DefaultPrompter;
    use std::path::PathBuf;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ghostlock-handoff-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn elf_payload(extra: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0u8; 4096];
        bytes[0..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 2;
        bytes[5] = 1;
        bytes[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        bytes[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
        bytes.extend_from_slice(extra);
        bytes
    }

    fn ksud_payload(kmis: &[&str], tokens: &str) -> Vec<u8> {
        let mut extra = format!("late-load\0--allow-shell\0KernelSU\0kernelsu.ko\0").into_bytes();
        extra.extend_from_slice(tokens.as_bytes());
        for kmi in kmis {
            extra.extend_from_slice(format!("\0{kmi}_kernelsu.ko\0").as_bytes());
        }
        elf_payload(&extra)
    }

    fn stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (name, data) in entries {
            let offset = out.len() as u32;
            let crc = {
                let mut crc = 0xffff_ffffu32;
                for byte in *data {
                    crc ^= *byte as u32;
                    for _ in 0..8 {
                        crc = if crc & 1 != 0 { (crc >> 1) ^ 0xedb88320 } else { crc >> 1 };
                    }
                }
                !crc
            };
            out.extend_from_slice(&0x04034b50u32.to_le_bytes());
            out.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(data);
            central.extend_from_slice(&0x02014b50u32.to_le_bytes());
            central.extend_from_slice(&[20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(name.len() as u16).to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }
        let cd_offset = out.len() as u32;
        out.extend_from_slice(&central);
        let cd_size = central.len() as u32;
        out.extend_from_slice(&0x06054b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    fn manifest_with(packages: Vec<ManifestPackage>, release: &str) -> HandoffManifest {
        HandoffManifest {
            release: release.to_string(),
            vendor_modules_dir: None,
            stored_choice: None,
            self_package: Some("com.sesame.app".to_string()),
            packages,
        }
    }

    fn pkg(name: &str, dir: &Path) -> ManifestPackage {
        ManifestPackage {
            name: name.to_string(),
            label: name.to_string(),
            apk_path: None,
            split_apks: Vec::new(),
            native_lib_dir: Some(dir.to_string_lossy().into_owned()),
            system: false,
        }
    }

    const DITING: &str = "5.10.236-android12-9-00003-gfb24cf99ad97-ab14313284";

    #[test]
    fn a_kernel_kmi_inside_the_asset_list_is_feasible() {
        let dir = temp_dir("asset-list");
        fs::write(dir.join("libksud.so"), ksud_payload(&["android12-5.10"], "")).unwrap();
        let manifest = manifest_with(vec![pkg("a", &dir)], DITING);
        let report = resolve(&manifest);
        assert_eq!(report.feasible.len(), 1);
        assert_eq!(report.feasible[0].kind, "ksu");
        assert_eq!(report.feasible[0].kmi.as_deref(), Some("android12-5.10"));
        assert_eq!(report.feasible[0].reason, "provides android12-5.10");
        assert!(report.feasible[0].source.ends_with("/libksud.so"));
        assert_eq!(report.current_kmi.value.as_deref(), Some("android12-5.10"));
        assert_eq!(report.current_kmi.source, "uname");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_kernel_kmi_outside_the_asset_list_is_refused() {
        let dir = temp_dir("kmi-outside");
        fs::write(dir.join("libksud.so"), ksud_payload(&["android12-5.10"], "")).unwrap();
        let manifest = manifest_with(vec![pkg("a", &dir)], "5.10.1-android11-9-test");
        let report = resolve(&manifest);
        assert!(report.feasible.is_empty());
        assert_eq!(
            report.verdicts[0].reason,
            "provides android12-5.10; kernel is android11-5.10"
        );
        assert!(report.verdicts[0].kmi.is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_failing_kmi_detection_keeps_ksus_message() {
        let dir = temp_dir("kmi-fail");
        fs::write(dir.join("libksud.so"), ksud_payload(&["android12-5.10"], "")).unwrap();
        let mut manifest = manifest_with(vec![pkg("a", &dir)], "custom");
        manifest.vendor_modules_dir = Some(dir.to_string_lossy().into_owned());
        let report = resolve(&manifest);
        assert!(report.feasible.is_empty());
        assert_eq!(
            report.verdicts[0].reason,
            "Failed to get KMI from boot/modules"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_payload_without_asset_names_falls_back_to_the_mirror() {
        let dir = temp_dir("mirror");
        /* supported-kmis is the suitability half when no KMI assets exist. */
        fs::write(
            dir.join("libksud.so"),
            ksud_payload(&[], "supported-kmis\0"),
        )
        .unwrap();
        let manifest = manifest_with(vec![pkg("a", &dir)], DITING);
        let report = resolve(&manifest);
        assert_eq!(report.feasible.len(), 1);
        assert_eq!(
            report.feasible[0].reason,
            "release mirror (no KMI assets): android12-5.10"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_mirror_refuses_a_kernel_line_below_5_10_and_bad_releases() {
        let dir = temp_dir("mirror-refuse");
        fs::write(
            dir.join("libksud.so"),
            ksud_payload(&[], "supported-kmis\0"),
        )
        .unwrap();
        let star = manifest_with(vec![pkg("a", &dir)], "5.4.233-qgki-gbb70cde46897");
        let report = resolve(&star);
        assert!(report.feasible.is_empty());
        assert_eq!(
            report.verdicts[0].reason,
            "kernel line <5.10 has no late-load module"
        );
        let custom = manifest_with(vec![pkg("a", &dir)], "custom");
        assert_eq!(
            resolve(&custom).verdicts[0].reason,
            "uname -r has no numeric <major>.<minor>"
        );
        let no_token = manifest_with(vec![pkg("a", &dir)], "5.10.246-gki-g3e27bf130358");
        assert_eq!(
            resolve(&no_token).verdicts[0].reason,
            "uname -r carries no android<NN> token"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_kmi_falls_back_to_a_vendor_modules_vermagic() {
        let dir = temp_dir("vermagic");
        fs::write(dir.join("libksud.so"), ksud_payload(&["android12-5.10"], "")).unwrap();
        let modules = dir.join("modules");
        fs::create_dir_all(&modules).unwrap();
        let mut ko = b"vermagic=5.10.236-android12-9-00003-gfb24cf99ad97".to_vec();
        ko.push(0);
        fs::write(modules.join("a.ko"), ko).unwrap();
        let mut manifest = manifest_with(vec![pkg("a", &dir)], "5.10.246-gki-g3e27bf130358");
        manifest.vendor_modules_dir = Some(modules.to_string_lossy().into_owned());
        let report = resolve(&manifest);
        assert_eq!(report.current_kmi.value.as_deref(), Some("android12-5.10"));
        assert_eq!(report.current_kmi.source, "vermagic");
        assert_eq!(report.feasible.len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_installed_but_unsuitable_manager_is_a_row() {
        let dir = temp_dir("unsuitable");
        let manifest = manifest_with(vec![pkg("me.weishu.kernelsu", &dir)], DITING);
        let report = resolve(&manifest);
        assert!(report.feasible.is_empty());
        assert_eq!(report.verdicts.len(), 1);
        assert_eq!(report.verdicts[0].kind, "ksu");
        assert!(!report.verdicts[0].feasible);
        assert_eq!(
            report.verdicts[0].reason,
            "installed; no late-load-capable ksud in its libs"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_false_positive_without_the_late_load_interface_is_not_suitable() {
        let dir = temp_dir("false-positive");
        let mut bytes = elf_payload(b"KernelSU\0kernelsu.ko\0android12-5.10_kernelsu.ko\0");
        bytes[5] = 1;
        fs::write(dir.join("libx.so"), bytes).unwrap();
        let manifest = manifest_with(vec![pkg("com.example.app", &dir)], DITING);
        let report = resolve(&manifest);
        assert_eq!(report.verdicts.len(), 1);
        assert_eq!(report.verdicts[0].reason, "not suitable");
        assert!(!report.verdicts[0].suitable);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn apk_members_are_scanned_for_probed_packages() {
        let dir = temp_dir("apk-member");
        let apk = dir.join("base.apk");
        let payload = ksud_payload(&["android12-5.10"], "");
        fs::write(
            &apk,
            stored_zip(&[("lib/arm64-v8a/libksud.so", &payload)]),
        )
        .unwrap();
        let manifest = manifest_with(
            vec![ManifestPackage {
                name: "me.weishu.kernelsu".to_string(),
                label: "KernelSU".to_string(),
                apk_path: Some(apk.to_string_lossy().into_owned()),
                split_apks: Vec::new(),
                native_lib_dir: Some(dir.join("empty").to_string_lossy().into_owned()),
                system: false,
            }],
            DITING,
        );
        let report = resolve(&manifest);
        assert_eq!(report.feasible.len(), 1);
        assert_eq!(
            report.feasible[0].source,
            format!("{}!/lib/arm64-v8a/libksud.so", apk.display())
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn system_packages_are_skipped_and_self_is_skipped() {
        let dir = temp_dir("filter");
        fs::write(dir.join("libksud.so"), ksud_payload(&["android12-5.10"], "")).unwrap();
        let mut system = pkg("com.android.vendor", &dir);
        system.system = true;
        let mut selfpkg = pkg("com.sesame.app", &dir);
        selfpkg.system = false;
        let manifest = manifest_with(vec![system, selfpkg], DITING);
        let report = resolve(&manifest);
        assert!(report.verdicts.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn magisk_is_feasible_when_its_required_libs_are_present() {
        let dir = temp_dir("magisk");
        for lib in ["libmagisk.so", "libmagiskinit.so", "libmagiskpolicy.so"] {
            fs::write(dir.join(lib), b"x").unwrap();
        }
        let mut manifest = manifest_with(
            vec![ManifestPackage {
                name: "com.topjohnwu.magisk".to_string(),
                label: "Magisk".to_string(),
                apk_path: None,
                split_apks: Vec::new(),
                native_lib_dir: Some(dir.to_string_lossy().into_owned()),
                system: false,
            }],
            DITING,
        );
        let report = resolve(&manifest);
        assert_eq!(report.feasible.len(), 1);
        assert_eq!(report.feasible[0].kind, "magisk");
        assert_eq!(
            report.feasible[0].reason,
            "binaries present (magisk, magiskinit, magiskpolicy)"
        );
        fs::remove_file(dir.join("libmagiskpolicy.so")).unwrap();
        manifest.packages[0].label = "Magisk".to_string();
        let report = resolve(&manifest);
        assert!(report.feasible.is_empty());
        assert_eq!(
            report.verdicts[0].reason,
            "native libs incomplete (missing magiskpolicy)"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_stored_choice_moves_its_row_to_the_head() {
        let dir_a = temp_dir("choice-a");
        let dir_b = temp_dir("choice-b");
        fs::write(dir_a.join("libksud.so"), ksud_payload(&["android12-5.10"], "")).unwrap();
        fs::write(dir_b.join("libksud.so"), ksud_payload(&["android12-5.10"], "")).unwrap();
        let mut manifest = manifest_with(
            vec![pkg("aaa.manager", &dir_a), pkg("bbb.manager", &dir_b)],
            DITING,
        );
        let report = resolve(&manifest);
        assert_eq!(report.feasible[0].package, "aaa.manager");
        manifest.stored_choice = Some("bbb.manager".to_string());
        let report = resolve(&manifest);
        assert_eq!(report.feasible[0].package, "bbb.manager");
        assert_eq!(report.feasible[1].package, "aaa.manager");
        let _ = fs::remove_dir_all(&dir_a);
        let _ = fs::remove_dir_all(&dir_b);
    }

    #[test]
    fn an_interactive_runner_prompts_between_feasible_targets() {
        let dir_a = temp_dir("prompt-a");
        let dir_b = temp_dir("prompt-b");
        fs::write(dir_a.join("libksud.so"), ksud_payload(&["android12-5.10"], "")).unwrap();
        fs::write(dir_b.join("libksud.so"), ksud_payload(&["android12-5.10"], "")).unwrap();
        let manifest = manifest_with(
            vec![pkg("aaa.manager", &dir_a), pkg("bbb.manager", &dir_b)],
            DITING,
        );
        struct Pick(usize);
        impl Prompter for Pick {
            fn choose(&mut self, _title: &str, options: &[String], default: usize) -> Result<usize> {
                assert_eq!(options.len(), 2);
                let _ = default;
                Ok(self.0)
            }
        }
        let mut pick = Pick(1);
        let report = resolve_manifest(&manifest, &mut pick, true).unwrap();
        assert_eq!(report.feasible[0].package, "bbb.manager");
        let mut defaults = DefaultPrompter;
        let report = resolve_manifest(&manifest, &mut defaults, true).unwrap();
        assert_eq!(report.feasible[0].package, "aaa.manager");
        let _ = fs::remove_dir_all(&dir_a);
        let _ = fs::remove_dir_all(&dir_b);
    }

    #[test]
    fn parse_kmi_matches_the_manager_parser() {
        assert_eq!(
            parse_kmi("5.10.236-android12-9-00003-gfb24cf99ad97").as_deref(),
            Some("android12-5.10")
        );
        assert_eq!(parse_kmi("vermagic: 6.6.66-android15-8-gabc"), Some("android15-6.6".to_string()));
        assert_eq!(parse_kmi("custom"), None);
    }

    #[test]
    fn stage_and_apply_run_write_the_handoff_block() {
        let dir = temp_dir("apply");
        let ksu_dir = dir.join("ksu");
        fs::create_dir_all(&ksu_dir).unwrap();
        fs::write(ksu_dir.join("libksud.so"), ksud_payload(&["android12-5.10"], "")).unwrap();
        let magisk_dir = dir.join("magisk");
        fs::create_dir_all(&magisk_dir).unwrap();
        for lib in ["libmagisk.so", "libmagiskinit.so", "libmagiskpolicy.so"] {
            fs::write(magisk_dir.join(lib), b"x").unwrap();
        }
        let manifest = manifest_with(
            vec![
                pkg("me.weishu.kernelsu", &ksu_dir),
                ManifestPackage {
                    name: "com.topjohnwu.magisk".to_string(),
                    label: "Magisk".to_string(),
                    apk_path: None,
                    split_apks: Vec::new(),
                    native_lib_dir: Some(magisk_dir.to_string_lossy().into_owned()),
                    system: false,
                },
            ],
            DITING,
        );
        let report = resolve(&manifest);
        assert_eq!(report.feasible.len(), 2);
        let stage_dir = dir.join("stage");
        let staged = stage_targets(&report, &manifest, &stage_dir).unwrap();
        assert_eq!(staged.len(), 2);
        assert!(Path::new(&staged[0].source).is_file());
        assert!(Path::new(&staged[1].source).join("magiskpolicy").is_file());
        let run = dir.join("run.json");
        fs::write(
            &run,
            r#"{
  "schema_version": 4,
  "release": "5.10.236-test",
  "mode": "ghostlock",
  "endgame": "handoff",
  "backend": "libghostlock.so"
}"#,
        )
        .unwrap();
        apply_run(&run, &staged).unwrap();
        let value: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&run).unwrap()).unwrap();
        assert_eq!(value["endgame"], "handoff");
        assert_eq!(value["handoff"]["targets"][0]["kind"], "ksu");
        assert_eq!(value["handoff"]["targets"][0]["package"], "me.weishu.kernelsu");
        assert_eq!(value["handoff"]["targets"][0]["source"], staged[0].source);
        assert_eq!(value["handoff"]["targets"][0]["kmi"], "android12-5.10");
        assert_eq!(value["handoff"]["targets"][1]["kind"], "magisk");
        assert_eq!(value["handoff"]["targets"][1]["kmi"], serde_json::Value::Null);

        /* A shell-endgame run refuses a handoff block. */
        fs::write(
            &run,
            r#"{"schema_version":4,"release":"5.10.236-test","mode":"ghostlock","endgame":"shell"}"#,
        )
        .unwrap();
        assert!(apply_run(&run, &staged).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
