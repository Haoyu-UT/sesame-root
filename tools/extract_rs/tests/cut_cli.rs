//! Command-line surface of `--cut-run` (the Rust profile cut and the run
//! document). The profile is a shipped schema-4 document with its release
//! rewritten to the host's `uname -r` so the identity check can run
//! off-device; the device identity and SoC family are supplied by the
//! `--device` / `--soc-family` flags.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_ghostlock-extract")
}

fn profile_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../app/src/main/assets/kernel_profiles")
}

fn host_release() -> String {
    let out = Command::new("uname").arg("-r").output().unwrap();
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn host_profile(name: &str) -> PathBuf {
    let source = profile_dir().join("5.10.236-android12-9-00003-gfb24cf99ad97-ab14313284.conf");
    let mut text = std::fs::read_to_string(source).unwrap();
    text = text.replace(
        "release = \"5.10.236-android12-9-00003-gfb24cf99ad97-ab14313284\"",
        &format!("release = \"{}\"", host_release()),
    );
    let path = std::env::temp_dir().join(format!("cut-cli-{name}-{}.conf", std::process::id()));
    std::fs::write(&path, text).unwrap();
    path
}

fn run_cut(profile: &PathBuf, out: &PathBuf, stdin: &str) -> std::process::Output {
    let mut child = Command::new(binary())
        .args([
            "--cut-run",
            profile.to_str().unwrap(),
            "--allow-pipeline",
            "ghostlock",
            "--mode",
            "ghostlock",
            "--endgame",
            "handoff",
            "--device",
            "diting",
            "--soc-family",
            "qcom",
            "--include-dir",
            profile_dir().to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(stdin.as_bytes()).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn help_lists_the_cut_run_flag() {
    let out = Command::new(binary()).arg("--help").output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("--cut-run"), "{text}");
    assert!(text.contains("--include-dir"), "{text}");
}

#[test]
fn resolves_with_defaults_from_empty_stdin() {
    let profile = host_profile("defaults");
    let out = std::env::temp_dir().join(format!("cut-cli-out-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&out);
    let result = run_cut(&profile, &out, "");
    assert_eq!(result.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&result.stderr));
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(stderr.contains("run cut: release="), "{stderr}");
    let json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    assert_eq!(json["mode"], "ghostlock");
    assert_eq!(json["backend"], "libghostlock.so");
    assert_eq!(json["endgame"], "handoff");
    assert_eq!(json["safe_mode"], false);
    assert_eq!(json["ghostlock"]["syscall"], "select_stack");
    assert_eq!(json["ghostlock"]["carrier"], "native");
    assert_eq!(json["ghostlock"]["anchor"]["scratch"], "0x2a3a600");
    assert_eq!(json["ghostlock"]["execution"]["race"]["route_wait_ms"], 30);
    let _ = std::fs::remove_file(&profile);
    let _ = std::fs::remove_file(&out);
}

#[test]
fn interactive_choices_select_route_and_lock_source() {
    let profile = host_profile("interactive");
    let out = std::env::temp_dir().join(format!("cut-cli-out-i-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&out);
    /* Route menu: select_stack, sigreturn -> 2. Lock menu: page_free,
     * anchor_page, page -> 3. The single carrier needs no prompt. */
    let result = run_cut(&profile, &out, "2\n3\n");
    assert_eq!(result.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&result.stderr));
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(stderr.contains("Select route (syscall):"), "{stderr}");
    assert!(stderr.contains("Select lock source:"), "{stderr}");
    let json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    assert_eq!(json["ghostlock"]["syscall"], "sigreturn");
    assert_eq!(json["ghostlock"]["carrier"], "native");
    assert!(json["ghostlock"]["anchor"].is_null());
    let _ = std::fs::remove_file(&profile);
    let _ = std::fs::remove_file(&out);
}

#[test]
fn missing_stride_fails_validation_without_writing_output() {
    let profile = host_profile("nostride");
    let mut text = std::fs::read_to_string(&profile).unwrap();
    text = text.replace("stride = 960", "stride = null");
    std::fs::write(&profile, text).unwrap();
    let out = std::env::temp_dir().join(format!("cut-cli-out-n-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&out);
    let result = run_cut(&profile, &out, "");
    assert_eq!(result.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(stderr.contains("kernel.heap.stride"), "{stderr}");
    assert!(!out.exists(), "output must not be written on validation failure");
    let _ = std::fs::remove_file(&profile);
}

#[test]
fn release_mismatch_is_refused() {
    let source = profile_dir().join("5.10.236-android12-9-00003-gfb24cf99ad97-ab14313284.conf");
    let out = std::env::temp_dir().join(format!("cut-cli-out-m-{}.json", std::process::id()));
    let result = run_cut(&source, &out, "");
    assert_eq!(result.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(stderr.contains("wrong_image"), "{stderr}");
}
