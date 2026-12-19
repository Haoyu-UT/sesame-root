//! Command-line surface of the interactive generation session (no kernel
//! image needed: these exercise the flags and validation before any image is
//! read; the full prompt flows are covered by the unit tests in
//! `src/interactive.rs` and by the corpus/device runs).

use std::process::Command;

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_ghostlock-extract")
}

#[test]
fn help_lists_the_interactive_flags() {
    let out = Command::new(binary()).arg("--help").output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("--interactive"));
    assert!(text.contains("--interactive-protocol"));
    assert!(text.contains("--stride"));
    assert!(text.contains("--probe-binary"));
    assert!(text.contains("--lang"));
    assert!(text.contains("--interactive --out profile.conf"));
}

#[test]
fn interactive_requires_the_conf_format() {
    let out = Command::new(binary())
        .args(["missing.img", "--interactive", "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("--interactive requires --format conf"), "{err}");
}

#[test]
fn interactive_implies_the_conf_format() {
    let out = Command::new(binary())
        .args([
            "missing.img",
            "--interactive",
            "--device",
            "x",
            "--out",
            "/tmp/never-written.conf",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!err.contains("--interactive requires --format conf"), "{err}");
    assert!(err.contains("No such file"), "{err}");
}

#[test]
fn json_protocol_requires_an_output_path() {
    let out = Command::new(binary())
        .args([
            "missing.img",
            "--format",
            "conf",
            "--interactive",
            "--interactive-protocol",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("--interactive-protocol json requires --out"),
        "{err}"
    );
}

#[test]
fn stride_is_validated_before_the_image_is_read() {
    for bad in ["9", "9000"] {
        let out = Command::new(binary())
            .args(["missing.img", "--format", "conf", "--stride", bad])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("outside the plausible stride range"), "{err}");
    }
}

#[test]
fn invalid_lang_is_rejected_before_the_image_is_read() {
    let out = Command::new(binary())
        .args([
            "missing.img",
            "--format",
            "conf",
            "--interactive",
            "--lang",
            "klingon",
            "--out",
            "/tmp/never-written.conf",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("expected auto, en or zh-CN"), "{err}");
}
