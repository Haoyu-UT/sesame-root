//! Interactive generation runs the validator on the final document before it
//! is written (the `interactive_session.is_some()` caller in build_conf_profile).
//! Gated on GHOSTLOCK_IMAGE_DIR like the other corpus tests.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_ghostlock-extract")
}

#[test]
fn interactive_generation_validates_and_writes_the_profile() {
    let Some(root) = std::env::var_os("GHOSTLOCK_IMAGE_DIR") else {
        eprintln!("skipping: GHOSTLOCK_IMAGE_DIR is not set");
        return;
    };
    let dir = PathBuf::from(root).join("5.15.178-android13-8-00006-g0c6055fd2d8b-ab13363910");
    let boot = dir.join("boot.img");
    if !boot.is_file() {
        eprintln!("skipping: {} not on disk", boot.display());
        return;
    }
    let out = std::env::temp_dir().join(format!(
        "interactive-generation-{}.conf",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&out);
    let mut child = Command::new(binary())
        .args([
            boot.to_str().unwrap(),
            "--interactive",
            "--device",
            "lion",
            "--soc-family",
            "qcom",
            "--stride",
            "1024",
            "--out",
            out.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn extractor");
    /* Skip the xbl_config/uefi recommendations, then choose the safe anchor
     * lock source (2). The stride is supplied so it is not asked. */
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"\n\n2\n")
        .unwrap();
    let result = child.wait_with_output().expect("run extractor");
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert_eq!(result.status.code(), Some(0), "{stderr}");
    let text = std::fs::read_to_string(&out).expect("interactive profile written");
    assert!(text.contains("schema_version = 4"), "{text}");
    assert!(text.contains("stride = 1024"), "{text}");
    let _ = std::fs::remove_file(&out);
}
