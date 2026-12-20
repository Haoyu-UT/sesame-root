//! The `--verify-profile` verification command: one validator for the extractor
//! CLI, the app pre-flight and the golden-profile ship tool.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_ghostlock-extract")
}

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/transport")
        .join(name)
}

fn asset(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../app/src/main/assets/kernel_profiles")
        .join(name)
}

fn run(args: &[&str], stdin: Option<&str>) -> (i32, String, String) {
    let mut command = Command::new(binary());
    command
        .arg("--verify-profile")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().expect("spawn extractor");
    if let Some(text) = stdin {
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(text.as_bytes())
            .unwrap();
    }
    let out = child.wait_with_output().expect("run extractor");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn json(text: &str) -> serde_json::Value {
    serde_json::from_str(text).unwrap_or_else(|err| panic!("not JSON: {err}\n{text}"))
}

#[test]
fn a_bundled_hocon_profile_passes() {
    let path = asset("5.15.178-android13-8-00006-g0c6055fd2d8b-ab13363910.conf");
    let (code, stdout, stderr) = run(
        &[
            path.to_str().unwrap(),
            "--format",
            "json",
            "--soc-family",
            "qcom",
            "--device",
            "lion",
        ],
        None,
    );
    assert_eq!(code, 0, "stderr: {stderr}\nstdout: {stdout}");
    let report = json(&stdout);
    assert_eq!(report["valid"], true);
    assert_eq!(report["errors"].as_array().unwrap().len(), 0);
    assert_eq!(report["requires_w1"], true);
    assert_eq!(report["pipeline_order"][0], "dirtyfrag");
}

#[test]
fn a_null_stride_w1_profile_is_refused_unless_allowed() {
    let path = fixture("diting__5.10.236.document.json");
    let (code, stdout, stderr) = run(
        &[
            path.to_str().unwrap(),
            "--format",
            "json",
            "--soc-family",
            "qcom",
            "--device",
            "diting",
        ],
        None,
    );
    assert_eq!(code, 1, "stderr: {stderr}");
    let report = json(&stdout);
    assert_eq!(report["valid"], false);
    assert!(report["errors"]
        .as_array()
        .unwrap()
        .iter()
        .any(|error| error["path"] == "kernel.heap.stride"));

    let (code, stdout, stderr) = run(
        &[
            path.to_str().unwrap(),
            "--format",
            "json",
            "--soc-family",
            "qcom",
            "--device",
            "diting",
            "--allow-null-stride",
        ],
        None,
    );
    assert_eq!(code, 0, "stderr: {stderr}\nstdout: {stdout}");
    assert_eq!(json(&stdout)["valid"], true);
}

#[test]
fn the_platform_pair_rule_uses_soc_family_and_device() {
    let path = fixture("diting__5.10.236.document.json");
    let (code, stdout, _) = run(
        &[
            path.to_str().unwrap(),
            "--format",
            "json",
            "--soc-family",
            "mtk",
            "--device",
            "diting",
            "--allow-null-stride",
        ],
        None,
    );
    assert_eq!(code, 1);
    let report = json(&stdout);
    let paths: Vec<&str> = report["errors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|error| error["path"].as_str().unwrap())
        .collect();
    assert!(paths.contains(&"devices.<id>.phys.load"), "{paths:?}");
    assert!(paths.contains(&"devices.<id>.phys.offset"), "{paths:?}");

    let (code, stdout, _) = run(
        &[
            path.to_str().unwrap(),
            "--format",
            "json",
            "--soc-family",
            "qcom",
            "--device",
            "diting",
            "--allow-null-stride",
        ],
        None,
    );
    assert_eq!(code, 0, "{stdout}");

    let (code, stdout, _) = run(
        &[
            path.to_str().unwrap(),
            "--format",
            "json",
            "--soc-family",
            "qcom",
            "--device",
            "not-diting",
            "--allow-null-stride",
        ],
        None,
    );
    assert_eq!(code, 1);
    let report = json(&stdout);
    assert!(report["errors"]
        .as_array()
        .unwrap()
        .iter()
        .any(|error| error["path"] == "devices"));
}

#[test]
fn stdin_json_is_accepted_and_reports_schema_errors() {
    let (code, stdout, stderr) = run(
        &["-", "--format", "json"],
        Some(r#"{"schema_version":2,"release":"x","devices":null,"kernel":null,"ghostlock":null,"timer":null}"#),
    );
    assert_eq!(code, 1, "stderr: {stderr}");
    let report = json(&stdout);
    let schema = report["errors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|error| error["path"] == "schema_version")
        .expect("schema_version error");
    assert_eq!(
        schema["message"],
        "unsupported profile schema 2; this build reads schema 4"
    );
}

#[test]
fn stdin_hocon_is_accepted() {
    let document = r#"
schema_version = 4
release = "5.10.1-test"
devices = null
kernel {
  image_base = null
  symbols = null
  struct = null
  heap = null
  dirtyfrag = null
  kdp = false
}
ghostlock = null
timer = null
"#;
    let (code, stdout, stderr) = run(&["-", "--format", "json"], Some(document));
    assert_eq!(code, 1, "stderr: {stderr}");
    let report = json(&stdout);
    assert!(report["errors"]
        .as_array()
        .unwrap()
        .iter()
        .any(|error| error["message"] == "the profile selects no engine"));
}

#[test]
fn a_ship_time_module_document_validates_and_derives_module_order() {
    let document = r#"{
  "schema_version": 4,
  "release": "5.4.233-qgki-gbb70cde46897",
  "devices": null,
  "kernel": {
    "image_base": null, "symbols": null, "struct": null, "heap": null,
    "dirtyfrag": "unknown", "kdp": false
  },
  "ghostlock": {
    "syscall": null, "carrier": null, "anchor": null, "syscalls": null,
    "module": {
      "asset": "modules/5.4.233-qgki-gbb70cde46897.ko",
      "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "crcs": {"module_layout": "0x4e974a74"},
      "vendor_files": ["/vendor/lib64/libexample.so"]
    },
    "execution": null
  },
  "timer": null
}"#;
    let (code, stdout, stderr) = run(&["-", "--format", "json"], Some(document));
    assert_eq!(code, 0, "stderr: {stderr}\nstdout: {stdout}");
    let report = json(&stdout);
    assert_eq!(report["valid"], true);
    assert_eq!(report["pipeline_order"][0], "module");
    assert_eq!(report["requires_w1"], false);
}
