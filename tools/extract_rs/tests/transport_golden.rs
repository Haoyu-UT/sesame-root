//! Byte parity of the Rust transport renderer against the Kotlin resolver's
//! output (`AndroidProfileConfigController.nativeDocumentFor`) for generated
//! profiles. The fixtures are frozen pairs:
//!   <case>.document.json — the extractor's `--document-out` JSON
//!   <case>.golden.json   — Kotlin `nativeDocumentFor` bytes for that document
//! The filename prefix before `__` is the device codename (`nodevice` = null).

use std::path::PathBuf;

use ghostlock_extract::document::Node;
use ghostlock_extract::transport;

#[test]
fn transport_documents_match_the_kotlin_goldens() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/transport");
    let mut cases: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.ends_with(".document.json"))
        })
        .collect();
    cases.sort();
    assert!(!cases.is_empty(), "no transport golden fixtures");
    for document_path in cases {
        let name = document_path.file_name().unwrap().to_string_lossy().into_owned();
        let prefix = name.split("__").next().unwrap();
        let device = (prefix != "nodevice").then_some(prefix);
        let golden_path = PathBuf::from(document_path.to_string_lossy().replace(
            ".document.json",
            ".golden.json",
        ));
        let text = std::fs::read_to_string(&document_path).unwrap();
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        let node = Node::from_json(&value);
        let got = transport::transport_json(&node, device).unwrap();
        let golden = std::fs::read_to_string(&golden_path).unwrap();
        if got != golden {
            let mismatch = got
                .lines()
                .zip(golden.lines())
                .position(|(left, right)| left != right);
            panic!(
                "{name}: transport document differs (first differing line: {mismatch:?}; got {} bytes, golden {} bytes)",
                got.len(),
                golden.len()
            );
        }
    }
}
