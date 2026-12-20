//! Golden store profiles: generation keeps every profile unchanged and emits
//! no warning line.
//!
//! ```text
//! GHOSTLOCK_IMAGE_DIR=../../../../test-kernels \
//!     cargo test --release --test golden_generation_ondevice -- --nocapture
//! ```
//!
//! The golden set is the store entries the app ships (`ship_golden_profiles.py`):
//! not `corpus = btf-only | codegen | excluded`, not a non-shipping provenance
//! candidate (`image-only`, `qemu-facts`), with an option superset, a feasible
//! native route or timer pipeline, and a device sidecar set. The invocation is
//! the app's generation pass: the maximal superset invocation plus `--anchor`
//! and `--feasible-out`, the flags `parseSource` passes.
//!
//! Two decisions are pinned here:
//! 1. **No existing profile changes.** For every golden entry the emitted
//!    option superset — whose `document` is the profile the app ships — equals
//!    the store's golden `options-<release>.json`.
//! 2. **No existing golden profile emits a warning line during generation.**
//!    The one decided exception is the `corpus = timer-only` goldens (kernels
//!    whose native chain is cut): the extractor's `warning: kernel already
//!    fixed the vulnerability …` is the real warning class and is allowed for
//!    those entries only, via that exact prefix. Every other warning is a
//!    test failure and needs a decision.

mod common;

use std::path::{Path, PathBuf};
use std::sync::Mutex;

fn corpus_kind(meta: &common::Meta) -> &str {
    meta.corpus
        .as_deref()
        .map(|value| value.split('#').next().unwrap_or("").trim())
        .unwrap_or("")
}

/// The store's golden-profile entries. Mirrors `ship_golden_profiles.py`.
fn golden_entries(root: &Path) -> Vec<common::Meta> {
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(root)
        .unwrap_or_else(|err| panic!("cannot read {}: {err}", root.display()))
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.is_dir() && path.join("meta.txt").is_file())
        .collect();
    dirs.sort();
    let mut out = Vec::new();
    for dir in dirs {
        let Some(meta) = common::parse_meta(&dir) else {
            continue;
        };
        if matches!(corpus_kind(&meta), "btf-only" | "codegen" | "excluded") {
            continue;
        }
        if matches!(
            meta.profile_provenance.as_deref(),
            Some("image-only" | "qemu-facts")
        ) {
            continue;
        }
        if (meta.image.is_none() && meta.boot_img.is_none()) || meta.devices.is_empty() {
            continue;
        }
        let options_path = common::options_path(&meta);
        let Ok(options_text) = std::fs::read_to_string(&options_path) else {
            continue;
        };
        let options: serde_json::Value = serde_json::from_str(&options_text)
            .unwrap_or_else(|err| panic!("{}: invalid golden options: {err}", meta.release));
        let feasible_route = options["routes"]
            .as_array()
            .is_some_and(|routes| routes.iter().any(|route| route["verdict"] == "feasible"));
        let feasible_timer = options["pipelines"].as_array().is_some_and(|pipelines| {
            pipelines
                .iter()
                .any(|entry| entry["pipeline"] == "timer" && entry["verdict"] == "feasible")
        });
        if !feasible_route && !feasible_timer {
            continue;
        }
        out.push(meta);
    }
    out
}

/// The decided warning allowances:
/// - a timer-only golden may carry the extractor's "kernel already fixed the
///   vulnerability" warning (the real warning class for a kernel whose native
///   chain is cut);
/// - a timer-only golden whose kernel belongs to a family with no verified
///   native layout (6.18: `kernel_layout_verified` is false) may carry the
///   "is unverified; no family-derived geometry will be emitted" warning: the
///   timer-only document carries no native route geometry, so the warning is
///   accurate and harmless (the 6.18.21 CPH2695 golden, issue #21);
/// - a golden whose store entry records the measured mm_struct stride (meta
///   `stride`, or a QEMU `SLAB mm_struct` runtime line — the store overlay
///   `ship_golden_profiles.py` applies) may carry the non-interactive
///   candidate-profile warning for `kernel.heap.stride`: the extractor
///   deliberately emits the stride null and the store supplies the measured
///   value at ship time. Every other warning is still a failure.
fn is_timer_only(meta: &common::Meta) -> bool {
    corpus_kind(meta) == "timer-only"
}

fn store_supplies_stride(meta: &common::Meta) -> bool {
    if meta.stride.is_some() {
        return true;
    }
    let Ok(entries) = std::fs::read_dir(&meta.dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !(name.starts_with("runtime-") && name.ends_with(".txt")) {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(entry.path()) else {
            continue;
        };
        for line in text.lines() {
            let mut parts = line.split_whitespace();
            if parts.next() == Some("SLAB") && parts.next() == Some("mm_struct") {
                return true;
            }
        }
    }
    false
}

fn allowed_warning(meta: &common::Meta, line: &str) -> bool {
    if is_timer_only(meta) && line.starts_with("warning: kernel already fixed the vulnerability") {
        return true;
    }
    if is_timer_only(meta)
        && line.starts_with("warning: ")
        && line.contains(" is unverified")
        && line.contains("no family-derived geometry will be emitted")
    {
        return true;
    }
    if store_supplies_stride(meta) {
        return line.starts_with("warning: candidate profile fails the app's run-time validation")
            || line == "warning:   kernel.heap.stride: missing: the chain needs W1, and the spray is sized by the measured stride"
            || line.starts_with("warning: pass --stride <bytes>");
    }
    false
}

#[test]
fn golden_generation_is_warning_free_and_profile_identical() {
    let Some(root) = std::env::var_os("GHOSTLOCK_IMAGE_DIR") else {
        eprintln!("skipping: GHOSTLOCK_IMAGE_DIR is not set");
        return;
    };
    let root = PathBuf::from(root);
    let entries = golden_entries(&root);
    assert!(
        !entries.is_empty(),
        "no golden-profile entry under {}",
        root.display()
    );
    let binary = env!("CARGO_BIN_EXE_ghostlock-extract");
    let workers = std::thread::available_parallelism()
        .map(|count| count.get())
        .unwrap_or(4)
        .min(16);
    let failures: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let checked = std::sync::atomic::AtomicUsize::new(0);
    let allowed = std::sync::atomic::AtomicUsize::new(0);

    common::par_for_each(&entries, workers, |meta| {
        let release = &meta.release;
        let golden_path = common::options_path(meta);
        let golden: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(&golden_path).unwrap_or_else(|err| {
                panic!("{release}: cannot read {}: {err}", golden_path.display())
            }),
        )
        .unwrap_or_else(|err| panic!("{release}: invalid golden options: {err}"));

        let out = std::env::temp_dir()
            .join(format!("gl-golden-{}-{}.json", std::process::id(), release));
        let feasible = out.with_extension("feasible.json");
        let run = common::run_generation(binary, meta, &out, &feasible);
        let mut entry_failures = Vec::new();
        if !matches!(run.exit, Some(0) | Some(7)) {
            entry_failures.push(format!(
                "{release}: extractor failed (exit {:?})\n{}",
                run.exit, run.stderr_all
            ));
        }
        match std::fs::read_to_string(&out) {
            Ok(text) => match serde_json::from_str::<serde_json::Value>(&text) {
                Ok(got) => {
                    if got != golden {
                        entry_failures.push(format!(
                            "{release}: generated profile/options document differs from the \
                             golden {}",
                            golden_path.display()
                        ));
                    }
                }
                Err(err) => entry_failures
                    .push(format!("{release}: generated options JSON invalid: {err}")),
            },
            Err(err) => entry_failures.push(format!("{release}: no generated options: {err}")),
        }
        let _ = std::fs::remove_file(&out);
        let _ = std::fs::remove_file(&feasible);

        for line in run.stderr_all.lines() {
            if !line.starts_with("warning:") {
                continue;
            }
            if allowed_warning(meta, line) {
                allowed.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                continue;
            }
            entry_failures.push(format!("{release}: generation emitted a warning: {line}"));
        }
        if !entry_failures.is_empty() {
            failures.lock().unwrap().extend(entry_failures);
        }
        checked.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    });

    let checked = checked.load(std::sync::atomic::Ordering::Relaxed);
    let allowed = allowed.load(std::sync::atomic::Ordering::Relaxed);
    let failures = failures.into_inner().unwrap();
    assert!(
        failures.is_empty(),
        "{} golden entries checked, {} allowed timer-only warning(s), {} failure(s):\n{}",
        checked,
        allowed,
        failures.len(),
        failures.join("\n")
    );
    eprintln!(
        "golden generation: {checked} entries, profiles identical, no unexpected warnings \
         ({allowed} allowed timer-only warning(s))"
    );
}
