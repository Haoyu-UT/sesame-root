//! Image-derived cache object sizes against the test-kernel corpus.
//!
//! `sizeof(struct k_itimer | task_struct | cred)` is a compile-time constant in
//! the init function that creates the cache. The timer scan matches the
//! `kmem_cache_alloc` records by that request size, and the 5.10 `init_cred`
//! scan uses `sizeof(cred)` as its bound — so a release template for these
//! values is a heuristic that a vendor rebuild can invalidate (GitHub issue #12,
//! Honor X50: 280/4928 where the diting template says 264/4736).
//!
//! This test proves the derivation closes on every stored Image and matches
//! independent per-image oracles:
//!
//! - the entry's own `expect.*` line when it has one;
//! - otherwise BTF `sizeof(T)` — a corpus regression guard, not a domain
//!   equivalence (a vendor build may create a cache with a size other than
//!   `sizeof(T)`; iQOO 12 `cred_jar` is 184 vs 176). Such an entry must carry
//!   its own `expect.*` line instead of being averaged away;
//! - the entry's QEMU `runtime-*.txt` slab lines, which are the allocation
//!   side and the only oracle for entries without BTF: `cred_alloc_size` and
//!   the posix request must equal the slab object size, and the task request
//!   must not exceed it.
//!
//! It also runs over `corpus = excluded` entries, which is where vendor builds
//! live.
//!
//! ```text
//! GHOSTLOCK_IMAGE_DIR=../../../../test-kernels cargo test --test cache_sizes_ondevice
//! ```

use std::path::{Path, PathBuf};

use ghostlock_extract::boot::BootImage;
use ghostlock_extract::btf::Btf;
use ghostlock_extract::cache_sizes;
use ghostlock_extract::derive::relative_symbols;
use ghostlock_extract::kallsyms;
use ghostlock_extract::kallsyms_finder;

fn collect_images(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_images(&path, out);
        } else if path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("Image-"))
        {
            out.push(path);
        }
    }
}

/// A cache's `/proc/slabinfo` object size from the entry's QEMU runtime text.
/// This is the allocation side (`s->size`), independent of the image
/// disassembly and of BTF: it must equal `cred_alloc_size` and the
/// posix-timers request (which is not HW-cache aligned), and must bound the
/// task request from above.
fn runtime_slab(entry: &Path, cache: &str) -> Option<u64> {
    let entries = std::fs::read_dir(entry).ok()?;
    for file in entries.flatten() {
        let name = file.file_name();
        if !name.to_string_lossy().starts_with("runtime-") {
            continue;
        }
        let text = std::fs::read_to_string(file.path()).ok()?;
        for line in text.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 5 && parts[0] == "SLAB" && parts[1] == cache {
                return parts[4].parse().ok();
            }
        }
    }
    None
}

fn meta_expectation(entry: &Path, key: &str) -> Option<u64> {
    let text = std::fs::read_to_string(entry.join("meta.txt")).ok()?;
    text.lines().find_map(|line| {
        let (name, value) = line.split_once('=')?;
        if name.trim() != key {
            return None;
        }
        let value = value.trim();
        match value
            .strip_prefix("0x")
            .or_else(|| value.strip_prefix("0X"))
        {
            Some(hex) => u64::from_str_radix(hex, 16).ok(),
            None => value.parse().ok(),
        }
    })
}

#[test]
fn cache_sizes_close_and_match_the_entry_expectations() {
    let Some(image_dir) = std::env::var_os("GHOSTLOCK_IMAGE_DIR") else {
        eprintln!("skipping: GHOSTLOCK_IMAGE_DIR is not set");
        return;
    };
    let mut images = Vec::new();
    collect_images(Path::new(&image_dir), &mut images);
    images.sort();
    assert!(!images.is_empty(), "no Image-* under {image_dir:?}");

    let mut checked = 0usize;
    for image in &images {
        let boot = BootImage::load(image).expect("load image");
        let Some(release) = boot.release() else {
            eprintln!("skip {}: no release banner", image.display());
            continue;
        };
        let btf = boot.embedded_btf_at();
        let pair = btf.as_ref().map(|(offset, blob)| (*offset, blob.len()));
        let btf = btf.as_ref().map(|(_, blob)| Btf::new(blob)).transpose().ok().flatten();
        let ks = kallsyms_finder::recover(&boot.kernel, pair).expect("kallsyms");
        let base = kallsyms::unique(&ks.symbols, "_text").expect("_text");
        let (rel, sorted) = relative_symbols(&ks.symbols, base);
        let sizes = cache_sizes::derive(&boot.kernel, &rel, &sorted);
        let node = cache_sizes::node_offset(&boot.kernel, &rel, &sorted);
        let entry = image.parent().expect("image parent");

        assert!(
            sizes.posix_timers.is_some(),
            "{release}: posix_timers_cache size did not close"
        );
        assert!(
            sizes.task_struct.is_some() || sizes.task_struct_dynamic,
            "{release}: task_struct size did not close (and it is not the \
             arch_task_struct_size variable case)"
        );
        assert!(
            sizes.cred.is_some(),
            "{release}: cred_jar request size did not close"
        );
        if meta_expectation(entry, "expect.node_offset").is_some() {
            assert!(
                node.is_some(),
                "{release}: common_timer_create node offset did not close"
            );
        }

        /* The entry's own expectation wins (it records a vendor quirk); the
         * remaining fields are checked against BTF sizeof(T) as the corpus
         * regression oracle. `task_struct` is skipped on the dynamic case: the
         * image loads `arch_task_struct_size`, and the runtime value need not
         * equal the compiled BTF size. */
        let btf_size = |name: &str| btf.as_ref().and_then(|btf| btf.size(name)).map(u64::from);
        let task_oracle = if sizes.task_struct_dynamic {
            None
        } else {
            btf_size("task_struct")
        };
        for (key, got, oracle) in [
            ("expect.timer_object_size", sizes.posix_timers, btf_size("k_itimer")),
            ("expect.task_alloc_size", sizes.task_struct, task_oracle),
            ("expect.cred_request_size", sizes.cred, btf_size("cred")),
            ("expect.cred_alloc_size", sizes.cred_alloc, None),
            ("expect.node_offset", node, None),
        ] {
            if let Some(want) = meta_expectation(entry, key).or(oracle) {
                assert_eq!(
                    got,
                    Some(want),
                    "{release}: {key} expects {want}, derived {got:?}"
                );
            }
        }
        /* The QEMU runtime slab text is a second, independent witness (and
         * the only one for entries without BTF): the allocation-side object
         * size must agree with the derivation. */
        if let (Some(derived), Some(slab)) = (sizes.cred_alloc, runtime_slab(entry, "cred_jar")) {
            assert_eq!(
                derived, slab,
                "{release}: cred_alloc_size {derived} vs runtime cred_jar objsize {slab}"
            );
        }
        if let (Some(derived), Some(slab)) =
            (sizes.posix_timers, runtime_slab(entry, "posix_timers_cache"))
        {
            assert_eq!(
                derived, slab,
                "{release}: timer_object_size {derived} vs runtime posix_timers_cache objsize {slab}"
            );
        }
        if let (Some(derived), Some(slab)) =
            (sizes.task_struct, runtime_slab(entry, "task_struct"))
        {
            assert!(
                derived <= slab,
                "{release}: task_alloc_size {derived} exceeds the runtime task_struct objsize {slab}"
            );
        }
        eprintln!(
            "ok {release}: k_itimer={:?} task={:?}{} cred={:?}/{:?} node={:?}",
            sizes.posix_timers,
            sizes.task_struct,
            if sizes.task_struct_dynamic { " (dynamic)" } else { "" },
            sizes.cred,
            sizes.cred_alloc,
            node
        );
        checked += 1;
    }
    assert!(checked > 0, "no image carried a release banner");
}

/// The known vendor quirk: iQOO 12 6.1.145 creates `cred_jar` with 184 while
/// BTF `sizeof(struct cred)` is 176 (`prepare_creds` copies 176). The two facts
/// live on different domains; the timer block must carry the create size and
/// must not be withheld. The Image is user material and gitignored, so the
/// test skips when the bytes are absent.
#[test]
fn a_vendor_allocator_size_is_not_vetoed_by_btf() {
    let default = Path::new(env!("CARGO_MANIFEST_DIR")).join(
        "../../../../external/port/iqoo12-timer-vrko-2026-12-09/images/iqoo12-6.1.145-Image",
    );
    let image = std::env::var_os("GHOSTLOCK_QUIRK_IMAGE")
        .map(PathBuf::from)
        .unwrap_or(default);
    if !image.exists() {
        eprintln!("skipping: no quirk image at {}", image.display());
        return;
    }
    let boot = BootImage::load(&image).expect("load quirk image");
    let (btf_offset, blob) = boot.embedded_btf_at().expect("quirk image has BTF");
    let btf = Btf::new(&blob).expect("parse BTF");
    let ks = kallsyms_finder::recover(&boot.kernel, Some((btf_offset, blob.len())))
        .expect("kallsyms");
    let base = kallsyms::unique(&ks.symbols, "_text").expect("_text");
    let (rel, sorted) = relative_symbols(&ks.symbols, base);

    let sizes = cache_sizes::derive(&boot.kernel, &rel, &sorted);
    assert_eq!(sizes.cred, Some(184), "the image creates cred_jar with 184");
    assert_eq!(sizes.cred_alloc, Some(192), "HW-cache-aligned stride");
    assert_eq!(btf.size("cred"), Some(176), "BTF is right about the struct");

    let analysis = ghostlock_extract::timer::derive::analyze(
        &boot.kernel,
        boot.release(),
        &ks,
        Some(&btf),
        &ghostlock_extract::timer::Options::default(),
    )
    .expect("timer analysis");
    let derived = analysis.sizes.expect("timer sizes are emitted");
    assert_eq!(
        derived.cred_req, 184,
        "the timer block carries the allocator create size"
    );
    assert!(
        !analysis.suspect.contains_key("cred_request_size"),
        "a layout-vs-allocator difference is not suspect: {:?}",
        analysis.suspect
    );
    assert!(
        analysis
            .warnings
            .iter()
            .any(|warning| warning.contains("cred_request_size")
                && warning.contains("layout fact")),
        "the cross-domain difference is explained, not hidden: {:?}",
        analysis.warnings
    );
    assert_eq!(
        analysis.sources.get("cred_request_size"),
        Some(&ghostlock_extract::timer::facts::Source::Image)
    );
}
