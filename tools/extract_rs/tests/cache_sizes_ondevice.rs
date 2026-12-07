//! Image-derived cache object sizes against the test-kernel corpus.
//!
//! `sizeof(struct k_itimer | task_struct | cred)` is a compile-time constant in
//! the init function that creates the cache. The timer scan matches the
//! `kmem_cache_alloc` records by that request size, and the 5.10 `init_cred`
//! scan uses `sizeof(cred)` as its bound — so a release template for these
//! values is a heuristic that a vendor rebuild can invalidate (GitHub issue #12,
//! Honor X50: 280/4928 where the diting template says 264/4736).
//!
//! This test proves the derivation closes on every stored Image and matches the
//! entry's own `expect.*` lines. It also runs over `corpus = excluded` entries,
//! which is where the vendor build lives.
//!
//! ```text
//! GHOSTLOCK_IMAGE_DIR=../../../../test-kernels cargo test --test cache_sizes_ondevice
//! ```

use std::path::{Path, PathBuf};

use ghostlock_extract::boot::BootImage;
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

        for (key, got) in [
            ("expect.timer_object_size", sizes.posix_timers),
            ("expect.task_alloc_size", sizes.task_struct),
            ("expect.cred_request_size", sizes.cred),
            ("expect.cred_alloc_size", sizes.cred_alloc),
            ("expect.node_offset", node),
        ] {
            if let Some(want) = meta_expectation(entry, key) {
                assert_eq!(
                    got,
                    Some(want),
                    "{release}: {key} expects {want}, derived {got:?}"
                );
            }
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
