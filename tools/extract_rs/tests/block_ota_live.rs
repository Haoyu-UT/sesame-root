//! Live range-read gates for BLOCK (non-A/B) OTA URL extraction.
//!
//! Ignored by default (`cargo test` stays offline). Run explicitly with:
//!   cargo test --release --features http --test block_ota_live -- --ignored --nocapture
//!
//! URLs are official vivo global OTA full-OTA links captured from public posts:
//! - PD2136F_EX (iQOO 9 India, BLOCK zip with `boot.img` and `firmware-update/` sidecars)
//! - PD2239 (Y100 India, BLOCK zip with only `boot.img` + `dtbo.img`)
//! - PD2239 incremental (BLOCK delta with `boot.img.p`, must be refused cleanly)
//! - PD2620F_EX (V80, A/B `payload.bin` zip — BLOCK helper must return Ok(None))

#![cfg(feature = "http")]

use sha2::{Digest, Sha256};
use std::path::PathBuf;

use ghostlock_extract::payload::try_extract_block_inputs;

const PD2136_FULL: &str = "https://in-sysup-akdl.vivoglobal.com/upgrade/upload/UpdateFiles/20260630210638b34abeb4c3097104eabd30da48650d4f.zip";
const Y100_FULL: &str = "http://in-sysup-ltdl.vivoglobal.com/upgrade/oem/files/202602101628450ef409f10a98d3d0d1c2ff78901d35b9.zip";
const Y100_INC: &str = "http://in-sysup-ltdl.vivoglobal.com/upgrade/oem/files/20260210160620e7d666849f7e574ec2220b04d32056db.zip";
const V80_AB_FULL: &str = "https://in-sysup-akdl.vivoglobal.com/upgrade/oem/files/2026112121302187ce71f30b16d2eb0ce42b9a9bf6be9b.zip";

fn work_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("block-ota-live-{tag}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn sha256_hex(path: &std::path::Path) -> String {
    let bytes = std::fs::read(path).unwrap();
    let digest = Sha256::digest(&bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
#[ignore = "live network gate"]
fn pd2136_block_url_extracts_boot_matching_published_sha256_and_sidecars() {
    let dir = work_dir("pd2136");
    let out = try_extract_block_inputs(PD2136_FULL, &dir)
        .expect("BLOCK extraction must succeed")
        .expect("PD2136 zip is a BLOCK zip");

    assert_eq!(std::fs::metadata(&out.boot).unwrap().len(), 100_663_296);
    assert_eq!(
        sha256_hex(&out.boot),
        "d9fada8182617563de5cc556e8d920414bc1a5b40fca97360385a08f757c7076",
        "extracted boot.img must match Kai04honey's published SHA-256"
    );
    assert!(
        out.vendor_boot.is_some(),
        "PD2136 zip carries vendor_boot.img"
    );
    assert!(out.dtbo.is_some(), "PD2136 zip carries dtbo.img");
    let xbl = out.xbl_config.expect("PD2136 zip carries xbl_config.elf");
    let load = ghostlock_extract::fdt::recover_kernel_phys_load(&xbl);
    eprintln!("PD2136 xbl_config kernel_phys_load = {load:?}");
    eprintln!("PD2136 boot.img SHA-256 verified OK, dir={}", dir.display());
}

fn kernel_banner_from_boot(boot: &std::path::Path) -> String {
    let raw = std::fs::read(boot).unwrap();
    assert_eq!(&raw[..8], b"ANDROID!", "boot.img magic");
    let kernel_size = u32::from_le_bytes(raw[8..12].try_into().unwrap()) as usize;
    let page_size = u32::from_le_bytes(raw[36..40].try_into().unwrap()) as usize;
    let kernel_blob = &raw[page_size..page_size + kernel_size];
    let image: Vec<u8> = if kernel_blob.starts_with(&[0x1f, 0x8b]) {
        let mut out = Vec::new();
        std::io::Read::read_to_end(&mut flate2::read::GzDecoder::new(kernel_blob), &mut out)
            .unwrap();
        out
    } else {
        kernel_blob.to_vec()
    };
    let needle = b"Linux version ";
    let pos = image
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("Linux version banner in kernel");
    let end = image[pos..pos + 200]
        .iter()
        .position(|b| *b == 0 || *b == b'\n')
        .unwrap_or(200);
    String::from_utf8_lossy(&image[pos..pos + end]).into_owned()
}

#[test]
#[ignore = "live network gate"]
fn y100_block_url_with_minimal_sidecars_extracts_boot_and_dtbo() {
    let dir = work_dir("y100");
    let out = try_extract_block_inputs(Y100_FULL, &dir)
        .expect("Y100 BLOCK extraction must succeed")
        .expect("Y100 zip is a BLOCK zip");
    assert_eq!(std::fs::metadata(&out.boot).unwrap().len(), 100_663_296);
    assert!(out.dtbo.is_some(), "Y100 zip carries dtbo.img");
    assert!(out.vendor_boot.is_none(), "Y100 zip has no vendor_boot.img");
    eprintln!(
        "Y100 banner: {}\ndir={}",
        kernel_banner_from_boot(&out.boot),
        dir.display()
    );
}

#[test]
#[ignore = "live network gate"]
fn y100_block_incremental_is_refused_cleanly() {
    let dir = work_dir("y100inc");
    let err = try_extract_block_inputs(Y100_INC, &dir)
        .expect_err("incremental BLOCK package must be refused");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("incremental BLOCK OTA"),
        "unexpected error: {msg}"
    );
}

#[test]
#[ignore = "live network gate"]
fn v80_ab_zip_returns_none_for_block_helper() {
    let dir = work_dir("v80ab");
    let got = try_extract_block_inputs(V80_AB_FULL, &dir).expect("A/B zip probing must not error");
    assert!(
        got.is_none(),
        "A/B payload.bin zip must stay on payload-extract path"
    );
}
