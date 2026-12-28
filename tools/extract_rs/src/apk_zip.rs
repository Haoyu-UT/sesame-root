//! Minimal read-only ZIP reader for APK payload probing: list the archive's
//! entries from the central directory and read one member (stored or raw
//! deflate). No zip64, no encryption — sufficient for installed APKs.

use crate::error::{ExtractError, Result};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const EOCD_SIG: u32 = 0x06054b50;
const CD_SIG: u32 = 0x02014b50;
const LFH_SIG: u32 = 0x04034b50;

#[derive(Debug, Clone)]
pub struct ZipEntry {
    pub name: String,
    pub method: u16,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub local_offset: u64,
}

fn u16le(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

fn u32le(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

pub fn entries(path: &Path) -> Result<Vec<ZipEntry>> {
    let mut file = File::open(path)
        .map_err(|err| ExtractError::new(format!("{}: {err}", path.display())))?;
    let len = file
        .seek(SeekFrom::End(0))
        .map_err(|err| ExtractError::new(format!("{}: {err}", path.display())))?;
    if len < 22 {
        return Err(ExtractError::new(format!(
            "{}: not a zip archive",
            path.display()
        )));
    }
    let tail_len = len.min(65557);
    let mut tail = vec![0u8; tail_len as usize];
    file.seek(SeekFrom::Start(len - tail_len))
        .map_err(|err| ExtractError::new(format!("{}: {err}", path.display())))?;
    file.read_exact(&mut tail)
        .map_err(|err| ExtractError::new(format!("{}: {err}", path.display())))?;
    let mut eocd = None;
    let mut pos = tail.len();
    while pos >= 22 {
        pos -= 1;
        if pos + 22 <= tail.len() && u32le(&tail, pos) == EOCD_SIG {
            eocd = Some(pos);
            break;
        }
    }
    let eocd = eocd.ok_or_else(|| {
        ExtractError::new(format!("{}: no zip end-of-central-directory", path.display()))
    })?;
    let cd_entries = u16le(&tail, eocd + 10) as usize;
    let cd_size = u32le(&tail, eocd + 12) as u64;
    let cd_offset = u32le(&tail, eocd + 16) as u64;
    if cd_entries == 0 || cd_size == 0 || cd_offset >= len {
        return Ok(Vec::new());
    }
    if cd_size > 16 * 1024 * 1024 {
        return Err(ExtractError::new(format!(
            "{}: central directory too large",
            path.display()
        )));
    }
    let mut cd = vec![0u8; cd_size as usize];
    file.seek(SeekFrom::Start(cd_offset))
        .map_err(|err| ExtractError::new(format!("{}: {err}", path.display())))?;
    file.read_exact(&mut cd)
        .map_err(|err| ExtractError::new(format!("{}: {err}", path.display())))?;
    let mut out = Vec::new();
    let mut at = 0usize;
    while at + 46 <= cd.len() && u32le(&cd, at) == CD_SIG {
        let method = u16le(&cd, at + 10);
        let mut compressed_size = u32le(&cd, at + 20) as u64;
        let mut uncompressed_size = u32le(&cd, at + 24) as u64;
        let name_len = u16le(&cd, at + 28) as usize;
        let extra_len = u16le(&cd, at + 30) as usize;
        let comment_len = u16le(&cd, at + 32) as usize;
        let mut local_offset = u32le(&cd, at + 42) as u64;
        if at + 46 + name_len > cd.len() {
            break;
        }
        let name = String::from_utf8_lossy(&cd[at + 46..at + 46 + name_len]).into_owned();
        if compressed_size == 0xFFFF_FFFF
            || uncompressed_size == 0xFFFF_FFFF
            || local_offset == 0xFFFF_FFFF
        {
            // Zip64 entries are skipped: Android APKs this tool probes are
            // well under 4 GiB and use the 32-bit fields.
        } else {
            out.push(ZipEntry {
                name,
                method,
                compressed_size,
                uncompressed_size,
                local_offset,
            });
        }
        let _ = (&mut compressed_size, &mut uncompressed_size, &mut local_offset);
        at += 46 + name_len + extra_len + comment_len;
    }
    Ok(out)
}

pub fn read_member(path: &Path, entry: &ZipEntry, max: u64) -> Result<Vec<u8>> {
    if entry.uncompressed_size > max {
        return Err(ExtractError::new(format!(
            "{}: member {} exceeds the scan bound",
            path.display(),
            entry.name
        )));
    }
    let mut file = File::open(path)
        .map_err(|err| ExtractError::new(format!("{}: {err}", path.display())))?;
    file.seek(SeekFrom::Start(entry.local_offset))
        .map_err(|err| ExtractError::new(format!("{}: {err}", path.display())))?;
    let mut local = [0u8; 30];
    file.read_exact(&mut local)
        .map_err(|err| ExtractError::new(format!("{}: {err}", path.display())))?;
    if u32le(&local, 0) != LFH_SIG {
        return Err(ExtractError::new(format!(
            "{}: bad local header for {}",
            path.display(),
            entry.name
        )));
    }
    let name_len = u16le(&local, 26) as u64;
    let extra_len = u16le(&local, 28) as u64;
    file.seek(SeekFrom::Start(
        entry.local_offset + 30 + name_len + extra_len,
    ))
    .map_err(|err| ExtractError::new(format!("{}: {err}", path.display())))?;
    let mut compressed = vec![0u8; entry.compressed_size as usize];
    file.read_exact(&mut compressed)
        .map_err(|err| ExtractError::new(format!("{}: {err}", path.display())))?;
    let data = match entry.method {
        0 => compressed,
        8 => {
            let mut out = Vec::new();
            let decoder = flate2::read::DeflateDecoder::new(&compressed[..]);
            decoder
                .take(max + 1)
                .read_to_end(&mut out)
                .map_err(|err| ExtractError::new(format!("{}: {err}", path.display())))?;
            if out.len() as u64 != entry.uncompressed_size {
                return Err(ExtractError::new(format!(
                    "{}: member {} size mismatch",
                    path.display(),
                    entry.name
                )));
            }
            out
        }
        other => {
            return Err(ExtractError::new(format!(
                "{}: member {} uses unsupported compression {other}",
                path.display(),
                entry.name
            )))
        }
    };
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn lists_and_reads_stored_members() {
        let path = std::env::temp_dir().join(format!("apk-zip-test-{}.apk", std::process::id()));
        let bytes = stored_zip(&[("lib/arm64-v8a/libksud.so", b"hello")]);
        std::fs::write(&path, bytes).unwrap();
        let listed = entries(&path).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "lib/arm64-v8a/libksud.so");
        let data = read_member(&path, &listed[0], 1024).unwrap();
        assert_eq!(data, b"hello");
        let _ = std::fs::remove_file(&path);
    }
}
