//! Full-OTA extraction support: pull boot/xbl_config partitions from a
//! payload.bin or OTA ZIP using the payload-extract library.

use std::path::{Path, PathBuf};

use anyhow::Context;

pub const PAYLOAD_MAGIC: &[u8; 4] = b"CrAU";

/// Detect a payload.bin or OTA ZIP by magic bytes.
pub fn looks_like_payload(path: &str) -> bool {
    // payload-extract supports HTTP(S) payload sources directly.
    if path.starts_with("http://") || path.starts_with("https://") {
        return true;
    }
    let path = Path::new(path);
    let Ok(mut file) = std::fs::File::open(path) else {
        return false;
    };
    let mut head = [0u8; 4];
    use std::io::Read;
    if file.read(&mut head).unwrap_or(0) < 4 {
        return false;
    }
    head == *PAYLOAD_MAGIC || head == [0x50, 0x4B, 0x03, 0x04]
}

/// Read only the payload header and manifest (no data download), enough to
/// list partitions.  Works for local payload.bin / OTA ZIP files too.
pub fn open_payload_meta(input: &str) -> anyhow::Result<payload_extract::payload::PayloadView> {
    payload_extract::input::open(input, false, None)
        .with_context(|| format!("failed to read payload metadata '{input}'"))
}

/// Open a payload for extraction, downloading only the operation data of the
/// requested partitions.  An empty partition list would download the entire
/// payload, so callers must pass [`analysis_partition_names`]' output.
pub fn open_payload_for(
    input: &str,
    out_dir: &Path,
    partitions: &[String],
    on_progress: Option<payload_extract::input::ProgressCallback>,
) -> anyhow::Result<payload_extract::payload::PayloadView> {
    let opts = payload_extract::input::OpenOptions {
        temp_dir: Some(out_dir.to_path_buf()),
        download_progress: on_progress,
        ..Default::default()
    };
    payload_extract::input::open_for_extract_with(input, partitions, &opts)
        .with_context(|| format!("failed to open payload '{input}'"))
}

/// Partitions the analysis needs: boot (kernel image; BTF/kallsyms source)
/// plus the sidecars: xbl_config (Qualcomm FDT memory map), uefi (platform
/// memory-map table), vendor_boot (boot command-line carriers and MediaTek
/// physical pair) and dtbo (DTB `/chosen/bootargs` and the MediaTek offset
/// fallback) when present. The GKI init_boot partition only carries the
/// generic ramdisk and is not an analysis input.
pub fn analysis_partition_names(
    payload: &payload_extract::payload::PayloadView,
) -> anyhow::Result<Vec<String>> {
    let available: Vec<String> = payload
        .partitions()
        .iter()
        .map(|p| p.partition_name.clone())
        .collect();
    if !available.iter().any(|n| n == "boot") {
        anyhow::bail!(
            "payload has no boot partition; init_boot only holds the GKI \
             ramdisk and cannot be analyzed"
        );
    }
    let mut want: Vec<String> = vec!["boot".to_string()];
    for name in ["xbl_config", "uefi", "vendor_boot", "dtbo"] {
        if available.iter().any(|n| n == name) {
            want.push(name.to_string());
        }
    }
    Ok(want)
}

/// Extract the requested partitions from an opened payload into `out_dir` and
/// return the produced files.
pub fn extract_partitions(
    payload: &payload_extract::payload::PayloadView,
    out_dir: &Path,
    partitions: &[String],
) -> anyhow::Result<Vec<PathBuf>> {
    std::fs::create_dir_all(out_dir)
        .with_context(|| format!("failed to create '{}'", out_dir.display()))?;
    let config = payload_extract::extract::ExtractConfig {
        verify_ops: false,
        threads: 0,
        quiet: true,
        source_dir: None,
        out_config: None,
        progress: None,
    };
    payload_extract::extract::extract_partitions(payload, out_dir, partitions, &config)
        .context("failed to extract partitions")?;
    let mut produced = Vec::new();
    for partition in partitions {
        let mut found: Vec<PathBuf> = Vec::new();
        for entry in std::fs::read_dir(out_dir).with_context(|| "read out dir")? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == *partition || name == format!("{partition}.img") {
                found.push(entry.path());
            }
        }
        match found.len() {
            0 => anyhow::bail!("partition '{partition}' not present in payload"),
            1 => produced.push(found.remove(0)),
            _ => anyhow::bail!("multiple outputs for partition '{partition}'"),
        }
    }
    Ok(produced)
}

/// The analysis inputs extracted from a full OTA payload.
#[derive(Debug, Clone)]
pub struct AnalysisInputs {
    pub boot: PathBuf,
    pub xbl_config: Option<PathBuf>,
    pub uefi: Option<PathBuf>,
    pub vendor_boot: Option<PathBuf>,
    pub dtbo: Option<PathBuf>,
}

/// Pick the analysis inputs from a full OTA payload: the boot partition
/// (kernel image; BTF/kallsyms source) plus the sidecars present in the
/// payload (`xbl_config`, `uefi`, `vendor_boot`, `dtbo`). The GKI init_boot
/// partition only carries the generic ramdisk and is not an analysis input.
pub fn extract_analysis_inputs(
    payload: &payload_extract::payload::PayloadView,
    out_dir: &Path,
) -> anyhow::Result<AnalysisInputs> {
    let want = analysis_partition_names(payload)?;
    let produced = extract_partitions(payload, out_dir, &want)?;
    let pick = |prefix: &str| -> Option<PathBuf> {
        produced
            .iter()
            .find(|p| {
                p.file_name()
                    .map(|n| {
                        let n = n.to_string_lossy();
                        n == prefix || n == format!("{prefix}.img")
                    })
                    .unwrap_or(false)
            })
            .cloned()
    };
    let boot = pick("boot").ok_or_else(|| anyhow::anyhow!("boot partition output not found"))?;
    Ok(AnalysisInputs {
        boot,
        xbl_config: pick("xbl_config"),
        uefi: pick("uefi"),
        vendor_boot: pick("vendor_boot"),
        dtbo: pick("dtbo"),
    })
}

// ---- BLOCK (non-A/B, no payload.bin) full-OTA ZIP support ----
//
// Full BLOCK OTA packages store plain Android partition images directly as zip
// entries (`boot.img`, optional `vendor_boot.img` / `dtbo.img` at the root or
// under `firmware-update/`, plus `xbl_config.elf` / `xbl_config.img` on some).
// Unlike A/B `payload.bin` (STORE), these entries are deflate-compressed, so
// each entry's compressed byte span is fetched over HTTP Range (or read from a
// local zip) and inflated once into `work_dir`, then analysed by the exact same
// local-image code path. Incremental BLOCK packages carry `boot.img.p` patches
// rather than a full `boot.img` and are refused explicitly.

use std::io::{Read, Seek, SeekFrom, Write};

const EOCD_SIG: &[u8; 4] = b"PK\x05\x06";
const ZIP64_LOC_SIG: &[u8; 4] = b"PK\x06\x07";
const ZIP64_EOCD_SIG: &[u8; 4] = b"PK\x06\x06";
const CD_ENTRY_SIG: u32 = 0x0201_4b50;
const LOCAL_HDR_SIG: u32 = 0x0403_4b50;
/// Upper bound on a single range read (compressed boot.img is ~20 MiB).
const MAX_RANGE_READ: u64 = 512 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipEntryInfo {
    pub name: String,
    pub method: u16,
    pub crc32: u32,
    pub comp_size: u64,
    pub uncomp_size: u64,
    pub local_off: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockSidecar {
    VendorBoot,
    Dtbo,
    XblConfig,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZipAnalysisPlan {
    PayloadBin,
    Block {
        boot: usize,
        sidecars: Vec<(BlockSidecar, usize)>,
    },
}

fn slice_at(b: &[u8], off: usize, len: usize) -> anyhow::Result<&[u8]> {
    let end = off.checked_add(len).context("zip offset overflow")?;
    b.get(off..end)
        .ok_or_else(|| anyhow::anyhow!("truncated zip record at offset {off}"))
}

fn u16_at(b: &[u8], off: usize) -> anyhow::Result<u16> {
    Ok(u16::from_le_bytes(
        slice_at(b, off, 2)?
            .try_into()
            .expect("slice length checked"),
    ))
}

fn u32_at(b: &[u8], off: usize) -> anyhow::Result<u32> {
    Ok(u32::from_le_bytes(
        slice_at(b, off, 4)?
            .try_into()
            .expect("slice length checked"),
    ))
}

fn u64_at(b: &[u8], off: usize) -> anyhow::Result<u64> {
    Ok(u64::from_le_bytes(
        slice_at(b, off, 8)?
            .try_into()
            .expect("slice length checked"),
    ))
}

/// Parse a ZIP central directory buffer (handles ZIP64 per-entry extra fields).
pub fn parse_central_directory(cd: &[u8]) -> anyhow::Result<Vec<ZipEntryInfo>> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 4 <= cd.len() {
        if u32_at(cd, i)? != CD_ENTRY_SIG {
            i += 1;
            continue;
        }
        let hdr = slice_at(cd, i, 46)?;
        let method = u16_at(hdr, 10)?;
        let crc32 = u32_at(hdr, 16)?;
        let mut comp_size = u64::from(u32_at(hdr, 20)?);
        let mut uncomp_size = u64::from(u32_at(hdr, 24)?);
        let nlen = usize::from(u16_at(hdr, 28)?);
        let elen = usize::from(u16_at(hdr, 30)?);
        let clen = usize::from(u16_at(hdr, 32)?);
        let mut local_off = u64::from(u32_at(hdr, 42)?);
        let need_csize = comp_size == 0xffff_ffff;
        let need_usize = uncomp_size == 0xffff_ffff;
        let need_off = local_off == 0xffff_ffff;
        let rec_len = 46usize
            .checked_add(nlen)
            .and_then(|v| v.checked_add(elen))
            .and_then(|v| v.checked_add(clen))
            .context("central directory record length overflow")?;
        let rec = slice_at(cd, i, rec_len)?;
        let name = String::from_utf8_lossy(&rec[46..46 + nlen]).into_owned();
        let extra = &rec[46 + nlen..46 + nlen + elen];
        if need_csize || need_usize || need_off {
            let mut p = 0usize;
            while p + 4 <= extra.len() {
                let tag = u16_at(extra, p)?;
                let ln = usize::from(u16_at(extra, p + 2)?);
                if tag == 0x0001 {
                    let body = slice_at(extra, p + 4, ln)?;
                    let mut q = 0usize;
                    if need_usize {
                        uncomp_size = u64_at(body, q)?;
                        q += 8;
                    }
                    if need_csize {
                        comp_size = u64_at(body, q)?;
                        q += 8;
                    }
                    if need_off {
                        local_off = u64_at(body, q)?;
                    }
                    break;
                }
                p = p.checked_add(4 + ln).context("extra TLV overflow")?;
            }
            if (need_csize && comp_size == 0xffff_ffff)
                || (need_usize && uncomp_size == 0xffff_ffff)
                || (need_off && local_off == 0xffff_ffff)
            {
                anyhow::bail!("ZIP64 extra field missing value for entry '{name}'");
            }
        }
        out.push(ZipEntryInfo {
            name,
            method,
            crc32,
            comp_size,
            uncomp_size,
            local_off,
        });
        i += rec_len;
    }
    Ok(out)
}

/// Rank an entry's suitability as `target` (`0` = root exact, `1` =
/// `firmware-update/<target>`, `2` = other non-oem path). Lower wins.
fn entry_rank(name: &str, target: &str) -> Option<u8> {
    if name.ends_with('/') {
        return None;
    }
    if name == target {
        return Some(0);
    }
    if let Some(rest) = name.strip_prefix("firmware-update/") {
        return if rest == target { Some(1) } else { None };
    }
    for excluded in ["oem/", "oem_zip/", "dyn/", "vgc/"] {
        if name.starts_with(excluded) {
            return None;
        }
    }
    if name.rsplit('/').next() == Some(target) {
        Some(2)
    } else {
        None
    }
}

fn best_entry(entries: &[ZipEntryInfo], target: &str) -> Option<usize> {
    entries
        .iter()
        .enumerate()
        .filter_map(|(idx, e)| entry_rank(&e.name, target).map(|r| (r, idx)))
        .min_by_key(|(r, idx)| (*r, *idx))
        .map(|(_, idx)| idx)
}

/// Decide how a ZIP archive supplies the analysis inputs.
pub fn plan_zip_entries(entries: &[ZipEntryInfo]) -> anyhow::Result<ZipAnalysisPlan> {
    if entries.iter().any(|e| e.name == "payload.bin") {
        return Ok(ZipAnalysisPlan::PayloadBin);
    }
    let boot = best_entry(entries, "boot.img");
    let boot = match boot {
        Some(idx) => {
            if entries[idx].method != 0 && entries[idx].method != 8 {
                anyhow::bail!(
                    "boot.img entry uses unsupported zip compression method {}",
                    entries[idx].method
                );
            }
            idx
        }
        None => {
            let has_patch = entries.iter().any(|e| {
                e.name == "boot.img.p"
                    || e.name.ends_with("/boot.img.p")
                    || e.name == "boot.patch.dat"
                    || e.name.ends_with("/boot.patch.dat")
            });
            if has_patch {
                anyhow::bail!(
                    "incremental BLOCK OTA package (contains a boot patch, not a full boot.img); \
                     supply a full OTA zip or a local boot.img"
                );
            }
            anyhow::bail!("OTA zip contains neither payload.bin nor a full boot.img entry");
        }
    };
    let mut sidecars = Vec::new();
    for (slot, names) in [
        (BlockSidecar::VendorBoot, &["vendor_boot.img"][..]),
        (BlockSidecar::Dtbo, &["dtbo.img"][..]),
        (
            BlockSidecar::XblConfig,
            &["xbl_config.elf", "xbl_config.img"][..],
        ),
    ] {
        for name in names {
            if let Some(idx) = best_entry(entries, name) {
                if entries[idx].method == 0 || entries[idx].method == 8 {
                    sidecars.push((slot, idx));
                    break;
                }
            }
        }
    }
    Ok(ZipAnalysisPlan::Block { boot, sidecars })
}

enum ZipSource {
    Local(std::fs::File),
    #[cfg(feature = "http")]
    Remote(RemoteSource),
}

#[cfg(feature = "http")]
struct RemoteSource {
    client: reqwest::blocking::Client,
    url: String,
}

struct ZipReader {
    source: ZipSource,
    total: u64,
}

impl ZipReader {
    fn open(input: &str) -> anyhow::Result<Self> {
        if input.starts_with("http://") || input.starts_with("https://") {
            #[cfg(feature = "http")]
            {
                let client = reqwest::blocking::Client::builder()
                    .timeout(std::time::Duration::from_secs(120))
                    .build()
                    .context("failed to build HTTP client")?;
                let total = remote_size(&client, input)?;
                if total == 0 {
                    anyhow::bail!("remote file reports zero size: {input}");
                }
                return Ok(Self {
                    source: ZipSource::Remote(RemoteSource {
                        client,
                        url: input.to_string(),
                    }),
                    total,
                });
            }
            #[cfg(not(feature = "http"))]
            {
                anyhow::bail!("HTTP OTA URL support requires the extractor's 'http' cargo feature");
            }
        }
        let file = std::fs::File::open(input)
            .with_context(|| format!("failed to open OTA zip '{input}'"))?;
        let total = file.metadata()?.len();
        Ok(Self {
            source: ZipSource::Local(file),
            total,
        })
    }

    fn read_range(&self, start: u64, len: u64) -> anyhow::Result<Vec<u8>> {
        if len == 0 {
            return Ok(Vec::new());
        }
        if len > MAX_RANGE_READ {
            anyhow::bail!("zip range read too large ({len} bytes)");
        }
        let end_excl = start.checked_add(len).context("range overflow")?;
        if end_excl > self.total {
            anyhow::bail!(
                "zip range {start}..{end_excl} exceeds file size {}",
                self.total
            );
        }
        match &self.source {
            ZipSource::Local(file) => {
                // Clone handle so reads use their own seek on each call.
                let mut f = file.try_clone()?;
                f.seek(SeekFrom::Start(start))?;
                let mut buf = vec![0u8; len as usize];
                f.read_exact(&mut buf)?;
                Ok(buf)
            }
            #[cfg(feature = "http")]
            ZipSource::Remote(rem) => rem.read_range(start, end_excl - 1),
        }
    }

    fn central_directory(&self) -> anyhow::Result<Vec<ZipEntryInfo>> {
        let tail_len = self.total.min(131072 + 22);
        let tail = self.read_range(self.total - tail_len, tail_len)?;
        let eocd = tail
            .windows(4)
            .rposition(|w| w == EOCD_SIG)
            .context("no end-of-central-directory record in zip tail")?;
        let rec = slice_at(&tail, eocd, 22)?;
        let entries16 = u16_at(rec, 10)?;
        let mut cd_size = u64::from(u32_at(rec, 12)?);
        let mut cd_off = u64::from(u32_at(rec, 16)?);
        if entries16 == 0xffff || cd_size == 0xffff_ffff || cd_off == 0xffff_ffff {
            let loc = tail[..eocd]
                .windows(4)
                .rposition(|w| w == ZIP64_LOC_SIG)
                .context("zip64 locator missing")?;
            let z64_off = u64_at(&tail, loc + 8)?;
            let z64 = self.read_range(z64_off, 56)?;
            if u32_at(&z64, 0)? != u32::from_le_bytes(*ZIP64_EOCD_SIG) {
                anyhow::bail!("bad ZIP64 end-of-central-directory signature");
            }
            cd_size = u64_at(&z64, 40)?;
            cd_off = u64_at(&z64, 48)?;
        }
        let cd = self.read_range(cd_off, cd_size)?;
        parse_central_directory(&cd)
    }

    /// Read and decompress one entry into `out_path`, verifying size and CRC-32.
    fn extract_entry(&self, entry: &ZipEntryInfo, out_path: &Path) -> anyhow::Result<()> {
        let hdr = self.read_range(entry.local_off, 30)?;
        if u32_at(&hdr, 0)? != LOCAL_HDR_SIG {
            anyhow::bail!("bad local file header for '{}'", entry.name);
        }
        let nlen = u64::from(u16_at(&hdr, 26)?);
        let elen = u64::from(u16_at(&hdr, 28)?);
        let data_off = entry
            .local_off
            .checked_add(30 + nlen + elen)
            .context("entry data offset overflow")?;
        // Compressed boot.img is ~15–25 MiB; buffer only the compressed span so
        // each range fetch can be retried cleanly before inflating.
        let comp = self.read_range(data_off, entry.comp_size)?;
        if let Some(parent) = out_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let file = std::fs::File::create(out_path)
            .with_context(|| format!("failed to write '{}'", out_path.display()))?;
        let mut sink = std::io::BufWriter::new(file);
        let mut hasher = crc32fast::Hasher::new();
        let mut written: u64 = 0;
        let mut buf = [0u8; 64 * 1024];
        match entry.method {
            0 => {
                let mut src = std::io::Cursor::new(&comp).take(entry.uncomp_size + 1);
                loop {
                    let n = src.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    hasher.update(&buf[..n]);
                    sink.write_all(&buf[..n])?;
                    written += n as u64;
                }
            }
            8 => {
                let decoder = flate2::read::DeflateDecoder::new(&comp[..]);
                let mut src = decoder.take(entry.uncomp_size + 1);
                loop {
                    let n = src.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    hasher.update(&buf[..n]);
                    sink.write_all(&buf[..n])?;
                    written += n as u64;
                }
            }
            other => anyhow::bail!(
                "entry '{}' uses unsupported zip compression method {other}",
                entry.name
            ),
        }
        sink.flush()?;
        if written != entry.uncomp_size {
            anyhow::bail!(
                "entry '{}' inflated to {written} bytes, expected {}",
                entry.name,
                entry.uncomp_size
            );
        }
        let got_crc = hasher.finalize();
        if got_crc != entry.crc32 {
            anyhow::bail!(
                "entry '{}' CRC-32 mismatch ({got_crc:08x} != {:08x})",
                entry.name,
                entry.crc32
            );
        }
        Ok(())
    }
}

#[cfg(feature = "http")]
impl RemoteSource {
    fn read_range(&self, start: u64, end_inclusive: u64) -> anyhow::Result<Vec<u8>> {
        let expected = end_inclusive - start + 1;
        let mut last_err = String::new();
        for attempt in 0..3u32 {
            let res = self
                .client
                .get(&self.url)
                .header(
                    reqwest::header::RANGE,
                    format!("bytes={start}-{end_inclusive}"),
                )
                .send();
            match res {
                Ok(resp) => {
                    let status = resp.status();
                    if status == reqwest::StatusCode::PARTIAL_CONTENT {
                        let mut buf = Vec::with_capacity(expected.min(1 << 20) as usize);
                        let mut limited = resp.take(expected + 1);
                        match limited.read_to_end(&mut buf) {
                            Ok(_) if buf.len() as u64 == expected => return Ok(buf),
                            Ok(_) => {
                                last_err = format!(
                                    "short range read {} != {expected} ({start}-{end_inclusive})",
                                    buf.len()
                                );
                            }
                            Err(e) => last_err = format!("range body read failed: {e}"),
                        }
                    } else {
                        last_err = format!("HTTP {status} for range {start}-{end_inclusive}");
                    }
                }
                Err(e) => last_err = format!("HTTP request failed: {e}"),
            }
            if attempt < 2 {
                std::thread::sleep(std::time::Duration::from_millis(
                    500 * u64::from(1u32 << attempt),
                ));
            }
        }
        anyhow::bail!("failed to fetch range {start}-{end_inclusive}: {last_err}")
    }
}

#[cfg(feature = "http")]
fn remote_size(client: &reqwest::blocking::Client, url: &str) -> anyhow::Result<u64> {
    if let Ok(resp) = client.head(url).send() {
        if resp.status().is_success() {
            if let Some(len) = resp.content_length() {
                if len > 0 {
                    return Ok(len);
                }
            }
        }
    }
    let resp = client
        .get(url)
        .header(reqwest::header::RANGE, "bytes=0-0")
        .send()
        .context("range probe failed")?;
    if let Some(cr) = resp
        .headers()
        .get(reqwest::header::CONTENT_RANGE)
        .and_then(|v| v.to_str().ok())
    {
        if let Some(total) = cr.rsplit('/').next().and_then(|s| s.parse::<u64>().ok()) {
            return Ok(total);
        }
    }
    if resp.status() == reqwest::StatusCode::OK {
        if let Some(len) = resp.content_length() {
            if len > 0 {
                return Ok(len);
            }
        }
    }
    anyhow::bail!("could not determine remote size for {url}")
}

fn is_zip_magic(path: &str) -> bool {
    if path.starts_with("http://") || path.starts_with("https://") {
        // Probe via central directory for URLs; non-ZIP URLs return false there.
        return true;
    }
    let Ok(mut f) = std::fs::File::open(path) else {
        return false;
    };
    let mut head = [0u8; 4];
    f.read_exact(&mut head).is_ok() && head == [0x50, 0x4b, 0x03, 0x04]
}

/// If `input` is a BLOCK full-OTA ZIP (an OTA zip without `payload.bin`), extract
/// `boot.img` and every sidecar entry the package provides into `work_dir` and
/// return the local paths. Returns `Ok(None)` for non-ZIP inputs and A/B
/// (`payload.bin`) zips so callers keep the `payload-extract` flow for those.
pub fn try_extract_block_inputs(
    input: &str,
    work_dir: &Path,
) -> anyhow::Result<Option<AnalysisInputs>> {
    if !is_zip_magic(input) {
        return Ok(None);
    }
    let reader = ZipReader::open(input)?;
    let entries = match reader.central_directory() {
        Ok(entries) => entries,
        Err(err) => {
            if input.starts_with("http://") || input.starts_with("https://") {
                // Might be a direct `payload.bin` URL rather than a zip; let
                // payload-extract handle (or report) it.
                let _ = err;
                return Ok(None);
            }
            return Err(err);
        }
    };
    let plan = plan_zip_entries(&entries)?;
    let ZipAnalysisPlan::Block { boot, sidecars } = plan else {
        return Ok(None);
    };
    let dir = work_dir.join("block-ota");
    std::fs::create_dir_all(&dir)?;
    let boot_path = dir.join("boot.img");
    eprintln!(
        "info: BLOCK OTA zip (no payload.bin); extracting {} via range/local read",
        entries[boot].name
    );
    reader.extract_entry(&entries[boot], &boot_path)?;
    let mut out = AnalysisInputs {
        boot: boot_path,
        xbl_config: None,
        uefi: None,
        vendor_boot: None,
        dtbo: None,
    };
    for (slot, idx) in sidecars {
        let entry = &entries[idx];
        let file_name = match slot {
            BlockSidecar::VendorBoot => "vendor_boot.img",
            BlockSidecar::Dtbo => "dtbo.img",
            BlockSidecar::XblConfig => "xbl_config.elf",
        };
        let path = dir.join(file_name);
        eprintln!("info: BLOCK OTA sidecar {} from {}", file_name, entry.name);
        reader.extract_entry(entry, &path)?;
        match slot {
            BlockSidecar::VendorBoot => out.vendor_boot = Some(path),
            BlockSidecar::Dtbo => out.dtbo = Some(path),
            BlockSidecar::XblConfig => out.xbl_config = Some(path),
        }
    }
    Ok(Some(out))
}

#[cfg(test)]
mod block_zip_tests {
    use super::*;

    fn deflate_raw(data: &[u8]) -> Vec<u8> {
        let mut enc =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    struct TestMember {
        name: &'static str,
        data: Vec<u8>,
        method: u16,
        local_extra_len: usize,
        force_zip64: bool,
    }

    fn build_test_zip(members: &[TestMember], zip64_eocd: bool) -> Vec<u8> {
        let mut out = Vec::new();
        let mut metas = Vec::new();
        for m in members {
            let lho = out.len() as u64;
            let crc = crc32fast::hash(&m.data);
            let payload = if m.method == 8 {
                deflate_raw(&m.data)
            } else {
                m.data.clone()
            };
            // Local header (with a deliberately different extra field from CD)
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&m.method.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            out.extend_from_slice(&(m.data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(m.name.len() as u16).to_le_bytes());
            out.extend_from_slice(&(m.local_extra_len as u16).to_le_bytes());
            out.extend_from_slice(m.name.as_bytes());
            out.resize(out.len() + m.local_extra_len, 0u8);
            out.extend_from_slice(&payload);

            metas.push((m, lho, crc, payload.len() as u64));
        }
        let cd_off = out.len() as u64;
        for (m, lho, crc, csize) in &metas {
            let zip64_sizes = m.force_zip64;
            let use_u64_lho = m.force_zip64;
            let nlen = m.name.len() as u16;
            let mut extra = Vec::new();
            if m.force_zip64 {
                extra.extend_from_slice(&1u16.to_le_bytes());
                extra.extend_from_slice(&24u16.to_le_bytes());
                extra.extend_from_slice(&(m.data.len() as u64).to_le_bytes());
                extra.extend_from_slice(&csize.to_le_bytes());
                extra.extend_from_slice(&lho.to_le_bytes());
            }
            let csize_field: u32 = if zip64_sizes {
                0xffff_ffff
            } else {
                *csize as u32
            };
            let usize_field: u32 = if zip64_sizes {
                0xffff_ffff
            } else {
                m.data.len() as u32
            };
            let lho_field: u32 = if use_u64_lho {
                0xffff_ffff
            } else {
                *lho as u32
            };
            out.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&m.method.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&csize_field.to_le_bytes());
            out.extend_from_slice(&usize_field.to_le_bytes());
            out.extend_from_slice(&nlen.to_le_bytes());
            out.extend_from_slice(&(extra.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&lho_field.to_le_bytes());
            out.extend_from_slice(m.name.as_bytes());
            out.extend_from_slice(&extra);
        }
        let cd_size = out.len() as u64 - cd_off;
        if zip64_eocd {
            let z64_off = out.len() as u64;
            out.extend_from_slice(&0x0606_4b50u32.to_le_bytes());
            out.extend_from_slice(&44u64.to_le_bytes());
            out.extend_from_slice(&45u16.to_le_bytes());
            out.extend_from_slice(&45u16.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&(metas.len() as u64).to_le_bytes());
            out.extend_from_slice(&(metas.len() as u64).to_le_bytes());
            out.extend_from_slice(&cd_size.to_le_bytes());
            out.extend_from_slice(&cd_off.to_le_bytes());
            // Locator
            out.extend_from_slice(&0x0706_4b50u32.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&z64_off.to_le_bytes());
            out.extend_from_slice(&1u32.to_le_bytes());
            out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
            out.extend_from_slice(&[0u8; 4]);
            out.extend_from_slice(&0xffffu16.to_le_bytes());
            out.extend_from_slice(&0xffffu16.to_le_bytes());
            out.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
            out.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
        } else {
            out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
            out.extend_from_slice(&[0u8; 4]);
            out.extend_from_slice(&(metas.len() as u16).to_le_bytes());
            out.extend_from_slice(&(metas.len() as u16).to_le_bytes());
            out.extend_from_slice(&(cd_size as u32).to_le_bytes());
            out.extend_from_slice(&(cd_off as u32).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
        }
        out
    }

    fn tmp_path(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("block-ota-test-{}-{tag}", std::process::id()))
    }

    #[test]
    fn central_directory_handles_zip64_and_local_extra_difference() {
        let zip = build_test_zip(
            &[
                TestMember {
                    name: "boot.img",
                    data: b"ANDROID! fake kernel payload".to_vec(),
                    method: 8,
                    local_extra_len: 13,
                    force_zip64: true,
                },
                TestMember {
                    name: "dtbo.img",
                    data: vec![0x5a; 4096],
                    method: 0,
                    local_extra_len: 0,
                    force_zip64: false,
                },
            ],
            true,
        );
        let dir = tmp_path("z64");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let zip_path = dir.join("ota.zip");
        std::fs::write(&zip_path, &zip).unwrap();
        let reader = ZipReader::open(zip_path.to_str().unwrap()).unwrap();
        let entries = reader.central_directory().unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(
            entries[0].comp_size as usize,
            deflate_raw(b"ANDROID! fake kernel payload").len()
        );
        assert_eq!(
            entries[0].uncomp_size,
            b"ANDROID! fake kernel payload".len() as u64
        );

        let got = try_extract_block_inputs(zip_path.to_str().unwrap(), &dir.join("work"))
            .unwrap()
            .unwrap();
        assert_eq!(
            std::fs::read(&got.boot).unwrap(),
            b"ANDROID! fake kernel payload".to_vec()
        );
        assert_eq!(std::fs::read(got.dtbo.unwrap()).unwrap(), vec![0x5a; 4096]);
        assert!(got.vendor_boot.is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn plan_prefers_payload_bin_and_ignores_oem_decoys() {
        let entries = vec![
            ZipEntryInfo {
                name: "oem/boot.img".into(),
                method: 8,
                crc32: 0,
                comp_size: 10,
                uncomp_size: 100,
                local_off: 0,
            },
            ZipEntryInfo {
                name: "boot.img".into(),
                method: 8,
                crc32: 0,
                comp_size: 10,
                uncomp_size: 100,
                local_off: 100,
            },
            ZipEntryInfo {
                name: "firmware-update/xbl_config.elf".into(),
                method: 8,
                crc32: 0,
                comp_size: 50,
                uncomp_size: 200,
                local_off: 200,
            },
        ];
        let plan = plan_zip_entries(&entries).unwrap();
        let ZipAnalysisPlan::Block { boot, sidecars } = plan else {
            panic!("expected BLOCK plan");
        };
        assert_eq!(boot, 1);
        assert_eq!(sidecars, vec![(BlockSidecar::XblConfig, 2)]);

        let mut with_ab = entries.clone();
        with_ab.push(ZipEntryInfo {
            name: "payload.bin".into(),
            method: 0,
            crc32: 0,
            comp_size: 1000,
            uncomp_size: 1000,
            local_off: 0,
        });
        assert_eq!(
            plan_zip_entries(&with_ab).unwrap(),
            ZipAnalysisPlan::PayloadBin
        );
    }

    #[test]
    fn incremental_block_patch_is_refused_cleanly() {
        let entries = vec![ZipEntryInfo {
            name: "boot.img.p".into(),
            method: 8,
            crc32: 0,
            comp_size: 10,
            uncomp_size: 100,
            local_off: 0,
        }];
        let err = plan_zip_entries(&entries).unwrap_err().to_string();
        assert!(
            err.contains("incremental BLOCK OTA"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn truncated_central_directory_never_panics() {
        assert!(parse_central_directory(b"PK\x01\x02").is_err());
        let mut buf = vec![0u8; 46];
        buf[0..4].copy_from_slice(&0x0201_4b50u32.to_le_bytes());
        buf[28..30].copy_from_slice(&200u16.to_le_bytes());
        assert!(parse_central_directory(&buf).is_err());
    }

    #[test]
    fn extract_refuses_crc_mismatch() {
        let zip = build_test_zip(
            &[TestMember {
                name: "boot.img",
                data: b"correct data".to_vec(),
                method: 8,
                local_extra_len: 0,
                force_zip64: false,
            }],
            false,
        );
        // Corrupt CRC in central directory only (find CD record sig after data).
        let mut bad = zip;
        let mut pos = None;
        for i in 0..bad.len().saturating_sub(4) {
            if &bad[i..i + 4] == b"PK\x01\x02" {
                pos = Some(i);
            }
        }
        let cdp = pos.unwrap();
        bad[cdp + 16] ^= 0xff;
        let dir = tmp_path("badcrc");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let zp = dir.join("ota.zip");
        std::fs::write(&zp, &bad).unwrap();
        let err = try_extract_block_inputs(zp.to_str().unwrap(), &dir.join("w"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("CRC-32 mismatch"), "unexpected error: {err}");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
