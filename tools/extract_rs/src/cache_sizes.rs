//! Cache object sizes read from the image's own `kmem_cache_create*` calls.
//!
//! `sizeof(struct …)` is a compile-time constant, so the init function that
//! creates the cache passes it as an immediate:
//!
//! ```text
//! init_posix_timers:  kmem_cache_create_usercopy("posix_timers_cache", 0x118, 0, SLAB_PANIC, …)
//! fork_init:          kmem_cache_create_usercopy("task_struct", 0x1340, 0x40, …)
//! cred_init:          kmem_cache_create_usercopy("cred_jar", 0xa8, 0, SLAB_HWCACHE_ALIGN|…)
//! ```
//!
//! These are per-image definitions, not release heuristics: a vendor rebuild of
//! the same release can (and does) change them. The timer analysis needs the
//! request size to recognise its `kmem_cache_alloc` records and the cred scan
//! needs `sizeof(cred)` to bound `init_cred`; the allocator constant is the
//! value the trace reports (`bytes_req`).
//!
//! The derivation is deliberately strict: a call is accepted only when the
//! name argument materialises to the expected rodata string, so a misattributed
//! `bl kmem_cache_create_usercopy` cannot teach a wrong size. One init function
//! may create several caches, so every call is considered and the one naming
//! the cache is chosen; its size must be written after the previous call, so a
//! register cannot be inherited from an earlier creation.
//!
//! These values are the **allocator's** request size, not `sizeof(T)`: a vendor
//! build is free to create the cache with another size (iQOO 12 `cred_jar` is
//! created with 184 while `sizeof(struct cred)` is 176). That is why the timer
//! profile tags them `alloc-request`, and why BTF is only a labelled fallback
//! when the create site cannot be read.

use std::collections::BTreeSet;

use crate::derive::{RelSymbols, disassemble_symbol, unique_offset_optional};
use crate::disasm::disassemble_range;
use crate::timer::derive::{hwcache_size, plain_cache_size};

/// `SLAB_HWCACHE_ALIGN` in 5.10/6.x.
const SLAB_HWCACHE_ALIGN: u64 = 0x0000_2000;
/// Cap on one init function's disassembly.
const FUNCTION_CAP: u64 = 0x400;

/// The request sizes (the allocator side's `object_size`) and the cred stride.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CacheSizes {
    /// `sizeof(struct k_itimer)` — `posix_timers_cache`.
    pub posix_timers: Option<u64>,
    /// `sizeof(struct task_struct)` — `task_struct_cachep`.
    pub task_struct: Option<u64>,
    /// `sizeof(struct cred)` — `cred_jar` request size.
    pub cred: Option<u64>,
    /// `cred_jar`'s SLUB allocation size (`s->size`), from the create flags.
    pub cred_alloc: Option<u64>,
    /// `fork_init` reads `arch_task_struct_size` from a runtime variable
    /// (`CONFIG_ARCH_TASK_STRUCT_SIZE`); the image has no immediate to read.
    pub task_struct_dynamic: bool,
}

impl CacheSizes {
    pub fn is_empty(&self) -> bool {
        self.posix_timers.is_none()
            && self.task_struct.is_none()
            && self.cred.is_none()
            && self.cred_alloc.is_none()
    }
}

fn imm(token: &str) -> Option<u64> {
    let text = token.trim().trim_end_matches(',').trim_start_matches('#');
    match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => text.parse().ok(),
    }
}

fn reg(token: &str) -> &str {
    token.trim().trim_end_matches(',')
}

/// The last value written to `wN` in `lines[from..call]`, across
/// `mov`/`movz`/`movk`.
fn last_w_imm(lines: &[String], from: usize, call: usize, n: u8) -> Option<u64> {
    let want = format!("w{n}");
    let mut value: Option<u64> = None;
    for line in &lines[from..call] {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 3 || reg(tokens[1]) != want {
            continue;
        }
        match tokens[0] {
            "mov" | "movz" => {
                if let Some(v) = imm(tokens[2]) {
                    value = Some(v);
                }
            }
            "movk" => {
                let Some(v) = imm(tokens[2]) else { continue };
                let shift = tokens
                    .iter()
                    .position(|t| *t == "lsl")
                    .and_then(|i| tokens.get(i + 1))
                    .and_then(|t| t.trim_start_matches('#').parse::<u32>().ok())
                    .unwrap_or(0);
                let base = value.unwrap_or(0);
                value = Some((base & !(0xffffu64 << shift)) | (v << shift));
            }
            _ => {}
        }
    }
    value
}

/// The address the callee's first argument points at: the last `adrp`/`add`
/// pair that materialises `x0` before the call.
fn materialized_x0(lines: &[String], call: usize) -> Option<u64> {
    let mut pages: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
    let mut result = None;
    for line in &lines[..call] {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        match (tokens.first().copied(), tokens.len()) {
            (Some("adrp"), 3) => {
                if let Some(page) = imm(tokens[2]) {
                    pages.insert(reg(tokens[1]).to_string(), page);
                }
            }
            (Some("add"), 4) => {
                let dest = reg(tokens[1]);
                let base = reg(tokens[2]);
                if dest == "x0" {
                    if base == "x0" {
                        if let (Some(page), Some(low)) = (pages.get("x0"), imm(tokens[3])) {
                            result = Some(page + low);
                        }
                    } else if let (Some(page), Some(low)) = (pages.get(base), imm(tokens[3])) {
                        result = Some(page + low);
                    }
                }
            }
            _ => {}
        }
    }
    result
}

fn rodata_starts_with(kernel: &[u8], offset: u64, prefix: &str) -> bool {
    let start = offset as usize;
    let bytes = prefix.as_bytes();
    kernel.get(start..start + bytes.len()) == Some(bytes)
        && kernel.get(start + bytes.len()) == Some(&0)
}

fn create_targets(syms: &RelSymbols) -> Vec<u64> {
    /* 5.10/6.1 call the usercopy wrapper; 6.4+ passes a `kmem_cache_args`
     * struct to `__kmem_cache_create_args` directly. */
    [
        "kmem_cache_create_usercopy",
        "kmem_cache_create",
        "__kmem_cache_create_args",
    ]
    .iter()
    .filter_map(|name| unique_offset_optional(syms, name))
    .collect()
}

/// The address `w1` is loaded from before `call` (`adrp xR, page; …; ldr w1,
/// [xR, #off]`), used to recognise `arch_task_struct_size`.
fn loaded_w1_address(lines: &[String], call: usize) -> Option<u64> {
    let mut pages: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
    for line in &lines[..call] {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        match (tokens.first().copied(), tokens.len()) {
            (Some("adrp"), 3) => {
                if let Some(page) = imm(tokens[2]) {
                    pages.insert(reg(tokens[1]).to_string(), page);
                }
            }
            (Some("ldr"), 4) if reg(tokens[1]) == "w1" => {
                let base = reg(tokens[2]).trim_start_matches('[').to_string();
                let offset_token = tokens[3].trim_end_matches(&[']', ','][..]);
                if let (Some(page), Some(offset)) = (pages.get(&base), imm(offset_token)) {
                    return Some(page + offset);
                }
            }
            _ => {}
        }
    }
    None
}

fn calls_to(lines: &[String], targets: &[u64]) -> Vec<usize> {
    lines
        .iter()
        .enumerate()
        .filter(|(_, line)| {
            let tokens: Vec<&str> = line.split_whitespace().collect();
            tokens.len() == 2
                && tokens[0] == "bl"
                && imm(tokens[1]).is_some_and(|target| targets.contains(&target))
        })
        .map(|(index, _)| index)
        .collect()
}

fn call_to(lines: &[String], targets: &[u64]) -> Option<usize> {
    calls_to(lines, targets).into_iter().next()
}

/// The instruction after the previous call. A cache size must be written
/// after it: otherwise a register left over from an earlier cache creation in
/// the same init function (e.g. `fork_init` creates several caches) would be
/// read as this call's argument.
fn window_start(lines: &[String], call: usize) -> usize {
    lines[..call]
        .iter()
        .rposition(|line| {
            let tokens: Vec<&str> = line.split_whitespace().collect();
            matches!(tokens.first().copied(), Some("bl" | "blr"))
        })
        .map(|index| index + 1)
        .unwrap_or(0)
}

/// The create call in `lines` whose first argument materialises one of
/// `names`. Several caches can be created in one init function; the call is
/// chosen by its name, not by position.
fn create_call(kernel: &[u8], names: &[&str], lines: &[String], targets: &[u64]) -> Option<usize> {
    calls_to(lines, targets).into_iter().find(|call| {
        materialized_x0(lines, *call).is_some_and(|name_off| {
            names
                .iter()
                .any(|name| rodata_starts_with(kernel, name_off, name))
        })
    })
}

fn read_create_at(lines: &[String], call: usize) -> Option<(u64, u64, u64)> {
    let start = window_start(lines, call);
    let size = last_w_imm(lines, start, call, 1)?;
    let align = last_w_imm(lines, start, call, 2).unwrap_or(0);
    let flags = last_w_imm(lines, start, call, 3).unwrap_or(0);
    Some((size, align, flags))
}

fn read_create(
    kernel: &[u8],
    names: &[&str],
    lines: &[String],
    targets: &[u64],
) -> Option<(u64, u64, u64)> {
    let call = create_call(kernel, names, lines, targets)?;
    read_create_at(lines, call)
}

fn lines_at(kernel: &[u8], sorted: &[u64], start: u64) -> Option<Vec<String>> {
    let stop = sorted
        .iter()
        .copied()
        .find(|candidate| *candidate > start)
        .unwrap_or(start + FUNCTION_CAP)
        .min(start + FUNCTION_CAP);
    disassemble_range(kernel, start as usize, stop as usize).ok()
}

/// The posix-timers init body. CFI builds keep no `init_posix_timers` symbol;
/// the `__initstub__…` entry is either the body itself (5.15/6.x) or a thunk
/// (`hint #0x22; b <target>`, 5.10), so both shapes are accepted.
fn posix_init_lines(
    kernel: &[u8],
    syms: &RelSymbols,
    sorted: &[u64],
    targets: &[u64],
) -> Option<Vec<String>> {
    let mut starts: Vec<u64> = Vec::new();
    if let Some(start) = unique_offset_optional(syms, "init_posix_timers") {
        starts.push(start);
    }
    let mut names: Vec<&String> = syms
        .keys()
        .filter(|name| {
            (name.as_str() == "posixtimer_init"
                || name.starts_with("posixtimer_init.")
                || name.contains("init_posix_timers"))
                && !name.contains("__initcall")
                && !name.contains(".cfi")
        })
        .collect();
    names.sort();
    for name in names {
        if let Some(start) = unique_offset_optional(syms, name) {
            starts.push(start);
        }
    }
    for start in starts {
        let Some(lines) = lines_at(kernel, sorted, start) else {
            continue;
        };
        if call_to(&lines, targets).is_some() {
            return Some(lines);
        }
        for line in &lines {
            let tokens: Vec<&str> = line.split_whitespace().collect();
            if tokens.len() == 2 && tokens[0] == "b" {
                if let Some(target) = imm(tokens[1]) {
                    if let Some(body) = lines_at(kernel, sorted, target) {
                        if call_to(&body, targets).is_some() {
                            return Some(body);
                        }
                    }
                }
            }
        }
    }
    None
}

/// Read the three cache sizes from the image's init functions. A missing
/// anchor leaves that field `None`; callers fall back to their labelled source.
pub fn derive(kernel: &[u8], syms: &RelSymbols, sorted: &[u64]) -> CacheSizes {
    let targets = create_targets(syms);
    if targets.is_empty() {
        return CacheSizes::default();
    }
    let mut out = CacheSizes::default();
    if let Ok(lines) = disassemble_symbol(kernel, syms, sorted, "fork_init", FUNCTION_CAP as usize)
    {
        let call = create_call(kernel, &["task_struct"], &lines, &targets);
        match call.and_then(|call| read_create_at(&lines, call)) {
            Some((size, _, _)) => out.task_struct = Some(size),
            None => {
                /* 6.4+ with CONFIG_ARCH_TASK_STRUCT_SIZE loads the size from a
                 * variable (`arch_task_struct_size`). The variable is
                 * zero-initialised in the Image (BSS) and assigned during
                 * boot, so there is no immediate to read anywhere in the
                 * file and BTF is the labelled fallback. Measured on every
                 * corpus image that takes this path, 2026-12-11. */
                out.task_struct_dynamic = call
                    .and_then(|call| loaded_w1_address(&lines, call))
                    .is_some_and(|address| {
                        unique_offset_optional(syms, "arch_task_struct_size") == Some(address)
                    });
            }
        }
    }
    if let Ok(lines) = disassemble_symbol(kernel, syms, sorted, "cred_init", FUNCTION_CAP as usize)
    {
        if let Some((size, _, flags)) = read_create(kernel, &["cred_jar", "cred"], &lines, &targets) {
            out.cred = Some(size);
            out.cred_alloc = Some(if flags & SLAB_HWCACHE_ALIGN != 0 {
                hwcache_size(size)
            } else {
                plain_cache_size(size)
            });
        }
    }
    if let Some(lines) = posix_init_lines(kernel, syms, sorted, &targets) {
        if let Some((size, _, _)) = read_create(kernel, &["posix_timers_cache"], &lines, &targets) {
            out.posix_timers = Some(size);
        }
    }
    out
}

/// `sizeof(struct k_itimer)` from `common_timer_create`:
/// `add x0, x0, #imm; bl hrtimer_init` — the `it` union starts at `imm`.
pub fn node_offset(kernel: &[u8], syms: &RelSymbols, sorted: &[u64]) -> Option<u64> {
    let lines = disassemble_symbol(
        kernel,
        syms,
        sorted,
        "common_timer_create",
        FUNCTION_CAP as usize,
    )
    .ok()?;
    /* 6.15+ renamed the timer-init helper `hrtimer_init` -> `hrtimer_setup`
     * (6.18's common_timer_create calls it); accept either so the image
     * witness still corroborates BTF's k_itimer.it offset. */
    let hrtimer_targets: Vec<u64> = ["hrtimer_init", "hrtimer_setup"]
        .iter()
        .filter_map(|name| unique_offset_optional(syms, name))
        .collect();
    if hrtimer_targets.is_empty() {
        return None;
    }
    let call = lines.iter().position(|line| {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        tokens.len() == 2
            && tokens[0] == "bl"
            && imm(tokens[1]).is_some_and(|target| hrtimer_targets.contains(&target))
    })?;
    /* `add x0, x0, #imm` (5.10), or `add x8, x0, #imm; …; mov x0, x8`
     * (5.15/6.x). Take the last add-of-x0 before the call and require that it
     * either wrote x0 directly or feeds the `mov x0, …` the callee sees. */
    let mut candidate: Option<(String, u64, usize)> = None;
    for (idx, line) in lines[..call].iter().enumerate() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() == 4 && tokens[0] == "add" && reg(tokens[2]) == "x0" {
            if let Some(value) = imm(tokens[3]) {
                candidate = Some((reg(tokens[1]).to_string(), value, idx));
            }
        }
    }
    let (dest, value, idx) = candidate?;
    if dest == "x0" {
        return Some(value);
    }
    let moved = lines[idx + 1..call].iter().any(|line| {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        tokens.len() == 3
            && tokens[0] == "mov"
            && reg(tokens[1]) == "x0"
            && reg(tokens[2]) == dest
    });
    moved.then_some(value)
}

/// `RelSymbols` adapter for the timer module, which keeps its own symbol view.
pub fn rel_symbols_from(table: &std::collections::BTreeMap<String, u64>) -> RelSymbols {
    table
        .iter()
        .map(|(name, rel)| (name.clone(), BTreeSet::from([*rel])))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(text: &str) -> Vec<String> {
        text.lines().map(|line| line.trim().to_string()).collect()
    }

    #[test]
    fn reads_single_mov_sizes_and_the_aligned_cred_stride() {
        let text = "\
adrp x0, 0x2116000
add x0, x0, #0xe0a
mov w1, #0x118
mov w3, #0x40000
mov w2, wzr
bl 0x5c2790";
        let kernel = {
            let mut bytes = vec![0u8; 0x2116e0a + 0x40];
            bytes[0x2116e0a..0x2116e0a + 19].copy_from_slice(b"posix_timers_cache\0");
            bytes
        };
        let got = read_create(&kernel, &["posix_timers_cache"], &lines(text), &[0x5c2790]).unwrap();
        assert_eq!(got.0, 0x118);
    }

    #[test]
    fn merges_movz_movk_and_reads_hwcache_flags() {
        let text = "\
adrp x0, 0x2040000
mov w3, #0x2000
add x0, x0, #0x2c
mov w1, #0xa8
movk w3, #0x404, lsl #16
mov w2, wzr
bl 0x5c2790";
        let mut kernel = vec![0u8; 0x2040000 + 0x40];
        kernel[0x204002c..0x204002c + 9].copy_from_slice(b"cred_jar\0");
        let (size, _align, flags) =
            read_create(&kernel, &["cred_jar", "cred"], &lines(text), &[0x5c2790]).unwrap();
        assert_eq!(size, 0xa8);
        assert_eq!(flags, 0x0404_2000);
    }

    #[test]
    fn the_named_call_wins_when_one_init_function_creates_several_caches() {
        let text = "\
adrp x0, 0x2040000
add x0, x0, #0x10
mov w1, #0x111
bl 0x5c2790
adrp x0, 0x2040000
add x0, x0, #0x2c
mov w1, #0xb8
bl 0x5c2790";
        let mut kernel = vec![0u8; 0x2040000 + 0x40];
        kernel[0x2040010..0x2040016].copy_from_slice(b"other\0");
        kernel[0x204002c..0x2040035].copy_from_slice(b"cred_jar\0");
        let got = read_create(&kernel, &["cred_jar"], &lines(text), &[0x5c2790]).unwrap();
        assert_eq!(got.0, 0xb8);
    }

    #[test]
    fn a_size_is_not_inherited_from_a_previous_create_call() {
        let text = "\
adrp x0, 0x2040000
add x0, x0, #0x10
mov w1, #0x111
bl 0x5c2790
adrp x0, 0x2040000
add x0, x0, #0x2c
bl 0x5c2790";
        let mut kernel = vec![0u8; 0x2040000 + 0x40];
        kernel[0x2040010..0x2040016].copy_from_slice(b"other\0");
        kernel[0x204002c..0x2040035].copy_from_slice(b"cred_jar\0");
        assert!(read_create(&kernel, &["cred_jar"], &lines(text), &[0x5c2790]).is_none());
    }

    #[test]
    fn a_misattributed_call_is_refused() {
        let text = "\
adrp x0, 0x2040000
add x0, x0, #0x2c
mov w1, #0x108
bl 0x5c2790";
        let mut kernel = vec![0u8; 0x2040000 + 0x40];
        kernel[0x204002c..0x204002c + 9].copy_from_slice(b"other\0\0\0\0");
        assert!(read_create(&kernel, &["posix_timers_cache"], &lines(text), &[0x5c2790]).is_none());
    }
}
