//! `CONFIG_SCHED_PROXY_EXEC` and the kernel command line's `sched_proxy_exec=`
//! switch.
//!
//! GKI 6.18 ships `CONFIG_SCHED_PROXY_EXEC=y` with its static key enabled by
//! default (`DEFINE_STATIC_KEY_TRUE(__sched_proxy_exec)`); GKI 6.12 also sets
//! the config but defaults the static key off (`DEFINE_STATIC_KEY_FALSE`).
//! The initial value is therefore an image fact:
//! [`default_enabled_from_image`] reads `__sched_proxy_exec`'s `enabled` word
//! (`1` in `.data`, `0` in `.bss`). With proxy execution on, the timer
//! route's killable trigger cannot make `mmap_read_lock_killable()` return
//! `-EINTR` after `de_thread()`: the waiter stays behind `blocked_on` until
//! the writer releases, the slowpath sees `waiter.task == NULL`
//! (`rwsem_mark_wake` clears it first), and `exec_mmap()` succeeds; the timer
//! node is dequeued on the success path. The boot cmdline
//! `sched_proxy_exec=0` (parsed by `setup_proxy_exec`) is the only way to
//! disable the static key (the sysfs toggle is one-way enable).
//!
//! The token parser mirrors the kernel's `setup_proxy_exec()` +
//! `kstrtobool()`: the last valid occurrence wins, malformed values are
//! ignored (leaving the previous state), and no token leaves the image's
//! static-key default.

use std::collections::{BTreeMap, BTreeSet};

use crate::kallsyms;
use crate::timer::derive::TriggerShape;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CmdlineSource {
    /// Human-readable provenance (e.g. "vendor_boot dtb /chosen/bootargs").
    pub label: &'static str,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CmdlineDecision {
    /// `Some(true)` = enabled, `Some(false)` = disabled, `None` = no valid
    /// `sched_proxy_exec` token in the supplied command lines.
    pub state: Option<bool>,
    /// The last valid token that set `state` (`sched_proxy_exec=0`, ...).
    pub token: Option<String>,
    /// The source carrying that token.
    pub source: Option<&'static str>,
    /// Number of non-empty command-line fragments examined.
    pub sources: usize,
}

/// `kstrtobool()` from `lib/kstrtox.c`: the leading character (with the
/// two-character `on`/`off` forms) decides; extra trailing characters are
/// not checked. A value with an unrecognised first character returns `None`
/// (the kernel logs "Unable to parse sched_proxy_exec=" and leaves the key
/// unchanged).
pub fn kstrtobool(value: &str) -> Option<bool> {
    let mut chars = value.chars();
    let first = chars.next()?;
    match first {
        'e' | 'E' | 'y' | 'Y' | 't' | 'T' | '1' => Some(true),
        'd' | 'D' | 'n' | 'N' | 'f' | 'F' | '0' => Some(false),
        'o' | 'O' => match chars.next()? {
            'n' | 'N' => Some(true),
            'f' | 'F' => Some(false),
            _ => None,
        },
        _ => None,
    }
}

/// Feed one command-line fragment into the running `sched_proxy_exec` state.
/// `state` starts as `None` (GKI default: enabled); only a valid
/// `sched_proxy_exec=...` or bare `sched_proxy_exec` updates it.
pub fn scan_sched_proxy_exec(
    text: &str,
    state: &mut Option<bool>,
    token: &mut Option<String>,
) -> bool {
    let mut seen = false;
    for word in text.split_whitespace() {
        if word == "sched_proxy_exec" {
            // setup_proxy_exec("") leaves proxy_enable=true and enables the
            // key; a bare token is therefore a valid "on" (the default).
            *state = Some(true);
            *token = Some(word.to_string());
            seen = true;
            continue;
        }
        let Some(value) = word.strip_prefix("sched_proxy_exec=") else {
            continue;
        };
        if let Some(flag) = kstrtobool(value) {
            *state = Some(flag);
            *token = Some(word.to_string());
            seen = true;
        }
    }
    seen
}

/// The effective `sched_proxy_exec` value across the supplied command-line
/// fragments, in bootloader concatenation order.
pub fn sched_proxy_exec_decision(sources: &[CmdlineSource]) -> CmdlineDecision {
    let mut decision = CmdlineDecision::default();
    for source in sources {
        if source.text.trim().is_empty() {
            continue;
        }
        decision.sources += 1;
        let mut state = decision.state;
        let mut token = decision.token.clone();
        if scan_sched_proxy_exec(&source.text, &mut state, &mut token) {
            decision.source = Some(source.label);
        }
        decision.state = state;
        decision.token = token;
    }
    decision
}

/// The image's initial `__sched_proxy_exec` static key state: reads the
/// `struct static_key.enabled` word (the first `u32` of the symbol). A symbol
/// in `.bss` (past the end of the Image file) is zero-initialised (`false`,
/// the 6.12 layout); `DEFINE_STATIC_KEY_TRUE` stores `1` in `.data` (6.18).
/// `None` = the symbol is missing, ambiguous, or the word is not 0/1.
pub fn default_enabled_from_image(
    symbols: &BTreeMap<String, BTreeSet<u64>>,
    kernel: &[u8],
) -> Option<bool> {
    let base = kallsyms::unique(symbols, "_text").or_else(|| kallsyms::unique(symbols, "_head"))?;
    let va = kallsyms::unique(symbols, "__sched_proxy_exec")?;
    let rel = va.wrapping_sub(base);
    if rel > usize::MAX as u64 {
        return None;
    }
    let rel = rel as usize;
    let enabled = if rel.saturating_add(4) <= kernel.len() {
        u32::from_le_bytes(kernel[rel..rel + 4].try_into().unwrap())
    } else {
        0
    };
    match enabled {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

/// Whether the proxy-execution guard blocks the timer route.
///
/// Applies only when the image config says `CONFIG_SCHED_PROXY_EXEC=y` and
/// the timer trigger is `killable`. The effective state is the last valid
/// cmdline token, else the image's static-key default ([`default_enabled_from_image`]);
/// the route is blocked whenever that state is enabled or cannot be proved
/// disabled.
pub fn timer_proxy_exec_block(
    config_sched_proxy_exec: &str,
    default_enabled: Option<bool>,
    trigger: Option<TriggerShape>,
    decision: &CmdlineDecision,
) -> Option<String> {
    if config_sched_proxy_exec != "y" || trigger != Some(TriggerShape::Killable) {
        return None;
    }
    if decision.state == Some(false) {
        return None;
    }
    if let Some(true) = decision.state {
        return Some(format!(
            "CONFIG_SCHED_PROXY_EXEC=y and the kernel command line enables proxy execution \
             ({} from {}); the killable trigger cannot force -EINTR after de_thread",
            decision.token.as_deref().unwrap_or("sched_proxy_exec"),
            decision.source.unwrap_or("cmdline")
        ));
    }
    match default_enabled {
        Some(false) => None,
        Some(true) => Some(if decision.sources == 0 {
            "CONFIG_SCHED_PROXY_EXEC=y and the image's __sched_proxy_exec defaults enabled \
             (static key = 1); no kernel command line was supplied to prove sched_proxy_exec=0 \
             (pass --vendor-boot and/or --dtbo, or a boot.img whose header/DTB carries the \
             cmdline); the killable trigger cannot force -EINTR after de_thread"
                .to_string()
        } else {
            "CONFIG_SCHED_PROXY_EXEC=y and the image's __sched_proxy_exec defaults enabled \
             (static key = 1); the supplied kernel command line lacks sched_proxy_exec=0; \
             the killable trigger cannot force -EINTR after de_thread"
                .to_string()
        }),
        None => Some(
            "CONFIG_SCHED_PROXY_EXEC=y but the image's __sched_proxy_exec initial state could \
             not be read (symbol missing/ambiguous or a non-0/1 word); cannot prove proxy \
             execution disabled; the killable trigger cannot force -EINTR after de_thread"
                .to_string(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sources(texts: &[(&'static str, &str)]) -> Vec<CmdlineSource> {
        texts
            .iter()
            .map(|(label, text)| CmdlineSource {
                label,
                text: text.to_string(),
            })
            .collect()
    }

    #[test]
    fn kstrtobool_matches_the_kernel_prefixes() {
        for (value, expected) in [
            ("0", Some(false)),
            ("n", Some(false)),
            ("N", Some(false)),
            ("no", Some(false)),
            ("f", Some(false)),
            ("false", Some(false)),
            ("off", Some(false)),
            ("1", Some(true)),
            ("y", Some(true)),
            ("Y", Some(true)),
            ("yes", Some(true)),
            ("t", Some(true)),
            ("true", Some(true)),
            ("on", Some(true)),
            ("e", Some(true)),
            ("d", Some(false)),
        ] {
            assert_eq!(kstrtobool(value), expected, "value={value}");
        }
        for value in ["", "maybe", "x", "o", "oX"] {
            assert_eq!(kstrtobool(value), None, "value={value}");
        }
    }

    #[test]
    fn last_valid_token_wins_and_malformed_ones_are_ignored() {
        let decision = sched_proxy_exec_decision(&sources(&[(
            "cmdline",
            "quiet sched_proxy_exec=1 sched_proxy_exec=0 sched_proxy_exec=bogus",
        )]));
        assert_eq!(decision.state, Some(false));
        assert_eq!(decision.token.as_deref(), Some("sched_proxy_exec=0"));
        let decision = sched_proxy_exec_decision(&sources(&[(
            "cmdline",
            "sched_proxy_exec=0 sched_proxy_exec=on",
        )]));
        assert_eq!(decision.state, Some(true));
    }

    #[test]
    fn absent_token_uses_the_default_enabled_state() {
        let decision = sched_proxy_exec_decision(&sources(&[
            ("boot image cmdline", "console=tty0 quiet"),
            (
                "vendor_boot dtb /chosen/bootargs",
                "transparent_hugepage=never",
            ),
        ]));
        assert_eq!(decision.state, None);
        assert_eq!(decision.sources, 2);
        let reason =
            timer_proxy_exec_block("y", Some(true), Some(TriggerShape::Killable), &decision)
                .unwrap();
        assert!(reason.contains("defaults enabled"), "{reason}");
        assert!(reason.contains("lacks sched_proxy_exec=0"), "{reason}");
        // 6.12 layout: DEFINE_STATIC_KEY_FALSE -> default off, no token needed.
        assert_eq!(
            timer_proxy_exec_block("y", Some(false), Some(TriggerShape::Killable), &decision),
            None
        );
        // Unknown static-key state fails closed.
        let reason =
            timer_proxy_exec_block("y", None, Some(TriggerShape::Killable), &decision).unwrap();
        assert!(reason.contains("could not be read"), "{reason}");
    }

    #[test]
    fn no_supplied_cmdline_fails_closed_when_default_enabled() {
        let decision = sched_proxy_exec_decision(&[]);
        assert_eq!(decision.sources, 0);
        let reason =
            timer_proxy_exec_block("y", Some(true), Some(TriggerShape::Killable), &decision)
                .unwrap();
        assert!(
            reason.contains("no kernel command line was supplied"),
            "{reason}"
        );
        // Default-off image with no cmdline is fine.
        assert_eq!(
            timer_proxy_exec_block("y", Some(false), Some(TriggerShape::Killable), &decision),
            None
        );
    }

    #[test]
    fn disabled_cmdline_passes_the_guard_and_other_cases_are_not_applicable() {
        let decision = sched_proxy_exec_decision(&sources(&[(
            "vendor_boot dtb /chosen/bootargs",
            "console=tty0\tsched_proxy_exec=0\tandroid_arch_task_struct_size=512",
        )]));
        assert_eq!(decision.state, Some(false));
        assert_eq!(decision.source, Some("vendor_boot dtb /chosen/bootargs"));
        assert_eq!(
            timer_proxy_exec_block("y", Some(true), Some(TriggerShape::Killable), &decision),
            None
        );
        assert_eq!(
            timer_proxy_exec_block("n", Some(true), Some(TriggerShape::Killable), &decision),
            None
        );
        assert_eq!(
            timer_proxy_exec_block("y", Some(true), Some(TriggerShape::CoreState), &decision),
            None
        );
        assert_eq!(
            timer_proxy_exec_block("y", Some(true), Some(TriggerShape::Unknown), &decision),
            None
        );
    }

    #[test]
    fn explicit_enable_blocks_even_when_the_default_is_off() {
        let decision = sched_proxy_exec_decision(&sources(&[("cmdline", "sched_proxy_exec=1")]));
        let reason =
            timer_proxy_exec_block("y", Some(false), Some(TriggerShape::Killable), &decision)
                .unwrap();
        assert!(reason.contains("kernel command line enables"), "{reason}");
    }

    #[test]
    fn default_state_is_read_from_the_static_key_word() {
        let mut symbols: BTreeMap<String, BTreeSet<u64>> = BTreeMap::new();
        symbols.insert("_text".to_string(), BTreeSet::from([0xffff_ffc0_8000_0000]));
        symbols.insert(
            "__sched_proxy_exec".to_string(),
            BTreeSet::from([0xffff_ffc0_8000_0000 + 0x20]),
        );
        let mut image = vec![0u8; 0x40];
        image[0x20..0x24].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(default_enabled_from_image(&symbols, &image), Some(true));
        image[0x20..0x24].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(default_enabled_from_image(&symbols, &image), Some(false));
        // BSS past the end of the Image file: zero-initialised.
        let mut bss_symbols = symbols.clone();
        bss_symbols.insert(
            "__sched_proxy_exec".to_string(),
            BTreeSet::from([0xffff_ffc0_8000_0000 + 0x80]),
        );
        assert_eq!(
            default_enabled_from_image(&bss_symbols, &image),
            Some(false)
        );
        // A non-0/1 word is not a static key; refuse.
        image[0x20..0x24].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(default_enabled_from_image(&symbols, &image), None);
        // Missing symbol -> unknown.
        symbols.remove("__sched_proxy_exec");
        assert_eq!(default_enabled_from_image(&symbols, &image), None);
    }
}
