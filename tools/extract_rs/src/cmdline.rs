// SPDX-License-Identifier: Apache-2.0

//! Kernel command-line carriers and the boot-time parameters the profile
//! constants depend on.
//!
//! Android boot header v3/v4 splits the kernel command line across several
//! carriers: the boot image header `cmdline`, the `vendor_boot` header
//! `cmdline`, the bootloader-provided DTB `/chosen/bootargs` (vendor_boot's
//! embedded DTBO, or `dtbo.img` overlays), bootconfig, and the Image's
//! built-in `CONFIG_CMDLINE`. The bootloader concatenates them and the kernel
//! early-param handlers (`parse_early_param` -> `do_early_param` -> the
//! handler) see the merged line with the last valid token winning.
//!
//! A token in any carrier the caller did not supply cannot be ruled out, so
//! the carriers have to be complete before the absence of a token means the
//! kernel default. `sched_proxy_exec` (see `proxy_exec`) and
//! `android_arch_task_struct_size` (here) are the two profile facts that come
//! from this line.

use crate::ikconfig::KernelConfig;
use crate::proxy_exec::CmdlineSource;

/// The Image's built-in command line (`CONFIG_CMDLINE`) and the kernel's merge
/// mode (`drivers/of/fdt.c` `early_init_dt_scan_chosen`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BuiltinCmdline {
    /// IKCONFIG was readable; when false the built-in command line is unknown.
    pub known: bool,
    /// `CONFIG_CMDLINE` text (`None` when empty or unset).
    pub text: Option<String>,
    /// `CONFIG_CMDLINE_FORCE=y`: the built-in replaces every bootloader carrier.
    pub force: bool,
    /// `CONFIG_CMDLINE_EXTEND=y`: the built-in is prepended to the bootloader
    /// command line (later bootloader tokens win).
    pub extend: bool,
}

impl BuiltinCmdline {
    pub fn from_config(config: Option<&KernelConfig>) -> BuiltinCmdline {
        let Some(config) = config else {
            return BuiltinCmdline::default();
        };
        // The IKCONFIG parser writes `# CONFIG_CMDLINE is not set` as "n" and
        // keeps the quotes of a set string value; strip them here.
        let raw = config.value("CONFIG_CMDLINE");
        let raw = raw
            .strip_prefix('"')
            .and_then(|value| value.strip_suffix('"'))
            .unwrap_or(raw);
        let text = if raw.is_empty() || raw == "n" {
            None
        } else {
            Some(raw.to_string())
        };
        BuiltinCmdline {
            known: true,
            text,
            force: config.value("CONFIG_CMDLINE_FORCE") == "y",
            extend: config.value("CONFIG_CMDLINE_EXTEND") == "y",
        }
    }
}

/// The bootloader-carried command-line fragments plus the Image's built-in
/// command line, and whether the bootloader carriers are complete for the
/// boot format.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CmdlineEvidence {
    /// Fragments in the order the bootloader concatenates them.
    pub bootloader: Vec<CmdlineSource>,
    pub builtin: BuiltinCmdline,
    /// True when the supplied carriers cover every place the boot format can
    /// carry a command-line token (or `CONFIG_CMDLINE_FORCE` makes the
    /// built-in authoritative).
    pub complete: bool,
    pub incomplete_reason: Option<String>,
}

impl CmdlineEvidence {
    /// The command line the kernel's early params see, built-in included, in
    /// `static_command_line` order (bootconfig extra -> boot command line).
    pub fn effective(&self) -> Vec<CmdlineSource> {
        let builtin = self
            .builtin
            .text
            .as_ref()
            .filter(|text| !text.trim().is_empty())
            .map(|text| CmdlineSource {
                label: "built-in CONFIG_CMDLINE",
                text: text.clone(),
            });
        if !self.builtin.known {
            // Without IKCONFIG the built-in command line is unknown; callers
            // must fail closed for a cmdline-dependent fact.
            return self.bootloader.clone();
        }
        if self.builtin.force {
            // overwrite_incoming_cmdline = 1, read_dt_cmdline = 0: the
            // built-in is the whole command line (even when empty).
            return builtin.into_iter().collect();
        }
        if self.builtin.extend {
            // concat_cmdline: CONFIG_CMDLINE first, then the bootloader line
            // (last valid token wins, so the bootloader wins a conflict).
            let mut out = Vec::new();
            if let Some(builtin) = builtin {
                out.push(builtin);
            }
            out.extend(self.bootloader.iter().cloned());
            return out;
        }
        // FROM_BOOTLOADER: the bootloader line replaces the built-in; the
        // built-in applies only when the bootloader supplied no text.
        if self
            .bootloader
            .iter()
            .any(|source| !source.text.trim().is_empty())
        {
            self.bootloader.clone()
        } else {
            builtin.into_iter().collect()
        }
    }

    /// The bootloader-carried command line in concatenation order, without the
    /// Image's built-in `CONFIG_CMDLINE`: what a bootloader would hand the
    /// kernel (and what a QEMU `-append` line needs, since the guest kernel
    /// applies its own built-in command line).
    pub fn bootloader_cmdline(&self) -> String {
        self.bootloader
            .iter()
            .map(|source| source.text.trim())
            .filter(|text| !text.is_empty())
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// `Some(reason)` when the cmdline-dependent facts cannot be settled from
    /// the supplied carriers.
    pub fn require_complete_reason(&self) -> Option<String> {
        if self.complete {
            None
        } else {
            Some(self.incomplete_reason.clone().unwrap_or_else(|| {
                "the kernel command-line carriers are incomplete".to_string()
            }))
        }
    }
}

/// The QEMU CPU model an Image needs: `CONFIG_ARM64_BTI_KERNEL=y` images
/// execute BTI and need `-cpu max` on virt; the older GKI Images boot on the
/// default `cortex-a57`. Callers may override it explicitly.
pub fn qemu_cpu_model(config: Option<&KernelConfig>) -> &'static str {
    match config {
        Some(config) if config.value("CONFIG_ARM64_BTI_KERNEL") == "y" => "max",
        _ => "cortex-a57",
    }
}

/// `memparse()` from `lib/cmdline.c`: `simple_strtoull(ptr, &end, 0)` (radix
/// 0: `0x` hex, leading `0` octal, otherwise decimal, wrapping on overflow)
/// followed by one optional `K`/`M`/`G`/`T`/`P`/`E` suffix, each a `<< 10`.
/// Trailing characters are ignored, matching the kernel's handler.
pub fn memparse(text: &str) -> u64 {
    let bytes = text.as_bytes();
    let mut index = 0usize;
    let base: u64;
    // `_parse_integer_fixup_radix`.
    if bytes.first() == Some(&b'0') {
        let next = bytes.get(1).map(|byte| byte.to_ascii_lowercase());
        let third_is_hex = bytes.get(2).is_some_and(|byte| byte.is_ascii_hexdigit());
        if next == Some(b'x') && third_is_hex {
            base = 16;
            index = 2;
        } else {
            base = 8;
        }
    } else {
        base = 10;
    }
    let mut value: u64 = 0;
    while let Some(&byte) = bytes.get(index) {
        let digit = match byte {
            b'0'..=b'9' => u64::from(byte - b'0'),
            b'a'..=b'f' => u64::from(byte - b'a') + 10,
            b'A'..=b'F' => u64::from(byte - b'A') + 10,
            _ => break,
        };
        if digit >= base {
            break;
        }
        value = value.wrapping_mul(base).wrapping_add(digit);
        index += 1;
    }
    let shift = match bytes.get(index).map(|byte| byte.to_ascii_lowercase()) {
        Some(b'k') => 1,
        Some(b'm') => 2,
        Some(b'g') => 3,
        Some(b't') => 4,
        Some(b'p') => 5,
        Some(b'e') => 6,
        _ => 0,
    };
    value.wrapping_shl(shift * 10)
}

/// The effective `android_arch_task_struct_size=` value across the supplied
/// command-line fragments, in bootloader concatenation order.
///
/// Mirrors `task_struct_vendor_size_setup()` (init/main.c, compiled under
/// `CONFIG_GKI_DYNAMIC_TASK_STRUCT_SIZE`): a token is valid when its
/// `memparse()` value is at most `CONFIG_GKI_TASK_STRUCT_VENDOR_SIZE_MAX`;
/// invalid tokens are ignored and leave the previous value in place; the last
/// valid token wins; a bare `android_arch_task_struct_size` has no value and
/// is ignored (`str == NULL` -> `-EINVAL`). Tokens after `--` are init args.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TaskStructSizeDecision {
    /// Applied vendor delta in bytes; `None` = no valid token, the kernel's
    /// default `sizeof(struct task_struct)` applies.
    pub delta: Option<u64>,
    pub token: Option<String>,
    pub source: Option<String>,
}

/// The `android_arch_task_struct_size=` decision, already proved valid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskStructBootarg {
    pub delta: u64,
    pub token: Option<String>,
    pub source: Option<String>,
}

pub fn android_arch_task_struct_size_decision(
    sources: &[CmdlineSource],
    vendor_max: u64,
) -> TaskStructSizeDecision {
    let mut out = TaskStructSizeDecision::default();
    let mut stopped = false;
    for source in sources {
        if stopped {
            break;
        }
        for word in source.text.split_whitespace() {
            if word == "--" {
                stopped = true;
                break;
            }
            let Some(value) = word.strip_prefix("android_arch_task_struct_size=") else {
                continue;
            };
            let size = memparse(value);
            if size > vendor_max {
                continue;
            }
            out.delta = Some(size);
            out.token = Some(word.to_string());
            out.source = Some(source.label.to_string());
        }
    }
    out
}

/// The `task_struct` bootarg delta the extractor can apply: `None` until the
/// command-line carriers are complete and the Image's IKCONFIG gives the
/// vendor-delta bound. A complete line with no token yields delta 0 (the
/// kernel default `sizeof(struct task_struct)`).
pub fn resolve_task_struct_bootarg(
    evidence: &CmdlineEvidence,
    config: Option<&KernelConfig>,
) -> Option<TaskStructBootarg> {
    if !evidence.builtin.known || !evidence.complete {
        return None;
    }
    let vendor_max = vendor_size_max(config)?;
    let decision = android_arch_task_struct_size_decision(&evidence.effective(), vendor_max);
    Some(TaskStructBootarg {
        delta: decision.delta.unwrap_or(0),
        token: decision.token,
        source: decision.source,
    })
}

/// `CONFIG_GKI_TASK_STRUCT_VENDOR_SIZE_MAX` from the Image's IKCONFIG (the
/// kernel's bound on the vendor delta).
pub fn vendor_size_max(config: Option<&KernelConfig>) -> Option<u64> {
    let raw = config?.value("CONFIG_GKI_TASK_STRUCT_VENDOR_SIZE_MAX");
    if raw.is_empty() || raw == "n" {
        return None;
    }
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        raw.parse::<u64>().ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ikconfig::KernelConfig;

    fn sources(texts: &[(&'static str, &str)]) -> Vec<CmdlineSource> {
        texts
            .iter()
            .map(|(label, text)| CmdlineSource {
                label,
                text: text.to_string(),
            })
            .collect()
    }

    fn config(text: &str) -> KernelConfig {
        KernelConfig::from_text_for_tests(text)
    }

    #[test]
    fn memparse_matches_the_kernel_radix_and_suffix_rules() {
        for (text, expected) in [
            ("512", 512),
            ("0x200", 512),
            ("01000", 512),
            ("1k", 1024),
            ("1K", 1024),
            ("2m", 2 << 20),
            ("3G", 3 << 30),
            ("1T", 1 << 40),
            ("", 0),
            ("k", 0),
            ("0", 0),
            ("08", 0),
            ("512x", 512),
        ] {
            assert_eq!(memparse(text), expected, "text={text}");
        }
    }

    #[test]
    fn task_struct_size_last_valid_token_wins_and_invalid_is_ignored() {
        let src = sources(&[(
            "vendor_boot dtb /chosen/bootargs",
            "quiet android_arch_task_struct_size=512 android_arch_task_struct_size=2048 \
             android_arch_task_struct_size=9999",
        )]);
        // 2048 and 9999 both exceed 1280, so they are ignored and the
        // earlier valid 512 stays.
        let decision = android_arch_task_struct_size_decision(&src, 1280);
        assert_eq!(decision.delta, Some(512));
        let src = sources(&[(
            "vendor_boot dtb /chosen/bootargs",
            "android_arch_task_struct_size=256 android_arch_task_struct_size=0x200 \
             android_arch_task_struct_size=9999",
        )]);
        let decision = android_arch_task_struct_size_decision(&src, 1280);
        assert_eq!(decision.delta, Some(0x200));
        assert_eq!(
            decision.token.as_deref(),
            Some("android_arch_task_struct_size=0x200")
        );
        assert_eq!(
            decision.source.as_deref(),
            Some("vendor_boot dtb /chosen/bootargs")
        );
    }

    #[test]
    fn bare_token_is_ignored_and_double_dash_stops_the_scan() {
        let src = sources(&[
            ("boot image header cmdline", "android_arch_task_struct_size"),
            (
                "vendor_boot dtb /chosen/bootargs",
                "android_arch_task_struct_size=512 -- android_arch_task_struct_size=64",
            ),
        ]);
        let decision = android_arch_task_struct_size_decision(&src, 1280);
        assert_eq!(decision.delta, Some(512));
        let src = sources(&[
            ("boot image header cmdline", "-- android_arch_task_struct_size=64"),
            ("vendor_boot dtb /chosen/bootargs", "android_arch_task_struct_size=512"),
        ]);
        let decision = android_arch_task_struct_size_decision(&src, 1280);
        assert_eq!(decision.delta, None);
        assert_eq!(decision.token, None);
    }

    #[test]
    fn task_struct_size_decision_reads_across_fragments_in_order() {
        let src = sources(&[
            ("boot image header cmdline", "android_arch_task_struct_size=128"),
            (
                "vendor_boot dtb /chosen/bootargs",
                "android_arch_task_struct_size=512",
            ),
        ]);
        let decision = android_arch_task_struct_size_decision(&src, 1280);
        assert_eq!(decision.delta, Some(512));
        assert_eq!(
            decision.source.as_deref(),
            Some("vendor_boot dtb /chosen/bootargs")
        );
    }

    #[test]
    fn effective_composes_builtin_cmdline_like_the_kernel() {
        let boot = sources(&[("boot image header cmdline", "quiet")]);
        // FROM_BOOTLOADER: bootloader text replaces the built-in.
        let evidence = CmdlineEvidence {
            bootloader: boot.clone(),
            builtin: BuiltinCmdline {
                known: true,
                text: Some("console=ttynull".to_string()),
                force: false,
                extend: false,
            },
            complete: true,
            incomplete_reason: None,
        };
        let effective = evidence.effective();
        assert_eq!(effective.len(), 1);
        assert_eq!(effective[0].text, "quiet");
        // EXTEND: built-in first, bootloader after.
        let evidence = CmdlineEvidence {
            bootloader: boot.clone(),
            builtin: BuiltinCmdline {
                known: true,
                text: Some("console=ttynull".to_string()),
                force: false,
                extend: true,
            },
            complete: true,
            incomplete_reason: None,
        };
        let effective = evidence.effective();
        assert_eq!(effective.len(), 2);
        assert_eq!(effective[0].label, "built-in CONFIG_CMDLINE");
        assert_eq!(effective[1].text, "quiet");
        // FORCE: the built-in replaces the bootloader line.
        let evidence = CmdlineEvidence {
            bootloader: boot.clone(),
            builtin: BuiltinCmdline {
                known: true,
                text: Some("console=ttynull sched_proxy_exec=0".to_string()),
                force: true,
                extend: false,
            },
            complete: true,
            incomplete_reason: None,
        };
        let effective = evidence.effective();
        assert_eq!(effective.len(), 1);
        assert_eq!(effective[0].label, "built-in CONFIG_CMDLINE");
        // Empty bootloader line falls back to the built-in.
        let evidence = CmdlineEvidence {
            bootloader: Vec::new(),
            builtin: BuiltinCmdline {
                known: true,
                text: Some("console=ttynull".to_string()),
                force: false,
                extend: false,
            },
            complete: true,
            incomplete_reason: None,
        };
        let effective = evidence.effective();
        assert_eq!(effective.len(), 1);
        assert_eq!(effective[0].text, "console=ttynull");
    }

    #[test]
    fn bootloader_cmdline_joins_the_fragments_without_the_builtin() {
        let evidence = CmdlineEvidence {
            bootloader: sources(&[
                ("boot image header cmdline", "  "),
                ("vendor_boot header cmdline", " buildvariant=user "),
                ("vendor_boot dtb /chosen/bootargs", "sched_proxy_exec=0  android_arch_task_struct_size=512"),
            ]),
            builtin: BuiltinCmdline {
                known: true,
                text: Some("console=ttynull".to_string()),
                force: false,
                extend: true,
            },
            complete: true,
            incomplete_reason: None,
        };
        assert_eq!(
            evidence.bootloader_cmdline(),
            "buildvariant=user sched_proxy_exec=0  android_arch_task_struct_size=512"
        );
    }

    #[test]
    fn qemu_cpu_model_follows_the_bti_kernel_config() {
        let bti = config("CONFIG_ARM64_BTI_KERNEL=y\n");
        assert_eq!(qemu_cpu_model(Some(&bti)), "max");
        let plain = config("CONFIG_ARM64_BTI_KERNEL=n\n");
        assert_eq!(qemu_cpu_model(Some(&plain)), "cortex-a57");
        assert_eq!(qemu_cpu_model(None), "cortex-a57");
    }

    #[test]
    fn builtin_cmdline_reads_ikconfig_values() {
        let cfg = config("CONFIG_CMDLINE=\"console=ttynull quiet\"\nCONFIG_CMDLINE_EXTEND=y\n");
        let builtin = BuiltinCmdline::from_config(Some(&cfg));
        assert!(builtin.known);
        assert_eq!(builtin.text.as_deref(), Some("console=ttynull quiet"));
        assert!(builtin.extend);
        assert!(!builtin.force);
        let cfg = config("# CONFIG_CMDLINE is not set\n# CONFIG_CMDLINE_FORCE is not set\n");
        let builtin = BuiltinCmdline::from_config(Some(&cfg));
        assert!(builtin.known);
        assert_eq!(builtin.text, None);
        assert!(!builtin.force);
        let builtin = BuiltinCmdline::from_config(None);
        assert!(!builtin.known);
    }

    #[test]
    fn resolve_task_struct_bootarg_requires_complete_evidence_and_config_bound() {
        let cfg = config(
            "CONFIG_GKI_DYNAMIC_TASK_STRUCT_SIZE=y\n\
             CONFIG_GKI_TASK_STRUCT_VENDOR_SIZE_MAX=1280\n",
        );
        let evidence = CmdlineEvidence {
            bootloader: sources(&[(
                "vendor_boot dtb /chosen/bootargs",
                "android_arch_task_struct_size=512",
            )]),
            builtin: BuiltinCmdline {
                known: true,
                text: None,
                force: false,
                extend: false,
            },
            complete: true,
            incomplete_reason: None,
        };
        let bootarg = resolve_task_struct_bootarg(&evidence, Some(&cfg)).unwrap();
        assert_eq!(bootarg.delta, 512);
        assert_eq!(
            bootarg.token.as_deref(),
            Some("android_arch_task_struct_size=512")
        );
        // A complete command line with no token means the kernel default 0.
        let evidence = CmdlineEvidence {
            bootloader: sources(&[("vendor_boot dtb /chosen/bootargs", "quiet")]),
            ..evidence
        };
        let bootarg = resolve_task_struct_bootarg(&evidence, Some(&cfg)).unwrap();
        assert_eq!(bootarg.delta, 0);
        assert_eq!(bootarg.token, None);
        // Incomplete carriers or no config bound: no decision.
        let evidence = CmdlineEvidence {
            complete: false,
            incomplete_reason: Some("supply --vendor-boot".to_string()),
            ..evidence
        };
        assert!(resolve_task_struct_bootarg(&evidence, Some(&cfg)).is_none());
        assert!(resolve_task_struct_bootarg(&evidence, None).is_none());
    }

    #[test]
    fn vendor_size_max_reads_the_config_and_missing_is_none() {
        let cfg = config("CONFIG_GKI_TASK_STRUCT_VENDOR_SIZE_MAX=1280\n");
        assert_eq!(vendor_size_max(Some(&cfg)), Some(1280));
        let cfg = config("# CONFIG_GKI_TASK_STRUCT_VENDOR_SIZE_MAX is not set\n");
        assert_eq!(vendor_size_max(Some(&cfg)), None);
        assert_eq!(vendor_size_max(None), None);
    }
}
