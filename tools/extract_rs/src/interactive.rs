//! Interactive profile generation: typed questions, a terminal frontend and a
//! JSON-lines protocol for a UI frontend (the Android app).
//!
//! The extractor owns the generation flow and decides what still needs an
//! answer (a sidecar image, a lock plan, a stride). Frontends only render a
//! [Question] and return an [Answer]; the questions carry semantic fields, not
//! prose, so the terminal frontend and a UI frontend can localize their own
//! wording.

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;

use serde::Serialize;

use crate::error::{ExtractError, Result};
use crate::options::{Plan, RoutePlans};

/// The slab stride range the v4 profile schema accepts.
pub const STRIDE_MIN: u64 = 64;
pub const STRIDE_MAX: u64 = 8192;

/// The terminal frontend's prompt language. The JSON protocol is
/// language-neutral: [Question] carries semantic fields only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lang {
    English,
    SimplifiedChinese,
}

impl Lang {
    /// Map a locale spelling (`zh-CN`, `zh_CN.UTF-8`, `en_US`, …) to a
    /// supported language; `None` for other/C/POSIX locales.
    pub fn from_locale(text: &str) -> Option<Self> {
        let lower = text.trim().to_ascii_lowercase();
        if lower.is_empty() {
            return None;
        }
        if lower.starts_with("zh") {
            Some(Self::SimplifiedChinese)
        } else if lower.starts_with("en") {
            Some(Self::English)
        } else {
            None
        }
    }

    /// Resolve `--lang` (`auto`, `en`, `zh`/`zh-CN`). On `auto`, the process
    /// locale (LC_ALL, LC_MESSAGES, LANG) wins when it names a supported
    /// language, then the Android locale, else English.
    pub fn resolve(flag: &str, android_locale: Option<&str>) -> Result<Self> {
        let trimmed = flag.trim();
        if !trimmed.eq_ignore_ascii_case("auto") {
            if let Some(lang) = Self::from_locale(trimmed) {
                return Ok(lang);
            }
            return Err(ExtractError::new(format!(
                "--lang {flag}: expected auto, en or zh-CN"
            )));
        }
        for key in ["LC_ALL", "LC_MESSAGES", "LANG"] {
            if let Ok(value) = std::env::var(key) {
                if let Some(lang) = Self::from_locale(&value) {
                    return Ok(lang);
                }
            }
        }
        if let Some(lang) = android_locale.and_then(Self::from_locale) {
            return Ok(lang);
        }
        Ok(Self::English)
    }
}

/// A sidecar image the interactive session can ask for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SidecarSlot {
    VendorBoot,
    Dtbo,
    XblConfig,
    Uefi,
}

impl SidecarSlot {
    pub fn id(self) -> &'static str {
        match self {
            SidecarSlot::VendorBoot => "vendor_boot",
            SidecarSlot::Dtbo => "dtbo",
            SidecarSlot::XblConfig => "xbl_config",
            SidecarSlot::Uefi => "uefi",
        }
    }

    /// The conventional file name, for logs and terminal prompts.
    pub fn file_name(self) -> &'static str {
        match self {
            SidecarSlot::VendorBoot => "vendor_boot.img",
            SidecarSlot::Dtbo => "dtbo.img",
            SidecarSlot::XblConfig => "xbl_config.img",
            SidecarSlot::Uefi => "uefi.img",
        }
    }
}

/// Sidecars already supplied (by flag, by a payload partition, or by an
/// earlier interactive answer). An offered image is never asked again.
#[derive(Clone, Copy, Debug, Default)]
pub struct Offered {
    pub vendor_boot: bool,
    pub dtbo: bool,
    pub xbl_config: bool,
    pub uefi: bool,
}

impl Offered {
    pub fn set(&mut self, slot: SidecarSlot) {
        match slot {
            SidecarSlot::VendorBoot => self.vendor_boot = true,
            SidecarSlot::Dtbo => self.dtbo = true,
            SidecarSlot::XblConfig => self.xbl_config = true,
            SidecarSlot::Uefi => self.uefi = true,
        }
    }

    pub fn is_offered(&self, slot: SidecarSlot) -> bool {
        match slot {
            SidecarSlot::VendorBoot => self.vendor_boot,
            SidecarSlot::Dtbo => self.dtbo,
            SidecarSlot::XblConfig => self.xbl_config,
            SidecarSlot::Uefi => self.uefi,
        }
    }
}

/// The Samsung serial-array region: only safe on non-Samsung devices.
pub const SAMSUNG_REGION: &str = "s3c24xx_serial_ports";

/// The app's `RegionSafety` grade for one plan (port of Kotlin `RegionSafety`).
#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RegionGrade {
    Safe,
    Review,
    Unsafe,
}

/// `RegionSafety.classify(anchorName, scratchSource, Build.MANUFACTURER)`:
/// only a region naming `s3c24xx_serial_ports` is conditional — unsafe on a
/// Samsung device, safe on non-Samsung ones.
pub fn region_grade(
    anchor_name: Option<&str>,
    scratch_source: Option<&str>,
    manufacturer: &str,
) -> RegionGrade {
    let samsung_region = [anchor_name, scratch_source]
        .into_iter()
        .flatten()
        .any(|region| region == SAMSUNG_REGION);
    if !samsung_region {
        RegionGrade::Safe
    } else if manufacturer.trim().eq_ignore_ascii_case("samsung") {
        RegionGrade::Unsafe
    } else {
        RegionGrade::Review
    }
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct AnchorChoice {
    pub image: u64,
    pub bytes: u64,
    pub stride: u64,
}

/// One selectable lock plan in a [Question::LockPlan].
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct PlanChoice {
    /// Stable protocol id (`plan:<index>`).
    pub id: String,
    /// Short technical label (anchor region, plus the scratch region when it is
    /// not inside the anchor).
    pub label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub anchor_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scratch_source: Option<String>,
    pub conditioned: bool,
    /// Region-safety grade (`RegionSafety.classify`).
    pub grade: RegionGrade,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub anchor: Option<AnchorChoice>,
    /// Scratch image offset, when the plan has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scratch: Option<u64>,
}

/// A question the generation flow needs answered.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Question {
    /// Supply a sidecar image or skip it.
    Sidecar {
        /// `vendor_boot` | `dtbo` | `xbl_config` | `uefi`
        image: &'static str,
        /// `required` (the generation fails or falls back without it) or
        /// `recommended` (a calibration image).
        role: &'static str,
        /// `cmdline` | `phys_pair` | `calibration`
        reason: &'static str,
        /// What skipping means: `timer_omitted` | `timer_only` |
        /// `no_profile` | `default_phys`.
        skip_outcome: &'static str,
    },
    /// Choose the shared lock plan. When `page_offered` is true the frontend
    /// offers the page choice first (id `page`) before these options.
    LockPlan {
        page_offered: bool,
        options: Vec<PlanChoice>,
    },
    /// Choose whether the lock uses the shared anchor or the reclaimed page.
    LockSource {
        #[serde(skip_serializing_if = "Option::is_none")]
        anchor_name: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        anchor: Option<AnchorChoice>,
        /// Region-safety grade of the anchor option.
        anchor_grade: RegionGrade,
    },
    /// Ask for the device codename (the key for `devices.<codename>.phys`).
    /// Answer with `{"choice":"text","text":"<codename>"}` or `skip` for a
    /// device-less document.
    Device,
    /// Ask for the SoC family when neither getprop nor the sidecars settled
    /// it. Answer with one `options[]` value or `skip` (keeps `unknown`).
    SocFamily { options: Vec<&'static str> },
    /// Supply the slab stride (`value` 64..=8192) or skip it. `document` is the
    /// generated profile before the stride is written (for a frontend that
    /// measures the stride on the running kernel). `probe` carries the
    /// KernelSnitch evidence when the backend itself ran the native probe;
    /// absent otherwise.
    Stride {
        release: String,
        min: u64,
        max: u64,
        document: String,
        /// The root-measured `mm_struct` slab stride from `/proc/slabinfo`,
        /// when the CLI could read it (directly or via `su`); independent of
        /// the app's measured database.
        #[serde(skip_serializing_if = "Option::is_none")]
        root_measured: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        probe: Option<crate::probe::StrideQuestionProbe>,
    },
}

/// A frontend's answer to a [Question].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    Skip,
    Attach(PathBuf),
    /// A protocol choice id: `page`, `anchor`, `plan:<n>`, a SoC family, …
    Pick(String),
    Value(u64),
    /// A free-form text answer (the device codename).
    Text(String),
}

/// What the chosen lock plan does to the document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnchorEdit {
    /// Leave the document's anchor as the extractor derived it.
    Keep,
    /// Write the chosen page-free plan's anchor/scratch.
    Set {
        image: u64,
        bytes: u64,
        stride: u64,
        scratch: Option<u64>,
    },
    /// Page lock source: `ghostlock.anchor = null`.
    Strip,
}

/// The lock plan decision over the extractor's full plan list (the same rules
/// the app applies): one safe option is taken automatically, several safe
/// options are offered without a page row, conditioned options are offered
/// only when no safe option exists (with the page row), else no page-free plan.
#[derive(Clone, Debug)]
pub enum PlanDecision {
    Auto { option: PlanChoice },
    Offer { options: Vec<PlanChoice>, page_offered: bool },
    NoPageFree,
}

pub fn plan_label(plan: &Plan) -> String {
    let anchor = plan.anchor_name.as_deref().unwrap_or("page");
    match plan.scratch_source.as_deref() {
        Some(source) if source != "in-anchor" => format!("{anchor} + {source}"),
        _ => anchor.to_string(),
    }
}

pub fn plan_choice(plan: &Plan, id: String, manufacturer: &str) -> PlanChoice {
    PlanChoice {
        id,
        label: plan_label(plan),
        anchor_name: plan.anchor_name.clone(),
        scratch_source: plan.scratch_source.clone(),
        conditioned: plan.conditioned,
        grade: region_grade(plan.anchor_name.as_deref(), plan.scratch_source.as_deref(), manufacturer),
        anchor: plan.anchor.as_ref().map(|anchor| AnchorChoice {
            image: anchor.image,
            bytes: anchor.bytes,
            stride: anchor.stride,
        }),
        scratch: plan.scratch.as_ref().map(|scratch| scratch.image),
    }
}

pub fn plan_decision(plans: &RoutePlans, manufacturer: &str) -> PlanDecision {
    let safe: Vec<&Plan> = plans.page_free.iter().filter(|plan| !plan.conditioned).collect();
    let conditional: Vec<&Plan> = plans.page_free.iter().filter(|plan| plan.conditioned).collect();
    if safe.len() == 1 {
        PlanDecision::Auto {
            option: plan_choice(safe[0], "plan:0".to_string(), manufacturer),
        }
    } else if !safe.is_empty() {
        PlanDecision::Offer {
            options: safe
                .iter()
                .enumerate()
                .map(|(index, plan)| plan_choice(plan, format!("plan:{index}"), manufacturer))
                .collect(),
            page_offered: false,
        }
    } else if !conditional.is_empty() {
        PlanDecision::Offer {
            options: conditional
                .iter()
                .enumerate()
                .map(|(index, plan)| plan_choice(plan, format!("plan:{index}"), manufacturer))
                .collect(),
            page_offered: true,
        }
    } else {
        PlanDecision::NoPageFree
    }
}

/// True when the reported source already supplies the kernel physical load
/// (the Qualcomm calibration images or an explicit `--phys`).
pub fn source_supplies_load(source: &str) -> bool {
    let text = source.to_ascii_lowercase();
    text.contains("xbl_config") || text.contains("uefi") || text.contains("--phys")
}

/// The next required image from the extractor's `sidecar_required` token list
/// (`vendor_boot`, `dtbo`; `boot` is not attachable as a sidecar).
pub fn next_required_image(tokens: &[&str], offered: &Offered) -> Option<SidecarSlot> {
    for token in tokens {
        match *token {
            "vendor_boot" if !offered.vendor_boot => return Some(SidecarSlot::VendorBoot),
            "dtbo" if !offered.dtbo => return Some(SidecarSlot::Dtbo),
            _ => {}
        }
    }
    None
}

/// The next required physical-pair image on MediaTek: vendor_boot first, then
/// dtbo when vendor_boot did not settle the pair.
pub fn next_phys_required(offered: &Offered) -> Option<SidecarSlot> {
    if !offered.vendor_boot {
        Some(SidecarSlot::VendorBoot)
    } else if !offered.dtbo {
        Some(SidecarSlot::Dtbo)
    } else {
        None
    }
}

/// The next recommended calibration image on Qualcomm: xbl_config, then uefi.
/// `None` when a source already supplies the load or both were offered.
pub fn next_qualcomm_calibration(phys_source: &str, offered: &Offered) -> Option<SidecarSlot> {
    if source_supplies_load(phys_source) {
        return None;
    }
    if !offered.xbl_config {
        Some(SidecarSlot::XblConfig)
    } else if !offered.uefi {
        Some(SidecarSlot::Uefi)
    } else {
        None
    }
}

/// A frontend renders questions and returns answers.
pub trait Frontend {
    fn ask(&mut self, id: u64, question: &Question) -> Result<Answer>;
}

/// State shared across the pass restarts of one interactive session.
pub struct Interactive {
    frontend: Box<dyn Frontend>,
    next_id: u64,
    pub offered: Offered,
    pub stride: Option<u64>,
    pub stride_decided: bool,
    /// An answered SoC-family question; persists across pass restarts.
    pub soc_family: Option<String>,
    /// True when the SoC-family question was skipped: later passes do not
    /// re-ask while the image evidence is still unresolved.
    pub soc_family_skipped: bool,
    /// The running device's manufacturer (`ro.product.manufacturer`), for the
    /// region-safety grade; empty when unknown (treated as non-Samsung).
    pub manufacturer: String,
}

impl Interactive {
    pub fn new(frontend: Box<dyn Frontend>, offered: Offered, stride: Option<u64>) -> Self {
        Self {
            frontend,
            next_id: 0,
            offered,
            stride,
            stride_decided: stride.is_some(),
            soc_family: None,
            soc_family_skipped: false,
            manufacturer: String::new(),
        }
    }

    pub fn mark_offered(&mut self, slot: SidecarSlot) {
        self.offered.set(slot);
    }

    /// Ask the frontend and validate the answer against the question.
    pub fn ask(&mut self, question: &Question) -> Result<Answer> {
        self.next_id += 1;
        let id = self.next_id;
        let answer = self.frontend.ask(id, question)?;
        validate_answer(question, &answer)?;
        Ok(answer)
    }
}

fn validate_answer(question: &Question, answer: &Answer) -> Result<()> {
    match question {
        Question::Sidecar { image, .. } => match answer {
            Answer::Skip => Ok(()),
            Answer::Attach(path) => {
                if path.is_file() {
                    Ok(())
                } else {
                    Err(ExtractError::new(format!(
                        "attached {image} image not found: {}",
                        path.display()
                    )))
                }
            }
            other => Err(ExtractError::new(format!(
                "invalid answer for the {image} sidecar question: {other:?}"
            ))),
        },
        Question::LockPlan {
            options,
            page_offered,
        } => match answer {
            Answer::Pick(choice) => {
                if (choice == "page" && *page_offered)
                    || options.iter().any(|option| option.id == *choice)
                {
                    Ok(())
                } else {
                    Err(ExtractError::new(format!(
                        "invalid lock plan choice {choice:?}"
                    )))
                }
            }
            other => Err(ExtractError::new(format!(
                "invalid answer for the lock plan question: {other:?}"
            ))),
        },
        Question::LockSource { .. } => match answer {
            Answer::Pick(choice) if choice == "page" || choice == "anchor" => Ok(()),
            other => Err(ExtractError::new(format!(
                "invalid lock source answer: {other:?}"
            ))),
        },
        Question::Device => match answer {
            Answer::Skip => Ok(()),
            Answer::Text(name) => {
                if name.is_empty() || name.chars().any(|ch| ch.is_whitespace() || ch.is_control())
                {
                    Err(ExtractError::new(format!(
                        "invalid device codename {name:?}: expected a single non-empty token"
                    )))
                } else {
                    Ok(())
                }
            }
            other => Err(ExtractError::new(format!(
                "invalid answer for the device question: {other:?}"
            ))),
        },
        Question::SocFamily { options } => match answer {
            Answer::Skip => Ok(()),
            Answer::Pick(choice) if options.contains(&choice.as_str()) => Ok(()),
            other => Err(ExtractError::new(format!(
                "invalid answer for the SoC family question: {other:?}"
            ))),
        },
        Question::Stride { min, max, .. } => match answer {
            Answer::Skip => Ok(()),
            Answer::Value(value) if (*min..=*max).contains(value) => Ok(()),
            Answer::Value(value) => Err(ExtractError::new(format!(
                "slab stride {value} is outside the plausible range {min}..={max}"
            ))),
            other => Err(ExtractError::new(format!(
                "invalid answer for the stride question: {other:?}"
            ))),
        },
    }
}

/// Parse a decimal or `0x`-hex integer.
fn parse_value(text: &str) -> Option<u64> {
    let trimmed = text.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).ok()
    } else {
        trimmed.parse().ok()
    }
}

/// Interactive terminal frontend: menus on stderr, answers read from stdin.
pub struct TerminalFrontend {
    lang: Lang,
}

impl TerminalFrontend {
    pub fn new(lang: Lang) -> Self {
        Self { lang }
    }

    fn is_zh(&self) -> bool {
        matches!(self.lang, Lang::SimplifiedChinese)
    }

    fn t(&self, en: &'static str, zh: &'static str) -> &'static str {
        if self.is_zh() { zh } else { en }
    }

    fn read_line(&self, prompt: &str) -> Result<String> {
        eprint!("{prompt}");
        std::io::stderr().flush().map_err(ExtractError::from)?;
        let mut line = String::new();
        let read = std::io::stdin()
            .read_line(&mut line)
            .map_err(ExtractError::from)?;
        if read == 0 {
            return Err(ExtractError::new(
                "interactive input closed before the question was answered",
            ));
        }
        Ok(line.trim().to_string())
    }
}

impl Default for TerminalFrontend {
    fn default() -> Self {
        Self::new(Lang::English)
    }
}

/// Prompt (terminal mode) for the output path when `--out` was omitted.
/// Returns `None` when the answer is blank (print to stdout).
pub fn prompt_output_path(lang: Lang) -> Result<Option<PathBuf>> {
    let prompt = match lang {
        Lang::English => "Output path (blank to print the profile to stdout): ",
        Lang::SimplifiedChinese => "输出路径（留空则将配置输出到 stdout）：",
    };
    loop {
        eprint!("{prompt}");
        std::io::stderr().flush().map_err(ExtractError::from)?;
        let mut line = String::new();
        let read = std::io::stdin()
            .read_line(&mut line)
            .map_err(ExtractError::from)?;
        if read == 0 {
            return Err(ExtractError::new(
                "interactive input closed before the output path was answered",
            ));
        }
        let answer = line.trim();
        if answer.is_empty() {
            return Ok(None);
        }
        let path = PathBuf::from(answer);
        if path.is_dir() {
            match lang {
                Lang::English => eprintln!("path is a directory: {answer}"),
                Lang::SimplifiedChinese => eprintln!("该路径是目录：{answer}"),
            }
            continue;
        }
        return Ok(Some(path));
    }
}

fn skip_text(lang: Lang, outcome: &str) -> &'static str {
    match lang {
        Lang::English => match outcome {
            "timer_omitted" => "the 98260 timer block will be omitted",
            "timer_only" => "only the 98260 timer route can be generated",
            "no_profile" => "no profile can be generated",
            "default_phys" => "the compiled default physical addresses stay in use",
            _ => "the extraction continues without this image",
        },
        Lang::SimplifiedChinese => match outcome {
            "timer_omitted" => "将省略 98260 定时器块",
            "timer_only" => "只能生成 98260 定时器路由",
            "no_profile" => "无法生成配置",
            "default_phys" => "继续使用编译默认物理地址",
            _ => "不使用该镜像继续提取",
        },
    }
}

fn sidecar_prompt(lang: Lang, image: &str, reason: &str) -> &'static str {
    match lang {
        Lang::English => match (reason, image) {
            ("cmdline", "vendor_boot") => {
                "vendor_boot.img is required to settle the kernel command line \
                 (the 98260 timer layout depends on it)."
            }
            ("cmdline", _) => {
                "dtbo.img is required: vendor_boot.img carries no DTB for the kernel \
                 command line."
            }
            ("phys_pair", "vendor_boot") => {
                "This platform has no compiled physical addresses; vendor_boot.img is \
                 required for the kernel load address and DRAM base."
            }
            ("phys_pair", _) => {
                "vendor_boot.img carries no usable /memory node; dtbo.img is required \
                 for the DRAM base."
            }
            (_, "xbl_config") => {
                "Recommended: xbl_config.img supplies the kernel physical load address \
                 (otherwise the compiled default is used)."
            }
            _ => {
                "Recommended: uefi.img supplies the kernel physical load address via its \
                 memory map (otherwise the compiled default is used)."
            }
        },
        Lang::SimplifiedChinese => match (reason, image) {
            ("cmdline", "vendor_boot") => {
                "需要 vendor_boot.img 来确定内核命令行（98260 定时器布局依赖它）。"
            }
            ("cmdline", _) => {
                "需要 dtbo.img：vendor_boot.img 未携带用于内核命令行的 DTB。"
            }
            ("phys_pair", "vendor_boot") => {
                "本平台没有编译默认物理地址；需要 vendor_boot.img 提供内核加载地址和 DRAM 基址。"
            }
            ("phys_pair", _) => {
                "vendor_boot.img 不含可用的 /memory 节点；需要 dtbo.img 提供 DRAM 基址。"
            }
            (_, "xbl_config") => {
                "推荐：xbl_config.img 提供内核物理加载地址（否则使用编译默认值）。"
            }
            _ => {
                "推荐：uefi.img 通过内存映射提供内核物理加载地址（否则使用编译默认值）。"
            }
        },
    }
}

/// The Chinese lock-plan label, mirroring the app's plan wording.
fn plan_label_zh(option: &PlanChoice) -> String {
    let Some(anchor) = option.anchor_name.as_deref() else {
        return option.label.clone();
    };
    match option.scratch_source.as_deref() {
        Some(source) if source != "in-anchor" => {
            format!("锁定在{anchor}；取值在{source}")
        }
        Some(_) => format!("锁定和取值都在{anchor}"),
        None => format!("锚点 {anchor}"),
    }
}

fn grade_label(lang: Lang, grade: RegionGrade) -> &'static str {
    match (lang, grade) {
        (Lang::English, RegionGrade::Safe) => "safe",
        (Lang::English, RegionGrade::Review) => "safe on non-Samsung devices",
        (Lang::English, RegionGrade::Unsafe) => "unsafe on Samsung devices",
        (Lang::SimplifiedChinese, RegionGrade::Safe) => "安全",
        (Lang::SimplifiedChinese, RegionGrade::Review) => "三星设备以外安全",
        (Lang::SimplifiedChinese, RegionGrade::Unsafe) => "三星设备上不安全",
    }
}

fn region_note(lang: Lang) -> &'static str {
    match lang {
        Lang::English => {
            "Note: s3c24xx_serial_ports is the Samsung serial array; safe only on \
             non-Samsung devices without a samsung,* device-tree node/driver."
        }
        Lang::SimplifiedChinese => {
            "注意：s3c24xx_serial_ports 是三星串口数组；仅在没有 samsung,* 设备树节点/驱动的非三星设备上安全。"
        }
    }
}

fn stride_reason_text(lang: Lang, reason: &crate::probe::StrideReason) -> String {
    use crate::probe::StrideReason;
    match lang {
        Lang::English => match reason {
            StrideReason::ConfirmedAgree { samples } => format!(
                "confirmed by a root measurement; all {samples} leak measurements agree"
            ),
            StrideReason::ConfirmedOnly { .. } => {
                "confirmed by a root measurement; the leak table does not list it".to_string()
            }
            StrideReason::Agree { samples } => {
                format!("all {samples} independent measurements agree")
            }
            StrideReason::Partial {
                matches,
                samples,
                runner_up,
            } => format!(
                "{matches} of {samples} measurements agree; the next candidate matches {runner_up}"
            ),
            StrideReason::Tie => {
                "the measurements are ambiguous; choose the value you trust".to_string()
            }
            StrideReason::Single { samples } if *samples > 0 => {
                "only one usable measurement; choose carefully".to_string()
            }
            StrideReason::Single { .. } => {
                "no usable measurement; any choice is a guess".to_string()
            }
        },
        Lang::SimplifiedChinese => match reason {
            StrideReason::ConfirmedAgree { samples } => {
                format!("已由本内核的 root 实测确认；{samples} 次泄漏测量结果一致。")
            }
            StrideReason::ConfirmedOnly { .. } => {
                "已由本内核的 root 实测确认；泄漏测量未列出该值。".to_string()
            }
            StrideReason::Agree { samples } => {
                format!("{samples} 次独立测量结果一致。")
            }
            StrideReason::Partial {
                matches,
                samples,
                runner_up,
            } => format!(
                "{samples} 次测量中有 {matches} 次一致；次优候选仅匹配 {runner_up} 次。"
            ),
            StrideReason::Tie => "测量结果存在歧义，请选择你信任的值。".to_string(),
            StrideReason::Single { samples } if *samples > 0 => {
                "只有一次有效测量，请谨慎选择。".to_string()
            }
            StrideReason::Single { .. } => {
                "没有有效测量，任何选择都是猜测。".to_string()
            }
        },
    }
}

impl Frontend for TerminalFrontend {
    fn ask(&mut self, _id: u64, question: &Question) -> Result<Answer> {
        match question {
            Question::Sidecar {
                image,
                role,
                reason,
                skip_outcome,
            } => {
                eprintln!();
                eprintln!("{}", sidecar_prompt(self.lang, image, reason));
                if self.is_zh() {
                    let role_zh = if *role == "required" { "必需" } else { "推荐" };
                    eprintln!(
                        "[{role_zh}] 跳过后果：{}",
                        skip_text(self.lang, skip_outcome)
                    );
                } else {
                    eprintln!("[{role}] skipping: {}", skip_text(self.lang, skip_outcome));
                }
                let file_name = match *image {
                    "vendor_boot" => "vendor_boot.img",
                    "dtbo" => "dtbo.img",
                    "xbl_config" => "xbl_config.img",
                    _ => "uefi.img",
                };
                loop {
                    let prompt = if self.is_zh() {
                        format!("输入 {file_name} 路径（留空跳过）：")
                    } else {
                        format!("Path to {file_name} (empty to skip): ")
                    };
                    let answer = self.read_line(&prompt)?;
                    if answer.is_empty() {
                        return Ok(Answer::Skip);
                    }
                    let path = PathBuf::from(&answer);
                    if path.is_file() {
                        return Ok(Answer::Attach(path));
                    }
                    if self.is_zh() {
                        eprintln!("找不到文件：{answer}");
                    } else {
                        eprintln!("file not found: {answer}");
                    }
                }
            }
            Question::LockPlan {
                page_offered,
                options,
            } => {
                eprintln!();
                eprintln!("{}", self.t("Choose a lock plan:", "选择免页面锚点空间："));
                if options
                    .iter()
                    .any(|option| option.grade != RegionGrade::Safe)
                {
                    eprintln!("{}", region_note(self.lang));
                }
                let mut entries: Vec<&str> = Vec::new();
                if *page_offered {
                    eprintln!("  1. {}", self.t("page (reclaimed page)", "页面（回收页）"));
                    entries.push("page");
                }
                for option in options {
                    let label = match self.lang {
                        Lang::English => option.label.clone(),
                        Lang::SimplifiedChinese => plan_label_zh(option),
                    };
                    let review = if option.conditioned {
                        self.t(" (needs review)", "（需要确认）")
                    } else {
                        ""
                    };
                    let grade = grade_label(self.lang, option.grade);
                    let bracket = match self.lang {
                        Lang::English => format!(" [{grade}]"),
                        Lang::SimplifiedChinese => format!("[{grade}]"),
                    };
                    eprintln!("  {}. {label}{review}{bracket}", entries.len() + 1);
                    entries.push(option.id.as_str());
                }
                loop {
                    let answer = self.read_line(self.t("Selection: ", "选择："))?;
                    let Ok(index) = answer.parse::<usize>() else {
                        eprintln!(
                            "{}",
                            self.t("enter one of the numbers above", "请输入上面的编号")
                        );
                        continue;
                    };
                    if index == 0 || index > entries.len() {
                        eprintln!(
                            "{}",
                            self.t("enter one of the numbers above", "请输入上面的编号")
                        );
                        continue;
                    }
                    return Ok(Answer::Pick(entries[index - 1].to_string()));
                }
            }
            Question::LockSource {
                anchor_name,
                anchor,
                anchor_grade,
            } => {
                eprintln!();
                eprintln!("{}", self.t("Choose the lock source:", "选择锁来源："));
                if *anchor_grade != RegionGrade::Safe {
                    eprintln!("{}", region_note(self.lang));
                }
                eprintln!(
                    "  1. {}",
                    self.t(
                        "page (reclaimed page; the lock anchor is removed)",
                        "页面（锁在回收页；移除锚点）"
                    )
                );
                let name = anchor_name.clone().or_else(|| {
                    anchor.as_ref().map(|anchor| format!("+0x{:x}", anchor.image))
                });
                let grade = grade_label(self.lang, *anchor_grade);
                match name {
                    Some(name) => {
                        if self.is_zh() {
                            eprintln!("  2. 锚点（{name}；保留锚点）[{grade}]");
                        } else {
                            eprintln!("  2. anchor ({name}; keep the lock anchor) [{grade}]");
                        }
                    }
                    None => {
                        if self.is_zh() {
                            eprintln!("  2. 锚点（保留锚点）[{grade}]");
                        } else {
                            eprintln!("  2. anchor (keep the lock anchor) [{grade}]");
                        }
                    }
                }
                loop {
                    let answer = self.read_line(self.t("Selection: ", "选择："))?;
                    match answer.as_str() {
                        "1" | "page" => return Ok(Answer::Pick("page".to_string())),
                        "2" | "anchor" => return Ok(Answer::Pick("anchor".to_string())),
                        _ => eprintln!("{}", self.t("enter 1 or 2", "请输入 1 或 2")),
                    }
                }
            }
            Question::Device => {
                eprintln!();
                if self.is_zh() {
                    eprintln!("设备代号：作为配置中 devices.<代号>.phys 的键。");
                    eprintln!("设备代号（留空则生成不含设备条目的配置）：");
                } else {
                    eprintln!(
                        "Device codename: the key for devices.<codename>.phys in the \
                         profile."
                    );
                    eprintln!("Device codename (empty for a device-less document):");
                }
                let prompt = self.t("Device codename: ", "设备代号：");
                loop {
                    let answer = self.read_line(prompt)?;
                    if answer.is_empty() {
                        return Ok(Answer::Skip);
                    }
                    if answer.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
                        eprintln!(
                            "{}",
                            self.t(
                                "the codename must be a single token without whitespace",
                                "设备代号必须是单个词，不能包含空白"
                            )
                        );
                        continue;
                    }
                    return Ok(Answer::Text(answer));
                }
            }
            Question::SocFamily { options } => {
                eprintln!();
                if self.is_zh() {
                    eprintln!("无法从 sidecar 镜像识别 SoC 平台。请选择 SoC 平台：");
                } else {
                    eprintln!(
                        "The SoC platform was not identified from the sidecar images. \
                         Choose the SoC family:"
                    );
                }
                for (index, option) in options.iter().enumerate() {
                    let description = match (self.lang, *option) {
                        (Lang::English, "qcom") => {
                            "qcom — Qualcomm (compiled physical defaults allowed)"
                        }
                        (Lang::English, "mtk") => {
                            "mtk — MediaTek (vendor_boot/dtbo required for the physical pair)"
                        }
                        (Lang::English, "google") => "google — Google Tensor",
                        (Lang::English, "xring") => "xring — Xring",
                        (Lang::English, "unknown") => {
                            "unknown — fail-closed (the physical pair is required)"
                        }
                        (Lang::SimplifiedChinese, "qcom") => {
                            "qcom — Qualcomm（允许使用编译默认物理地址）"
                        }
                        (Lang::SimplifiedChinese, "mtk") => {
                            "mtk — MediaTek（物理地址需要 vendor_boot/dtbo）"
                        }
                        (Lang::SimplifiedChinese, "google") => "google — Google Tensor",
                        (Lang::SimplifiedChinese, "xring") => "xring — Xring",
                        (Lang::SimplifiedChinese, "unknown") => {
                            "unknown — fail-closed（需要完整物理地址对）"
                        }
                        (_, other) => other,
                    };
                    eprintln!("  {}. {description}", index + 1);
                }
                let prompt = self.t("Selection (empty = unknown): ", "选择（留空按 unknown）：");
                loop {
                    let answer = self.read_line(prompt)?;
                    if answer.is_empty() {
                        return Ok(Answer::Skip);
                    }
                    if let Ok(index) = answer.parse::<usize>() {
                        if index >= 1 && index <= options.len() {
                            return Ok(Answer::Pick(options[index - 1].to_string()));
                        }
                    }
                    if let Some(option) = options.iter().find(|option| **option == answer) {
                        return Ok(Answer::Pick((*option).to_string()));
                    }
                    eprintln!(
                        "{}",
                        self.t(
                            "enter one of the numbers or names above",
                            "请输入上面的编号或名称"
                        )
                    );
                }
            }
            Question::Stride {
                release,
                min,
                max,
                root_measured,
                probe,
                ..
            } => {
                if let Some(probe) = probe {
                    eprintln!();
                    if self.is_zh() {
                        eprintln!("W1 链路（ghostlock）需要 {release} 的 kernel.heap.stride。");
                        eprintln!(
                            "KernelSnitch 测量结果（rounds={}, samples={}, gcd=0x{:x}）：",
                            probe.rounds, probe.samples, probe.gcd
                        );
                    } else {
                        eprintln!(
                            "The W1 chain (ghostlock) needs kernel.heap.stride for {release}."
                        );
                        eprintln!(
                            "KernelSnitch measurement (rounds={}, samples={}, gcd=0x{:x}):",
                            probe.rounds, probe.samples, probe.gcd
                        );
                    }
                    if let Some(value) = root_measured.or(probe.confirmed) {
                        if self.is_zh() {
                            eprintln!("✓ root 实测：{value} 字节（/proc/slabinfo）");
                        } else {
                            eprintln!("✓ Root-measured: {value} bytes (/proc/slabinfo)");
                        }
                    }
                    for (index, candidate) in probe.candidates.iter().enumerate() {
                        let marker = if probe.recommended == Some(candidate.value) {
                            self.t("  ★ recommended", "  ★ 推荐")
                        } else {
                            ""
                        };
                        if self.is_zh() {
                            eprintln!(
                                "  {}. {} 字节 — {}/{} 次匹配，每 slab 对象数 {}{marker}",
                                index + 1,
                                candidate.value,
                                candidate.votes,
                                candidate.samples,
                                candidate.objects_per_slab
                            );
                        } else {
                            eprintln!(
                                "  {}. {} bytes — {}/{} matches, {} objects/slab{marker}",
                                index + 1,
                                candidate.value,
                                candidate.votes,
                                candidate.samples,
                                candidate.objects_per_slab
                            );
                        }
                    }
                    if let Some(value) = probe.recommended {
                        eprintln!(
                            "{}: {value} {}",
                            self.t("Recommended", "推荐"),
                            self.t("bytes", "字节")
                        );
                    }
                    eprintln!("{}", stride_reason_text(self.lang, &probe.reason));
                    let prompt = self.t(
                        "Select a candidate number, enter a custom value (64..=8192), or leave empty to skip: ",
                        "选择候选编号，输入自定义值（64..=8192），或留空跳过：",
                    );
                    loop {
                        let answer = self.read_line(prompt)?;
                        if answer.is_empty() {
                            return Ok(Answer::Skip);
                        }
                        let Some(value) = parse_value(&answer) else {
                            if self.is_zh() {
                                eprintln!("不是数字：{answer}");
                            } else {
                                eprintln!("not a number: {answer}");
                            }
                            continue;
                        };
                        if value >= 1 && value <= probe.candidates.len() as u64 {
                            return Ok(Answer::Value(
                                probe.candidates[(value - 1) as usize].value as u64,
                            ));
                        }
                        if value < *min || value > *max {
                            if self.is_zh() {
                                eprintln!("stride 必须在 {min}..={max} 范围内");
                            } else {
                                eprintln!("stride must be in {min}..={max}");
                            }
                            continue;
                        }
                        return Ok(Answer::Value(value));
                    }
                } else {
                    eprintln!();
                    if self.is_zh() {
                        eprintln!("W1 链路（ghostlock）需要 {release} 的 kernel.heap.stride。");
                        if let Some(value) = root_measured {
                            eprintln!("✓ root 实测：{value} 字节（/proc/slabinfo）");
                        }
                        eprintln!(
                            "输入 slab stride（字节，{min}..={max}；例如 /proc/slabinfo 中 \
                             mm_struct 缓存的大小），留空则保持为 null。"
                        );
                    } else {
                        eprintln!(
                            "The W1 chain (ghostlock) needs kernel.heap.stride for {release}."
                        );
                        if let Some(value) = root_measured {
                            eprintln!("✓ Root-measured: {value} bytes (/proc/slabinfo)");
                        }
                        eprintln!(
                            "Enter the slab stride in bytes ({min}..={max}; e.g. the \
                             mm_struct cache size from /proc/slabinfo), or leave empty to \
                             keep it null."
                        );
                    }
                    loop {
                        let prompt =
                            self.t("Stride (empty to skip): ", "Stride（留空跳过）：");
                        let answer = self.read_line(prompt)?;
                        if answer.is_empty() {
                            return Ok(Answer::Skip);
                        }
                        let Some(value) = parse_value(&answer) else {
                            if self.is_zh() {
                                eprintln!("不是数字：{answer}");
                            } else {
                                eprintln!("not a number: {answer}");
                            }
                            continue;
                        };
                        if value < *min || value > *max {
                            if self.is_zh() {
                                eprintln!("stride 必须在 {min}..={max} 范围内");
                            } else {
                                eprintln!("stride must be in {min}..={max}");
                            }
                            continue;
                        }
                        return Ok(Answer::Value(value));
                    }
                }
            }
        }
    }
}

/// A frontend speaking one JSON object per line on stdout (questions) and
/// stdin (answers). Logs stay on stderr.
pub struct JsonFrontend {
    input: BufReader<std::io::Stdin>,
}

impl JsonFrontend {
    pub fn new() -> Self {
        Self {
            input: BufReader::new(std::io::stdin()),
        }
    }
}

impl Default for JsonFrontend {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Serialize)]
struct AskFrame<'a> {
    #[serde(rename = "type")]
    frame_type: &'static str,
    id: u64,
    #[serde(flatten)]
    question: &'a Question,
}

/// Parse one protocol answer line. The answer's `id` must match when present.
fn parse_answer_line(line: &str, expected_id: u64) -> Result<Answer> {
    let value: serde_json::Value = serde_json::from_str(line).map_err(|err| {
        ExtractError::new(format!("invalid protocol answer line ({err}): {line}"))
    })?;
    if let Some(id) = value.get("id") {
        let Some(id) = id.as_u64() else {
            return Err(ExtractError::new(format!(
                "protocol answer id is not an integer: {line}"
            )));
        };
        if id != expected_id {
            return Err(ExtractError::new(format!(
                "protocol answer id {id} does not match the pending question {expected_id}"
            )));
        }
    }
    let Some(choice) = value.get("choice").and_then(|choice| choice.as_str()) else {
        return Err(ExtractError::new(format!(
            "protocol answer has no string \"choice\": {line}"
        )));
    };
    match choice {
        "attach" => {
            let Some(path) = value.get("path").and_then(|path| path.as_str()) else {
                return Err(ExtractError::new(
                    "protocol answer choice \"attach\" requires a string \"path\"",
                ));
            };
            if path.is_empty() {
                return Err(ExtractError::new(
                    "protocol answer choice \"attach\" requires a non-empty \"path\"",
                ));
            }
            Ok(Answer::Attach(PathBuf::from(path)))
        }
        "skip" => Ok(Answer::Skip),
        "value" => {
            let Some(number) = value.get("value").and_then(|value| value.as_u64()) else {
                return Err(ExtractError::new(
                    "protocol answer choice \"value\" requires an unsigned integer \"value\"",
                ));
            };
            Ok(Answer::Value(number))
        }
        "text" => {
            let Some(text) = value.get("text").and_then(|text| text.as_str()) else {
                return Err(ExtractError::new(
                    "protocol answer choice \"text\" requires a string \"text\"",
                ));
            };
            Ok(Answer::Text(text.to_string()))
        }
        other => Ok(Answer::Pick(other.to_string())),
    }
}

impl Frontend for JsonFrontend {
    fn ask(&mut self, id: u64, question: &Question) -> Result<Answer> {
        let frame = AskFrame {
            frame_type: "ask",
            id,
            question,
        };
        let line = serde_json::to_string(&frame)
            .map_err(|err| ExtractError::new(format!("cannot serialize question: {err}")))?;
        println!("{line}");
        std::io::stdout().flush().map_err(ExtractError::from)?;
        let mut input = String::new();
        let read = self
            .input
            .read_line(&mut input)
            .map_err(ExtractError::from)?;
        if read == 0 {
            return Err(ExtractError::new(
                "interactive protocol input closed before the question was answered",
            ));
        }
        parse_answer_line(input.trim(), id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::options::{AnchorTriple, RoutePlans, ScratchPlacement};

    fn plan(anchor_name: Option<&str>, scratch: Option<&str>, conditioned: bool) -> Plan {
        Plan {
            route: "select_stack".into(),
            anchor: anchor_name.map(|_| AnchorTriple {
                image: 0x1000,
                bytes: 0x400,
                stride: 0x40,
            }),
            scratch: scratch.map(|_| ScratchPlacement {
                image: 0x2000,
                window: 0x80,
                reserved_first: None,
                reserved_last: None,
            }),
            page_free: anchor_name.is_some(),
            conditioned,
            anchor_name: anchor_name.map(str::to_string),
            scratch_source: scratch.map(str::to_string),
            reason: "test".into(),
        }
    }

    fn plans(page_free: Vec<Plan>) -> RoutePlans {
        RoutePlans {
            route: "select_stack".into(),
            page: plan(None, None, false),
            anchor_only: Some(plan(Some("anchor"), None, false)),
            page_free,
        }
    }

    #[test]
    fn one_safe_plan_is_automatic() {
        let decision = plan_decision(&plans(vec![plan(Some("a"), Some("in-anchor"), false)]), "");
        match decision {
            PlanDecision::Auto { option } => {
                assert_eq!(option.label, "a");
                assert!(!option.conditioned);
            }
            other => panic!("expected auto, got {other:?}"),
        }
    }

    #[test]
    fn several_safe_plans_are_offered_without_a_page_row() {
        let decision = plan_decision(
            &plans(vec![
                plan(Some("a"), Some("in-anchor"), false),
                plan(Some("b"), Some("c"), false),
            ]),
            "",
        );
        match decision {
            PlanDecision::Offer {
                options,
                page_offered,
            } => {
                assert!(!page_offered);
                assert_eq!(options.len(), 2);
                assert_eq!(options[1].id, "plan:1");
                assert_eq!(options[1].label, "b + c");
            }
            other => panic!("expected offer, got {other:?}"),
        }
    }

    #[test]
    fn conditioned_plans_are_offered_with_the_page_row() {
        let decision = plan_decision(&plans(vec![plan(Some("a"), Some("b"), true)]), "");
        match decision {
            PlanDecision::Offer {
                options,
                page_offered,
            } => {
                assert!(page_offered);
                assert_eq!(options.len(), 1);
                assert!(options[0].conditioned);
            }
            other => panic!("expected offer, got {other:?}"),
        }
    }

    #[test]
    fn no_page_free_plan_falls_back_to_the_lock_source_question() {
        assert!(matches!(
            plan_decision(&plans(Vec::new()), ""),
            PlanDecision::NoPageFree
        ));
    }

    #[test]
    fn required_images_are_asked_once_in_policy_order() {
        let mut offered = Offered::default();
        assert_eq!(
            next_required_image(&["vendor_boot", "dtbo"], &offered),
            Some(SidecarSlot::VendorBoot)
        );
        offered.set(SidecarSlot::VendorBoot);
        assert_eq!(
            next_required_image(&["vendor_boot", "dtbo"], &offered),
            Some(SidecarSlot::Dtbo)
        );
        offered.set(SidecarSlot::Dtbo);
        assert_eq!(next_required_image(&["vendor_boot", "dtbo"], &offered), None);
        /* `boot` is not a sidecar. */
        assert_eq!(next_required_image(&["boot"], &Offered::default()), None);
    }

    #[test]
    fn phys_required_asks_vendor_boot_then_dtbo() {
        let mut offered = Offered::default();
        assert_eq!(next_phys_required(&offered), Some(SidecarSlot::VendorBoot));
        offered.set(SidecarSlot::VendorBoot);
        assert_eq!(next_phys_required(&offered), Some(SidecarSlot::Dtbo));
        offered.set(SidecarSlot::Dtbo);
        assert_eq!(next_phys_required(&offered), None);
    }

    #[test]
    fn qualcomm_calibration_stops_when_a_source_supplies_the_load() {
        let offered = Offered::default();
        assert_eq!(
            next_qualcomm_calibration("unset", &offered),
            Some(SidecarSlot::XblConfig)
        );
        assert_eq!(next_qualcomm_calibration("xbl_config FDT", &offered), None);
        assert_eq!(next_qualcomm_calibration("uefi memory map", &offered), None);
        assert_eq!(next_qualcomm_calibration("--phys", &offered), None);
        let mut after_xbl = Offered::default();
        after_xbl.set(SidecarSlot::XblConfig);
        assert_eq!(
            next_qualcomm_calibration("unset", &after_xbl),
            Some(SidecarSlot::Uefi)
        );
        after_xbl.set(SidecarSlot::Uefi);
        assert_eq!(next_qualcomm_calibration("unset", &after_xbl), None);
    }

    #[test]
    fn lang_resolves_from_flag_and_locale_names() {
        assert_eq!(Lang::from_locale("zh_CN.UTF-8"), Some(Lang::SimplifiedChinese));
        assert_eq!(Lang::from_locale("zh-CN"), Some(Lang::SimplifiedChinese));
        assert_eq!(Lang::from_locale("en_US.UTF-8"), Some(Lang::English));
        assert_eq!(Lang::from_locale("C"), None);
        assert_eq!(Lang::from_locale("de_DE"), None);
        assert_eq!(Lang::resolve("en", Some("zh-CN")).unwrap(), Lang::English);
        assert_eq!(Lang::resolve("zh-CN", Some("en_US")).unwrap(), Lang::SimplifiedChinese);
        assert_eq!(Lang::resolve("zh", None).unwrap(), Lang::SimplifiedChinese);
        assert!(Lang::resolve("klingon", None).is_err());
    }

    #[test]
    fn region_safety_grades_mirror_the_app() {
        assert_eq!(region_grade(Some("dump_skip.zeroes"), Some("in-anchor"), ""), RegionGrade::Safe);
        assert_eq!(
            region_grade(Some("dump_skip.zeroes"), Some(SAMSUNG_REGION), "Xiaomi"),
            RegionGrade::Review
        );
        assert_eq!(
            region_grade(Some(SAMSUNG_REGION), None, "samsung"),
            RegionGrade::Unsafe
        );
        assert_eq!(
            region_grade(Some(SAMSUNG_REGION), None, "Samsung"),
            RegionGrade::Unsafe
        );
        let decision = plan_decision(
            &plans(vec![plan(
                Some("dump_skip.zeroes"),
                Some(SAMSUNG_REGION),
                true,
            )]),
            "Xiaomi",
        );
        match decision {
            PlanDecision::Offer { options, .. } => {
                assert_eq!(options[0].grade, RegionGrade::Review);
                assert!(options[0].conditioned);
            }
            other => panic!("expected offer, got {other:?}"),
        }
    }

    #[test]
    fn protocol_answers_parse_and_check_the_id() {
        assert_eq!(
            parse_answer_line(r#"{"id":2,"choice":"skip"}"#, 2).unwrap(),
            Answer::Skip
        );
        assert_eq!(
            parse_answer_line(
                r#"{"id":2,"choice":"attach","path":"/tmp/vendor_boot.img"}"#,
                2
            )
            .unwrap(),
            Answer::Attach(PathBuf::from("/tmp/vendor_boot.img"))
        );
        assert_eq!(
            parse_answer_line(r#"{"id":2,"choice":"plan:1"}"#, 2).unwrap(),
            Answer::Pick("plan:1".into())
        );
        assert_eq!(
            parse_answer_line(r#"{"id":2,"choice":"value","value":960}"#, 2).unwrap(),
            Answer::Value(960)
        );
        assert!(parse_answer_line(r#"{"id":3,"choice":"skip"}"#, 2).is_err());
        assert!(parse_answer_line(r#"{"id":2,"choice":"attach"}"#, 2).is_err());
        assert!(parse_answer_line(r#"{"choice":"skip"}"#, 2).is_ok());
        assert_eq!(
            parse_answer_line(r#"{"id":2,"choice":"text","text":"diting"}"#, 2).unwrap(),
            Answer::Text("diting".into())
        );
        assert!(parse_answer_line(r#"{"id":2,"choice":"text"}"#, 2).is_err());
    }

    #[test]
    fn device_and_soc_answers_are_validated() {
        assert!(validate_answer(&Question::Device, &Answer::Skip).is_ok());
        assert!(validate_answer(&Question::Device, &Answer::Text("diting".into())).is_ok());
        assert!(validate_answer(&Question::Device, &Answer::Text("a b".into())).is_err());
        assert!(validate_answer(&Question::Device, &Answer::Text(String::new())).is_err());
        let soc = Question::SocFamily {
            options: vec!["qcom", "mtk", "google", "xring", "unknown"],
        };
        assert!(validate_answer(&soc, &Answer::Skip).is_ok());
        assert!(validate_answer(&soc, &Answer::Pick("mtk".into())).is_ok());
        assert!(validate_answer(&soc, &Answer::Pick("other".into())).is_err());
    }
}
