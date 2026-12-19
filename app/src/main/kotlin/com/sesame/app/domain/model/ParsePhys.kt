package com.sesame.app.domain.model

/** Images the parse flow can ask for beyond the mandatory boot image. */
enum class PhysImage { VENDOR_BOOT, XBL, UEFI, DTBO }

internal data class PhysPromptState(
    val mediaTek: Boolean,
    val qualcomm: Boolean,
    val physSource: String?,
    val offsetPresent: Boolean,
    val vendorBootOffered: Boolean,
    val xblOffered: Boolean,
    val uefiOffered: Boolean,
    val dtboOffered: Boolean,
)

/**
 * True when the reported source can be trusted for the kernel physical load:
 * `xbl_config` and `uefi` are the Qualcomm image sources, `--phys` is the
 * user's explicit value. `/proc/iomem` is deliberately not a source.
 */
internal fun sourceSuppliesLoad(source: String?): Boolean {
    val text = source?.lowercase().orEmpty()
    return text.contains("xbl_config") || text.contains("uefi") || text.contains("--phys")
}

/**
 * The next image to offer, or null when the platform cannot supply anything
 * more:
 * - MediaTek: the DRAM base must come from vendor_boot's DTB; when it is still
 *   absent, ask for vendor_boot once, then dtbo.
 * - Qualcomm: the load must come from xbl_config/uefi; ask for xbl once, then
 *   uefi.
 * - Other SoCs: nothing is recommended (the extractor derives what it can).
 */
internal fun nextPhysImage(state: PhysPromptState): PhysImage? {
    if (state.mediaTek) {
        return when {
            state.offsetPresent -> null
            !state.vendorBootOffered -> PhysImage.VENDOR_BOOT
            !state.dtboOffered -> PhysImage.DTBO
            else -> null
        }
    }
    if (state.qualcomm) {
        return when {
            sourceSuppliesLoad(state.physSource) -> null
            !state.xblOffered -> PhysImage.XBL
            !state.uefiOffered -> PhysImage.UEFI
            else -> null
        }
    }
    return null
}

/** Reads the extractor's `info: phys_source=…` marker out of the captured log. */
internal fun physSourceFromLines(lines: List<String>): String? =
    lines.firstOrNull { it.contains("phys_source=") }
        ?.substringAfter("phys_source=")
        ?.trim()
        ?.takeIf { it.isNotEmpty() && it != "unset" }

/** Tokens of every extractor `info: sidecar_required=…` marker. */
private fun requiredTokensFromLines(lines: List<String>): List<String> =
    lines.filter { it.contains("sidecar_required=") }
        .flatMap { line ->
            line.substringAfter("sidecar_required=")
                .trim()
                .split(',')
                .map { it.trim() }
                .filter { it.isNotEmpty() }
        }
        .distinct()

/** True when the extractor refused a GhostLock document for an incomplete
 *  physical pair on a platform with no compiled default. */
internal fun physRequiredFromLines(lines: List<String>): Boolean =
    lines.any { it.contains("phys_required=1") }

/**
 * Sidecar images the extractor reported as needed to complete the boot
 * command-line carriers (`vendor_boot`, `dtbo`). A missing boot header
 * (`boot` token) cannot be attached as a sidecar and is reported separately.
 */
internal fun requiredImagesFromLines(lines: List<String>): List<PhysImage> =
    requiredTokensFromLines(lines)
        .mapNotNull { token ->
            when (token) {
                "vendor_boot" -> PhysImage.VENDOR_BOOT
                "dtbo" -> PhysImage.DTBO
                else -> null
            }
        }
        .distinct()

/** True when the marker names `boot`: the input carried no boot header. */
internal fun requiresBootImageFromLines(lines: List<String>): Boolean =
    requiredTokensFromLines(lines).any { it == "boot" }

/**
 * The first required sidecar that has not been offered yet. Once every
 * required image has been offered (attached or skipped), the pass proceeds
 * with whatever verdict the extractor produced.
 */
internal fun nextRequiredImage(
    required: List<PhysImage>,
    vendorBootOffered: Boolean,
    dtboOffered: Boolean,
): PhysImage? = required.firstOrNull { image ->
    when (image) {
        PhysImage.VENDOR_BOOT -> !vendorBootOffered
        PhysImage.DTBO -> !dtboOffered
        else -> false
    }
}
