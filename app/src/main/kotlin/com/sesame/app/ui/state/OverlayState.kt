package com.sesame.app.ui.state

import androidx.compose.runtime.Stable
import com.sesame.app.ui.AppDialog
import com.sesame.app.ui.StridePickerUiState

/**
 * The app-wide overlays: the one typed dialog that may be open, the slab-stride
 * decision sheet, the carrier-node picker, and the profile-overwrite
 * confirmation.
 */
/** One row of the post-W1 /dev carrier-node picker. */
@Stable
data class CarrierNodeUi(
    val path: String,
    val minor: Int,
    val mode: Int,
    val openable: Boolean,
    val selected: Boolean,
)

/** The post-W1 carrier-node confirmation shown while the UMH stage waits. */
@Stable
data class CarrierPickerUiState(
    val nodes: List<CarrierNodeUi>,
    val device: String,
    val expiresAtMs: Long = 0L,
)

@Stable
data class OverlayState(
    val dialog: AppDialog? = null,
    val stridePicker: StridePickerUiState? = null,
    val carrierPicker: CarrierPickerUiState? = null,
)
