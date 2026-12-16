package com.sesame.app.ui.state

import androidx.compose.runtime.Stable
import com.sesame.app.ui.AppDialog
import com.sesame.app.ui.StridePickerUiState

/** One row of the UMH carrier-node picker. */
@Stable
data class CarrierNodeUi(
    val path: String,
    val minor: Int,
    val mode: Int,
    val openable: Boolean,
    val selected: Boolean,
)

/** The per-device UMH carrier-node picker (docs/analysis/umh-carrier-node-selection-plan.md). */
@Stable
data class CarrierNodesUiState(
    val nodes: List<CarrierNodeUi>,
    val device: String,
)

/**
 * The app-wide overlays: the one typed dialog that may be open, the slab-stride
 * decision sheet, the carrier-node picker, and the profile-overwrite
 * confirmation.
 */
@Stable
data class OverlayState(
    val dialog: AppDialog? = null,
    val stridePicker: StridePickerUiState? = null,
    val carrierNodesPicker: CarrierNodesUiState? = null,
)
