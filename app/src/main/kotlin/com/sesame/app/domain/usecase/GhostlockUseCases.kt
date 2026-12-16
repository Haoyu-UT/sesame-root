package com.sesame.app.domain.usecase

import com.sesame.app.domain.model.HandoffResolution
import com.sesame.app.domain.model.ProfileConfig
import com.sesame.app.domain.repository.CarrierSelectionHandler
import com.sesame.app.domain.repository.GhostlockRepository

class LoadKernelSnapshotUseCase(private val repository: GhostlockRepository) {
    suspend operator fun invoke() = repository.snapshot()
}

class ParseSourceUseCase(private val repository: GhostlockRepository) {
    suspend operator fun invoke(
        input: String,
        xblPath: String? = null,
        uefiPath: String? = null,
        vendorBootPath: String? = null,
        dtboPath: String? = null,
        route: String? = null,
        onLog: (String) -> Unit = {},
    ) = repository.parseSource(
        input, xblPath, uefiPath, vendorBootPath, dtboPath, route, onLog,
    )
}

class RunExploitUseCase(private val repository: GhostlockRepository) {
    suspend operator fun invoke(
        config: ProfileConfig,
        useShizuku: Boolean,
        plan: HandoffResolution,
        onLog: (String) -> Unit,
        onCarrierRequest: CarrierSelectionHandler? = null,
    ) = if (useShizuku) {
        repository.runExploitWithShizuku(config, plan, onLog, onCarrierRequest)
    } else {
        repository.runExploit(config, plan, onLog, onCarrierRequest)
    }
}

class ReadDocumentUseCase(private val repository: GhostlockRepository) {
    suspend operator fun invoke(uri: String) = repository.readDocument(uri)
    suspend fun cache(uri: String, fileName: String) = repository.cacheDocument(uri, fileName)
}
