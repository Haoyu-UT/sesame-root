package com.sesame.app

import android.app.Application
import com.sesame.app.data.AndroidGhostlockRepository
import com.sesame.app.data.profile.ProfileVerification
import com.sesame.app.domain.repository.GhostlockRepository
import java.io.File

/** Application composition root. It is the only place that binds data implementations to domain ports. */
class GhostlockApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        /* The profile verifier is the same extractor binary the parse flow runs,
         * packaged as libextract.so. Tests set -Dghostlock.extract.bin to the
         * host binary, which ProfileVerification prefers. */
        val binary = File(applicationInfo.nativeLibraryDir, "libextract.so")
        if (binary.isFile) ProfileVerification.configure(binary.absolutePath)
    }

    fun createRepository(): GhostlockRepository = AndroidGhostlockRepository(this)
}
