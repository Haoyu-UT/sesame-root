package com.sesame.app.data

import android.content.SharedPreferences
import android.os.Build
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import java.io.File

/**
 * The UMH carrier-node inventory and the per-device selection.
 * See docs/analysis/umh-carrier-node-selection-plan.md.
 *
 * The engine needs two app-openable major-10 misc nodes with distinct minors.
 * The pair is a device fact: it is discovered here, selected by the user,
 * stored per device name, and overlaid into the resolved document as
 * `devices.<id>.umh_carrier_nodes`. The engine re-validates the pair against
 * live facts and fails closed; this side only filters the picker and supplies
 * the stored pair.
 */
object CarrierNodes {
    /** Known-hot node names, hidden from the picker (operator decision 2026-12-13). */
    private val hiddenNames = setOf("ashmem", "metis", "ssc_screenshot_info")

    private const val PrefPrefix = "umh_carrier_nodes."

    data class Node(
        val path: String,
        val major: Int,
        val minor: Int,
        val mode: Int,
        val hidden: Boolean,
    )

    /**
     * Hide every node that shares a minor with a hidden name. ashmem creates
     * per-process UUID aliases (`ashmem<binder-uuid>`) with the same minor as
     * `/dev/ashmem`; the insert keys on the minor, so an alias is exactly as
     * dangerous as the name it aliases. Pure so the unit test can cover it.
     */
    fun applyHiddenMinors(nodes: List<Node>): List<Node> {
        val hiddenMinors = nodes.filter { it.hidden }.map { it.minor }.toSet()
        if (hiddenMinors.isEmpty()) return nodes
        return nodes.map {
            if (!it.hidden && it.minor in hiddenMinors) it.copy(hidden = true) else it
        }
    }

    /** Every char device under /dev (one level into subdirectories) with major 10. */
    fun enumerate(): List<Node> {
        val out = mutableListOf<Node>()
        fun scan(dir: File, depth: Int) {
            val children = dir.listFiles() ?: return
            for (child in children) {
                if (child.isDirectory) {
                    if (depth < 1) scan(child, depth + 1)
                    continue
                }
                describe(child.path)?.let(out::add)
            }
        }
        scan(File("/dev"), 0)
        return applyHiddenMinors(out).sortedWith(compareBy({ it.hidden }, { it.path }))
    }

    /**
     * The major of a userspace `struct stat.st_rdev`, which the kernel fills
     * with `new_encode_dev` (major bits 8..19) — **not** the in-memory
     * `dev_t` layout (`dev >> 20`) that an i_rdev kprobe shows. Using the
     * kernel layout here hid every node on the diting (picker found none).
     */
    fun devMajor(rdev: Long): Int = ((rdev shr 8) and 0xfff).toInt()

    /** The minor of the same `new_encode_dev` userspace encoding. */
    fun devMinor(rdev: Long): Int =
        ((rdev and 0xff) or ((rdev shr 12) and 0xfff00)).toInt()

    /** The node's major/minor from stat, or null when it is not a major-10 char device. */
    fun describe(path: String): Node? = try {
        val st = Os.stat(path)
        if ((st.st_mode and OsConstants.S_IFMT) != OsConstants.S_IFCHR) {
            null
        } else {
            val dev = st.st_rdev
            val major = devMajor(dev)
            if (major != 10) {
                null
            } else {
                Node(
                    path = path,
                    major = major,
                    minor = devMinor(dev),
                    mode = (st.st_mode and 0x1ff).toInt(),
                    hidden = isHidden(path),
                )
            }
        }
    } catch (_: ErrnoException) {
        null
    }

    fun isHidden(path: String): Boolean =
        hiddenNames.contains(File(path).name.lowercase())

    /** DAC-level openability as this process; the engine's real open is the gate. */
    fun openable(path: String): Boolean = try {
        Os.access(path, OsConstants.R_OK or OsConstants.W_OK)
    } catch (_: ErrnoException) {
        false
    }

    /* ---- pure logic (unit-tested without Android) ---- */

    /**
     * Overlay the pair into the resolved document's single device entry.
     *
     * Shape only: this runs **before W1**, while SELinux is still Enforcing,
     * and `untrusted_app` cannot `stat` or `access(2)` device nodes then
     * (`getattr` on the chr_file and `read` on `/dev` are denied), so asking
     * the kernel here would drop every pair a user could have saved after a
     * permissive window. The engine re-validates the pair at run time (post-W1,
     * permissive) and fails closed — the operator's 2026-12-13 decision.
     * A document without the umh stage or with a multi-entry devices map is
     * left unchanged (no carrier, no UMH in the profile).
     */
    fun overlayDocument(document: ValueMap, paths: List<String>?): ValueMap {
        val ghostlock = document["ghostlock"] as? Map<*, *> ?: return document
        if (ghostlock["umh"] == null) return document
        val devices = document["devices"] as? Map<*, *> ?: return document
        if (devices.size != 1) return document
        val entry = devices.values.firstOrNull() as? ValueMap ?: return document
        if (!hasPairShape(paths)) return document
        entry["umh_carrier_nodes"] = paths
        return document
    }

    /** Exactly two absolute paths (the engine checks majors, minors, opens). */
    fun hasPairShape(paths: List<String>?): Boolean =
        paths != null && paths.size == 2 && paths.all { it.startsWith("/") }

    /* ---- per-device storage ---- */

    /**
     * The preference identity: the profile's device codename (`Build.DEVICE`),
     * not the marketing name the dialog shows. The profile's `devices` entry
     * is keyed by the codename, and the overlay and the picker must agree on
     * one key; the marketing name ("Redmi K50 Ultra") never matches a profile.
     */
    fun deviceKey(): String = Build.DEVICE.orEmpty().trim().lowercase().ifEmpty { "unknown" }

    fun selectionKey(device: String): String = PrefPrefix + device.lowercase()

    fun read(prefs: SharedPreferences, device: String): List<String>? {
        val raw = prefs.getString(selectionKey(device), null) ?: return null
        val paths = raw.split('\n').filter { it.startsWith("/") }
        return paths.takeIf { it.size == 2 }
    }

    fun write(prefs: SharedPreferences, device: String, paths: List<String>) {
        prefs.edit().putString(selectionKey(device), paths.joinToString("\n")).apply()
    }

    fun clear(prefs: SharedPreferences, device: String) {
        prefs.edit().remove(selectionKey(device)).apply()
    }

    /** The engine-side overlay: the stored pair for the resolved device. */
    fun overlay(
        document: ValueMap,
        prefs: SharedPreferences,
        key: String = deviceKey(),
    ): ValueMap {
        if (document["devices"] as? Map<*, *> == null) return document
        return overlayDocument(document, read(prefs, key))
    }
}
