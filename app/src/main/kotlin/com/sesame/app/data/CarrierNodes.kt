package com.sesame.app.data

import android.content.SharedPreferences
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
        return out.sortedWith(compareBy({ it.hidden }, { it.path }))
    }

    /** The node's major/minor from stat, or null when it is not a major-10 char device. */
    fun describe(path: String): Node? = try {
        val st = Os.stat(path)
        if ((st.st_mode and OsConstants.S_IFMT) != OsConstants.S_IFCHR) {
            null
        } else {
            val dev = st.st_rdev
            val major = ((dev shr 20) and 0xfff).toInt()
            if (major != 10) {
                null
            } else {
                Node(
                    path = path,
                    major = major,
                    minor = (dev and 0xfffff).toInt(),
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

    /** Two absolute paths naming distinct major-10 nodes. */
    fun validPair(paths: List<String>?, describe: (String) -> Node?): Boolean {
        if (paths == null || paths.size != 2) return false
        if (paths.any { !it.startsWith("/") }) return false
        val first = describe(paths[0]) ?: return false
        val second = describe(paths[1]) ?: return false
        return first.major == 10 && second.major == 10 && first.minor != second.minor
    }

    /**
     * Overlay the pair into the resolved document's single device entry. An
     * invalid pair, a document without the umh stage, or a multi-entry devices
     * map leaves the document unchanged (no carrier, no UMH in the profile).
     */
    fun overlayDocument(
        document: ValueMap,
        paths: List<String>?,
        describe: (String) -> Node?,
    ): ValueMap {
        if (document["umh"] == null) return document
        val devices = document["devices"] as? Map<*, *> ?: return document
        if (devices.size != 1) return document
        val entry = devices.values.firstOrNull() as? ValueMap ?: return document
        if (!validPair(paths, describe)) return document
        entry["umh_carrier_nodes"] = paths
        return document
    }

    /* ---- per-device storage ---- */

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
    fun overlay(document: ValueMap, prefs: SharedPreferences): ValueMap {
        val devices = document["devices"] as? Map<*, *> ?: return document
        val name = devices.keys.firstOrNull()?.toString() ?: return document
        return overlayDocument(document, read(prefs, name)) { describe(it) }
    }
}
