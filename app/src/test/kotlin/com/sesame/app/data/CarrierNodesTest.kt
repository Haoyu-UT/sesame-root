package com.sesame.app.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class CarrierNodesTest {
    private fun node(path: String, minor: Int) =
        CarrierNodes.Node(path = path, major = 10, minor = minor, mode = 0x1b6, hidden = false)

    private fun document(withUmh: Boolean = true): ValueMap {
        val device = valueMapOf(
            "phys" to valueMapOf("load" to "0x40000000", "offset" to null),
        )
        val doc = valueMapOf("devices" to valueMapOf("duchamp" to device))
        if (withUmh) doc["umh"] = valueMapOf("text_base_delta" to 0L)
        return doc
    }

    private val describe: (String) -> CarrierNodes.Node? = { p ->
        when (p) {
            "/dev/one" -> node(p, 122)
            "/dev/two" -> node(p, 123)
            else -> null
        }
    }

    @Test
    fun `a pair of distinct major-10 nodes is valid`() {
        assertTrue(CarrierNodes.validPair(listOf("/dev/one", "/dev/two"), describe))
        assertFalse(CarrierNodes.validPair(listOf("/dev/one", "/dev/one"), describe))
        assertFalse(CarrierNodes.validPair(listOf("/dev/one"), describe))
        assertFalse(CarrierNodes.validPair(listOf("dev/one", "/dev/two"), describe))
        assertFalse(CarrierNodes.validPair(listOf("/dev/one", "/dev/missing"), describe))
        assertFalse(CarrierNodes.validPair(null, describe))
    }

    @Test
    fun `the overlay writes the pair into the single device entry`() {
        val doc = document()
        CarrierNodes.overlayDocument(doc, listOf("/dev/one", "/dev/two"), describe)
        val entry = (doc["devices"] as Map<*, *>).values.first() as Map<*, *>
        assertEquals(listOf("/dev/one", "/dev/two"), entry["umh_carrier_nodes"])
    }

    @Test
    fun `no umh block or an invalid pair leaves the document unchanged`() {
        val noUmh = document(withUmh = false)
        CarrierNodes.overlayDocument(noUmh, listOf("/dev/one", "/dev/two"), describe)
        val noUmhEntry = (noUmh["devices"] as Map<*, *>).values.first() as Map<*, *>
        assertNull(noUmhEntry["umh_carrier_nodes"])

        val doc = document()
        CarrierNodes.overlayDocument(doc, listOf("/dev/one", "/dev/one"), describe)
        val entry = (doc["devices"] as Map<*, *>).values.first() as Map<*, *>
        assertNull(entry["umh_carrier_nodes"])
    }

    @Test
    fun `the known-hot names are hidden`() {
        assertTrue(CarrierNodes.isHidden("/dev/ashmem"))
        assertTrue(CarrierNodes.isHidden("/dev/metis"))
        assertTrue(CarrierNodes.isHidden("/dev/ssc_screenshot_info"))
        assertFalse(CarrierNodes.isHidden("/dev/uhid"))
    }
}
