package com.sesame.app.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class CarrierNodesTest {
    private fun document(withUmh: Boolean = true): ValueMap {
        val device = valueMapOf(
            "phys" to valueMapOf("load" to "0x40000000", "offset" to null),
        )
        val doc = valueMapOf(
            "devices" to valueMapOf("duchamp" to device),
            "ghostlock" to valueMapOf(),
        )
        if (withUmh) {
            (doc["ghostlock"] as ValueMap)["umh"] = valueMapOf("text_base_delta" to 0L)
        }
        return doc
    }

    @Test
    fun `a pair is two absolute paths`() {
        assertTrue(CarrierNodes.hasPairShape(listOf("/dev/one", "/dev/two")))
        assertTrue(CarrierNodes.hasPairShape(listOf("/dev/one", "/dev/one")))
        assertFalse(CarrierNodes.hasPairShape(listOf("/dev/one")))
        assertFalse(CarrierNodes.hasPairShape(listOf("dev/one", "/dev/two")))
        assertFalse(CarrierNodes.hasPairShape(null))
    }

    @Test
    fun `the overlay writes the pair into the single device entry`() {
        val doc = document()
        CarrierNodes.overlayDocument(doc, listOf("/dev/one", "/dev/two"))
        val entry = (doc["devices"] as Map<*, *>).values.first() as Map<*, *>
        assertEquals(listOf("/dev/one", "/dev/two"), entry["umh_carrier_nodes"])
    }

    @Test
    fun `no umh block or a malformed pair leaves the document unchanged`() {
        val noUmh = document(withUmh = false)
        CarrierNodes.overlayDocument(noUmh, listOf("/dev/one", "/dev/two"))
        val noUmhEntry = (noUmh["devices"] as Map<*, *>).values.first() as Map<*, *>
        assertNull(noUmhEntry["umh_carrier_nodes"])

        val doc = document()
        CarrierNodes.overlayDocument(doc, listOf("/dev/one"))
        val entry = (doc["devices"] as Map<*, *>).values.first() as Map<*, *>
        assertNull(entry["umh_carrier_nodes"])
    }

    @Test
    fun `st_rdev decodes with the userspace new_encode_dev layout`() {
        /* The kernel fills stat.st_rdev with new_encode_dev: minor low 8 bits
         * in 0..7, major in 8..19, minor high bits in 20..31. Measured on the
         * diting: /dev/migt is 10,123 (0xa7b) and /dev/uinput 10,223. */
        assertEquals(10, CarrierNodes.devMajor(0xa7bL))
        assertEquals(123, CarrierNodes.devMinor(0xa7bL))
        assertEquals(10, CarrierNodes.devMajor(0xadfL))
        assertEquals(223, CarrierNodes.devMinor(0xadfL))
        assertEquals(10, CarrierNodes.devMajor(0x100a2cL))
        assertEquals(300, CarrierNodes.devMinor(0x100a2cL))
        /* The in-memory dev_t layout would decode 0xa7b's major as 0. */
        assertEquals(0, ((0xa7bL shr 20) and 0xfff).toInt())
    }

    @Test
    fun `the known-hot names are hidden`() {
        assertTrue(CarrierNodes.isHidden("/dev/ashmem"))
        assertTrue(CarrierNodes.isHidden("/dev/metis"))
        assertTrue(CarrierNodes.isHidden("/dev/ssc_screenshot_info"))
        assertFalse(CarrierNodes.isHidden("/dev/uhid"))
    }

    @Test
    fun `a node sharing a hidden node's minor is hidden too`() {
        val ashmem = CarrierNodes.Node("/dev/ashmem", 10, 127, 0x1b6, hidden = true)
        val alias = CarrierNodes.Node("/dev/ashmem0b1e", 10, 127, 0x1b6, hidden = false)
        val migt = CarrierNodes.Node("/dev/migt", 10, 123, 0x1b6, hidden = false)
        val adjusted = CarrierNodes.applyHiddenMinors(listOf(ashmem, alias, migt))
        assertTrue(adjusted.first { it.path == "/dev/ashmem0b1e" }.hidden)
        assertFalse(adjusted.first { it.path == "/dev/migt" }.hidden)
    }
}
