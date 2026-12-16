package com.sesame.app.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class CarrierNodesTest {
    @Test
    fun `st_rdev decodes with the userspace new_encode_dev layout`() {
        assertEquals(10, CarrierNodes.devMajor(0xa7bL))
        assertEquals(123, CarrierNodes.devMinor(0xa7bL))
        assertEquals(10, CarrierNodes.devMajor(0xadfL))
        assertEquals(223, CarrierNodes.devMinor(0xadfL))
        assertEquals(10, CarrierNodes.devMajor(0x100a2cL))
        assertEquals(300, CarrierNodes.devMinor(0x100a2cL))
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

    @Test
    fun `the request parser reads the automatic preselect pair`() {
        val req = CarrierSelectionProtocol.parseRequest(
            "\u001eGLK_CARRIER_REQ /dev/migt /dev/uhid",
        )
        assertEquals(listOf("/dev/migt", "/dev/uhid"), CarrierSelectionProtocol.autoPaths(req))
        val missing = CarrierSelectionProtocol.parseRequest("\u001eGLK_CARRIER_REQ - -")
        assertEquals(emptyList<String>(), CarrierSelectionProtocol.autoPaths(missing))
        assertNull(CarrierSelectionProtocol.parseRequest("\u001eGLK_STATUS w1b completed"))
    }

    @Test
    fun `the reply line validates two absolute node paths`() {
        assertEquals(
            "\u001eGLK_CARRIER_PICK /dev/migt /dev/uhid\n",
            CarrierSelectionProtocol.replyLine(listOf("/dev/migt", "/dev/uhid")),
        )
        assertEquals(
            CarrierSelectionProtocol.AutoLine,
            CarrierSelectionProtocol.replyLine(null),
        )
        assertEquals(
            CarrierSelectionProtocol.AutoLine,
            CarrierSelectionProtocol.replyLine(listOf("dev/migt", "/dev/uhid")),
        )
        assertEquals(
            CarrierSelectionProtocol.AutoLine,
            CarrierSelectionProtocol.replyLine(listOf("/dev/a b", "/dev/uhid")),
        )
    }
}
