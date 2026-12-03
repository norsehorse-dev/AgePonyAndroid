package com.agepony.core.usb

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows

/** A scripted reader: answers each write with the next queued chunks. */
class FakeCcidPipe(override val readBufferSize: Int = 512) : CcidPipe {
    val written = ArrayList<ByteArray>()
    val reads = ArrayDeque<ByteArray>()
    var failWrite = false

    override fun write(bytes: ByteArray, timeoutMs: Int): Int {
        if (failWrite) return -1
        written.add(bytes.copyOf())
        return bytes.size
    }

    override fun read(buffer: ByteArray, timeoutMs: Int): Int {
        val next = reads.removeFirstOrNull() ?: return -1
        next.copyInto(buffer, 0, 0, next.size)
        return next.size
    }
}

class CcidTest {
    /** RDR_to_PC_DataBlock with the given sequence, bStatus and data. */
    private fun dataBlock(seq: Int, data: ByteArray, status: Int = 0, error: Int = 0): ByteArray {
        val out = ByteArray(Ccid.HEADER_LEN + data.size)
        out[0] = Ccid.RDR_TO_PC_DATA_BLOCK.toByte()
        out[1] = data.size.toByte()
        out[2] = (data.size ushr 8).toByte()
        out[6] = seq.toByte()
        out[7] = status.toByte()
        out[8] = error.toByte()
        data.copyInto(out, Ccid.HEADER_LEN)
        return out
    }

    private val apduLevel = CcidDescriptor(features = 0x00040000L, maxMessageLength = 271)

    @Test
    fun xfrBlockIsLittleEndianAndCountsDataOnly() {
        val apdu = ByteArray(300) { it.toByte() }
        val bytes = CcidCommand.xfrBlock(sequence = 7, apdu = apdu).toBytes()
        assertEquals(Ccid.HEADER_LEN + 300, bytes.size)
        assertEquals(0x6F, bytes[0].toInt() and 0xFF)
        assertEquals(0x2C, bytes[1].toInt() and 0xFF) // 300 = 0x012C, low byte first
        assertEquals(0x01, bytes[2].toInt() and 0xFF)
        assertEquals(7, bytes[6].toInt())
        assertArrayEquals(apdu, bytes.copyOfRange(Ccid.HEADER_LEN, bytes.size))
    }

    @Test
    fun parseTrustsDeclaredLengthNotArraySize() {
        val raw = dataBlock(3, byteArrayOf(0x90.toByte(), 0x00)) + ByteArray(20) { 0x55 }
        val r = CcidResponse.parse(raw)
        assertEquals(3, r.sequence)
        assertArrayEquals(byteArrayOf(0x90.toByte(), 0x00), r.data)
        // Declares more than arrived.
        val short = dataBlock(3, ByteArray(8)).copyOfRange(0, 14)
        assertThrows<UsbLinkException> { CcidResponse.parse(short) }
        assertThrows<UsbLinkException> { CcidResponse.parse(ByteArray(4)) }
    }

    @Test
    fun descriptorIsFoundByWalkingLengthsAndGivesTheExchangeLevel() {
        val ccid = ByteArray(CcidDescriptor.LENGTH)
        ccid[0] = CcidDescriptor.LENGTH.toByte()
        ccid[1] = 0x21
        ccid[42] = 0x04 // dwFeatures 0x00040000: short and extended APDU
        ccid[44] = 0x0F; ccid[45] = 0x01 // dwMaxCCIDMessageLength 271
        // A 9-byte configuration descriptor whose payload contains a stray 0x21, then the real one.
        val config = byteArrayOf(9, 2, 0x21, 0x21, 1, 1, 0, 0x21, 50)
        val raw = config + ccid
        assertEquals(9, CcidDescriptor.findIn(raw))
        val d = CcidDescriptor.parse(raw, 9)
        assertEquals(CcidExchangeLevel.SHORT_AND_EXTENDED_APDU, d.exchangeLevel)
        assertTrue(d.exchangeLevel.acceptsApdus)
        assertEquals(261L, d.maxApduLength)
        assertEquals(-1, CcidDescriptor.findIn(config))
        assertEquals(-1, CcidDescriptor.findIn(byteArrayOf(0, 0x21)))
        assertFalse(CcidDescriptor(0x00010000L, 271).exchangeLevel.acceptsApdus)
    }

    @Test
    fun exchangeReturnsTheApduAnswer() {
        val pipe = FakeCcidPipe()
        pipe.reads.add(dataBlock(1, byteArrayOf(1, 2, 0x90.toByte(), 0)))
        val out = CcidExchange(pipe, apduLevel).transceiveApdu(byteArrayOf(0, 0xA4.toByte(), 4, 0))
        assertArrayEquals(byteArrayOf(1, 2, 0x90.toByte(), 0), out)
        assertEquals(1, pipe.written.size)
        assertEquals(1, pipe.written[0][6].toInt())
    }

    @Test
    fun timeExtensionsAndStaleRepliesAreReadPast() {
        val pipe = FakeCcidPipe()
        pipe.reads.add(dataBlock(9, byteArrayOf(0x6A, 0x82.toByte()))) // an old command's answer
        pipe.reads.add(dataBlock(1, ByteArray(0), status = 0x80)) // time extension
        pipe.reads.add(dataBlock(1, ByteArray(0), status = 0x80))
        pipe.reads.add(dataBlock(1, byteArrayOf(0x90.toByte(), 0)))
        val out = CcidExchange(pipe, apduLevel).transceiveApdu(byteArrayOf(0, 0x87.toByte(), 0x11, 0x82.toByte()))
        assertArrayEquals(byteArrayOf(0x90.toByte(), 0), out)
        assertEquals(1, pipe.written.size, "nothing is sent twice")
    }

    @Test
    fun endlessTimeExtensionsEndInATimeout() {
        val pipe = FakeCcidPipe()
        repeat(CcidExchange.MAX_TIME_EXTENSIONS + 1) { pipe.reads.add(dataBlock(1, ByteArray(0), status = 0x80)) }
        val e = assertThrows<UsbLinkException> { CcidExchange(pipe, apduLevel).transceiveApdu(ByteArray(5)) }
        assertEquals(UsbLinkException.Reason.TIMED_OUT, e.reason)
    }

    @Test
    fun aMessageSplitAcrossReadsIsPutBackTogether() {
        val pipe = FakeCcidPipe()
        val whole = dataBlock(1, ByteArray(40) { (it + 1).toByte() } + byteArrayOf(0x90.toByte(), 0))
        pipe.reads.add(whole.copyOfRange(0, 16))
        pipe.reads.add(whole.copyOfRange(16, 30))
        pipe.reads.add(whole.copyOfRange(30, whole.size))
        val out = CcidExchange(pipe, apduLevel).transceiveApdu(ByteArray(5))
        assertEquals(42, out.size)
        assertEquals(40, out[39].toInt())
    }

    @Test
    fun unplugAndRejectionAreToldApart() {
        val gone = FakeCcidPipe().apply { failWrite = true }
        assertEquals(
            UsbLinkException.Reason.UNPLUGGED,
            assertThrows<UsbLinkException> { CcidExchange(gone, apduLevel).transceiveApdu(ByteArray(5)) }.reason,
        )
        val silent = FakeCcidPipe() // write works, nothing comes back
        assertEquals(
            UsbLinkException.Reason.UNPLUGGED,
            assertThrows<UsbLinkException> { CcidExchange(silent, apduLevel).transceiveApdu(ByteArray(5)) }.reason,
        )
        val noCard = FakeCcidPipe()
        noCard.reads.add(dataBlock(1, ByteArray(0), status = 0x42, error = 0xFE)) // failed, ICC absent
        assertEquals(
            UsbLinkException.Reason.UNPLUGGED,
            assertThrows<UsbLinkException> { CcidExchange(noCard, apduLevel).transceiveApdu(ByteArray(5)) }.reason,
        )
        val rejected = FakeCcidPipe()
        rejected.reads.add(dataBlock(1, ByteArray(0), status = 0x40, error = 0x00)) // failed, card present
        assertEquals(
            UsbLinkException.Reason.BAD_ANSWER,
            assertThrows<UsbLinkException> { CcidExchange(rejected, apduLevel).transceiveApdu(ByteArray(5)) }.reason,
        )
    }

    @Test
    fun anApduTooLargeForTheReaderIsRefusedBeforeSending() {
        val pipe = FakeCcidPipe()
        val e = assertThrows<UsbLinkException> { CcidExchange(pipe, apduLevel).transceiveApdu(ByteArray(262)) }
        assertEquals(UsbLinkException.Reason.NOT_SUPPORTED, e.reason)
        assertTrue(pipe.written.isEmpty())
    }

    @Test
    fun anAnnouncedLengthBeyondTheBufferIsRefused() {
        val pipe = FakeCcidPipe(readBufferSize = 64)
        val header = dataBlock(1, ByteArray(0))
        header[1] = 0xFF.toByte(); header[2] = 0xFF.toByte() // claims 65535 bytes
        pipe.reads.add(header)
        assertThrows<UsbLinkException> { CcidExchange(pipe, apduLevel).transceiveApdu(ByteArray(5)) }
    }
}
