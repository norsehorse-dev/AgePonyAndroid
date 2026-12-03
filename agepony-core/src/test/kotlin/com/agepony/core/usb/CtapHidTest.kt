package com.agepony.core.usb

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows

/** A scripted key: records what is written and hands back queued reports. */
class FakeHidPipe(override val reportSize: Int = 64) : HidPipe {
    val written = ArrayList<ByteArray>()
    val reads = ArrayDeque<ByteArray>()
    var failWrite = false

    override fun write(report: ByteArray, timeoutMs: Int): Int {
        if (failWrite) return -1
        written.add(report.copyOf())
        return report.size
    }

    override fun read(buffer: ByteArray, timeoutMs: Int): Int {
        val next = reads.removeFirstOrNull() ?: return -1
        next.copyInto(buffer, 0, 0, next.size)
        return next.size
    }

    fun queue(cid: Int, cmd: Int, payload: ByteArray) {
        reads.addAll(CtapHid.packets(cid, cmd, payload, reportSize))
    }
}

class CtapHidTest {
    private val channelId = 0x01020304
    private val nonce = ByteArray(8) { (0xA0 + it).toByte() }

    private fun initAnswer(forNonce: ByteArray, cid: Int): ByteArray =
        forNonce + byteArrayOf((cid ushr 24).toByte(), (cid ushr 16).toByte(), (cid ushr 8).toByte(), cid.toByte()) +
            byteArrayOf(2, 5, 7, 4, 0x05)

    private fun openChannel(pipe: FakeHidPipe, nanoTime: () -> Long = System::nanoTime): CtapHidChannel {
        pipe.queue(CtapHid.BROADCAST_CID, CtapHid.CMD_INIT, initAnswer(nonce, channelId))
        return CtapHidChannel(pipe, nanoTime).also { it.initialize(nonce); pipe.written.clear() }
    }

    @Test
    fun aShortMessageIsOnePaddedReport() {
        val p = CtapHid.packets(channelId, CtapHid.CMD_CBOR, byteArrayOf(4), 64)
        assertEquals(1, p.size)
        assertEquals(64, p[0].size)
        assertArrayEquals(byteArrayOf(1, 2, 3, 4, 0x90.toByte(), 0, 1, 4), p[0].copyOfRange(0, 8))
        assertTrue(p[0].copyOfRange(8, 64).all { it == 0.toByte() })
    }

    @Test
    fun aLongMessageSplitsAt57Then59Bytes() {
        val payload = ByteArray(57 + 59 + 10) { it.toByte() }
        val p = CtapHid.packets(channelId, CtapHid.CMD_CBOR, payload, 64)
        assertEquals(3, p.size)
        assertEquals(0, p[1][4].toInt())
        assertEquals(1, p[2][4].toInt())
        assertEquals(57.toByte(), p[1][5]) // the first continuation starts at payload byte 57
        // Exactly one initialization packet's worth needs no continuation.
        assertEquals(1, CtapHid.packets(channelId, CtapHid.CMD_CBOR, ByteArray(57), 64).size)
        assertEquals(2, CtapHid.packets(channelId, CtapHid.CMD_CBOR, ByteArray(58), 64).size)
        assertEquals(7609, CtapHid.maxPayload(64))
        assertThrows<IllegalArgumentException> { CtapHid.packets(channelId, CtapHid.CMD_CBOR, ByteArray(7610), 64) }
    }

    @Test
    fun reassemblyRoundTripsAndIgnoresOtherChannels() {
        val payload = ByteArray(400) { (it * 7).toByte() }
        val r = CtapHid.Reassembler(channelId)
        var result: CtapHid.Message? = null
        val other = CtapHid.packets(0x0BADF00D, CtapHid.CMD_CBOR, ByteArray(100), 64)
        for ((i, report) in CtapHid.packets(channelId, CtapHid.CMD_CBOR, payload, 64).withIndex()) {
            if (i == 2) other.forEach { assertNull(r.offer(it, 64)) }
            result = r.offer(report, 64) ?: result
        }
        assertEquals(CtapHid.CMD_CBOR, result!!.cmd)
        assertArrayEquals(payload, result.payload)
    }

    @Test
    fun aSkippedContinuationIsRefused() {
        val packets = CtapHid.packets(channelId, CtapHid.CMD_CBOR, ByteArray(300), 64)
        val r = CtapHid.Reassembler(channelId)
        assertNull(r.offer(packets[0], 64))
        assertThrows<UsbLinkException> { r.offer(packets[2], 64) }
        // A continuation with no initialization packet before it is not ours to judge.
        assertNull(CtapHid.Reassembler(channelId).offer(packets[1], 64))
    }

    @Test
    fun initTakesTheAnswerThatEchoesItsNonce() {
        val pipe = FakeHidPipe()
        // Another app's INIT answer comes first on the broadcast channel.
        pipe.queue(CtapHid.BROADCAST_CID, CtapHid.CMD_INIT, initAnswer(ByteArray(8) { 9 }, 0x55555555))
        pipe.queue(CtapHid.BROADCAST_CID, CtapHid.CMD_INIT, initAnswer(nonce, channelId))
        val channel = CtapHidChannel(pipe)
        channel.initialize(nonce)
        assertEquals(0x05, channel.capabilities)
        // The request went out on the broadcast channel with the nonce.
        assertArrayEquals(byteArrayOf(-1, -1, -1, -1, 0x86.toByte(), 0, 8), pipe.written[0].copyOfRange(0, 7))
        assertArrayEquals(nonce, pipe.written[0].copyOfRange(7, 15))
        // The next command uses the channel the key handed out.
        pipe.written.clear()
        pipe.queue(channelId, CtapHid.CMD_CBOR, byteArrayOf(0))
        channel.cbor(byteArrayOf(4))
        assertArrayEquals(byteArrayOf(1, 2, 3, 4), pipe.written[0].copyOfRange(0, 4))
    }

    @Test
    fun aDeviceThatNeverAnswersInitIsNotSupported() {
        val e = assertThrows<UsbLinkException> { CtapHidChannel(FakeHidPipe()).initialize(nonce) }
        assertEquals(UsbLinkException.Reason.NOT_SUPPORTED, e.reason)
        assertThrows<IllegalStateException> { CtapHidChannel(FakeHidPipe()).cbor(byteArrayOf(4)) }
    }

    @Test
    fun keepalivesAreHeardAndTheAnswerComesBackWhole() {
        val pipe = FakeHidPipe()
        val channel = openChannel(pipe)
        val answer = byteArrayOf(0) + ByteArray(200) { (it + 1).toByte() }
        pipe.queue(channelId, CtapHid.CMD_KEEPALIVE, byteArrayOf(CtapHid.STATUS_PROCESSING.toByte()))
        pipe.queue(channelId, CtapHid.CMD_KEEPALIVE, byteArrayOf(CtapHid.STATUS_UPNEEDED.toByte()))
        pipe.queue(channelId, CtapHid.CMD_CBOR, answer)
        val heard = ArrayList<Int>()
        val request = byteArrayOf(2) + ByteArray(100) { 0x33 }
        assertArrayEquals(answer, channel.cbor(request) { heard.add(it) })
        assertEquals(listOf(CtapHid.STATUS_PROCESSING, CtapHid.STATUS_UPNEEDED), heard)
        assertEquals(2, pipe.written.size, "a 101-byte request is two reports, each sent once")
    }

    @Test
    fun keepalivesPastTheDeadlineEndInATimeoutAndACancel() {
        val pipe = FakeHidPipe()
        var now = 0L
        val channel = openChannel(pipe) { now }
        pipe.queue(channelId, CtapHid.CMD_KEEPALIVE, byteArrayOf(2))
        pipe.queue(channelId, CtapHid.CMD_KEEPALIVE, byteArrayOf(2))
        var calls = 0
        val e = assertThrows<UsbLinkException> {
            channel.cbor(byteArrayOf(2)) { if (++calls == 1) now = CtapHidChannel.MAX_KEEPALIVE_NANOS + 1 }
        }
        assertEquals(UsbLinkException.Reason.TIMED_OUT, e.reason)
        val last = pipe.written.last()
        assertEquals(0x91, last[4].toInt() and 0xFF, "CTAPHID_CANCEL goes out when the wait is given up")
    }

    @Test
    fun errorFramesAndUnplugMapToReasons() {
        val busy = FakeHidPipe()
        val c1 = openChannel(busy)
        busy.queue(channelId, CtapHid.CMD_ERROR, byteArrayOf(CtapHid.ERR_CHANNEL_BUSY.toByte()))
        assertEquals(UsbLinkException.Reason.BUSY, assertThrows<UsbLinkException> { c1.cbor(byteArrayOf(4)) }.reason)

        val bad = FakeHidPipe()
        val c2 = openChannel(bad)
        bad.queue(channelId, CtapHid.CMD_ERROR, byteArrayOf(0x01))
        assertEquals(UsbLinkException.Reason.BAD_ANSWER, assertThrows<UsbLinkException> { c2.cbor(byteArrayOf(4)) }.reason)

        val gone = FakeHidPipe()
        val c3 = openChannel(gone) // nothing queued: the read fails
        assertEquals(UsbLinkException.Reason.UNPLUGGED, assertThrows<UsbLinkException> { c3.cbor(byteArrayOf(4)) }.reason)
        assertEquals(1, gone.written.size, "the request is not sent again")

        val dead = FakeHidPipe()
        val c4 = openChannel(dead)
        dead.failWrite = true
        assertEquals(UsbLinkException.Reason.UNPLUGGED, assertThrows<UsbLinkException> { c4.cbor(byteArrayOf(4)) }.reason)
    }

    @Test
    fun fidoUsagePageIsFoundInARealReportDescriptor() {
        // The FIDO HID report descriptor from the CTAP specification.
        val fido = intArrayOf(
            0x06, 0xD0, 0xF1, 0x09, 0x01, 0xA1, 0x01, 0x09, 0x20, 0x15, 0x00, 0x26, 0xFF, 0x00, 0x75, 0x08,
            0x95, 0x40, 0x81, 0x02, 0x09, 0x21, 0x15, 0x00, 0x26, 0xFF, 0x00, 0x75, 0x08, 0x95, 0x40, 0x91,
            0x02, 0xC0,
        ).map { it.toByte() }.toByteArray()
        assertEquals(listOf(0xF1D0), HidReportDescriptor.usagePages(fido))
        assertTrue(HidReportDescriptor.declaresFido(fido))
        // The start of a boot keyboard descriptor: Generic Desktop, then the Keyboard page.
        val keyboard = intArrayOf(0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x05, 0x07, 0x19, 0xE0, 0x29, 0xE7, 0xC0)
            .map { it.toByte() }.toByteArray()
        assertEquals(listOf(0x01, 0x07), HidReportDescriptor.usagePages(keyboard))
        assertFalse(HidReportDescriptor.declaresFido(keyboard))
        // Truncated and empty input end the walk without throwing.
        assertFalse(HidReportDescriptor.declaresFido(byteArrayOf(0x06, 0xD0.toByte())))
        assertFalse(HidReportDescriptor.declaresFido(ByteArray(0)))
        // Only the first [length] bytes count: a buffer's stale tail is not read.
        assertFalse(HidReportDescriptor.declaresFido(keyboard + fido, keyboard.size))
    }
}
