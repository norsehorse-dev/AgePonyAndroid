package com.agepony.core.usb

/**
 * One HID report in each direction: interrupt endpoints in the app, a fake in tests. Both calls
 * return the byte count, or a negative number on failure or timeout.
 */
interface HidPipe {
    /** Bytes in one report: the endpoints' packet size, 64 on every FIDO key in use. */
    val reportSize: Int
    fun write(report: ByteArray, timeoutMs: Int): Int
    fun read(buffer: ByteArray, timeoutMs: Int): Int
}

/**
 * CTAPHID framing (FIDO CTAP 2.1, section 11.2): how a CTAP2 request and its answer travel over
 * USB HID reports. The CTAP2 messages themselves are the ones [com.agepony.core.fido.Ctap2]
 * already builds for NFC; only the carrier differs.
 *
 * A message is one initialization packet, `CID(4) | CMD with bit 7 set | BCNT(2, big-endian) |
 * data`, then continuation packets `CID(4) | SEQ(0..127) | data` until BCNT bytes have gone. Every
 * report is [HidPipe.reportSize] bytes, zero padded.
 */
object CtapHid {
    const val CMD_INIT = 0x06
    const val CMD_CBOR = 0x10
    const val CMD_CANCEL = 0x11
    const val CMD_KEEPALIVE = 0x3B
    const val CMD_ERROR = 0x3F

    /** The channel every key listens on before it has handed out a channel id. */
    const val BROADCAST_CID = -1 // 0xFFFFFFFF

    const val INIT_NONCE_SIZE = 8

    /** Keepalive status: the key is working. */
    const val STATUS_PROCESSING = 1

    /** Keepalive status: the key is waiting for a touch. */
    const val STATUS_UPNEEDED = 2

    const val ERR_MSG_TIMEOUT = 0x05
    const val ERR_CHANNEL_BUSY = 0x06

    private const val INIT_HEADER = 7
    private const val CONT_HEADER = 5
    private const val MAX_CONTINUATIONS = 128

    /** Largest payload one message can carry: 7609 bytes at a 64-byte report. */
    fun maxPayload(reportSize: Int): Int =
        (reportSize - INIT_HEADER) + MAX_CONTINUATIONS * (reportSize - CONT_HEADER)

    /** Split [payload] into the reports that carry it on channel [cid]. */
    fun packets(cid: Int, cmd: Int, payload: ByteArray, reportSize: Int): List<ByteArray> {
        require(reportSize > INIT_HEADER) { "report too small" }
        require(payload.size <= maxPayload(reportSize)) { "payload too large for CTAPHID" }
        val out = ArrayList<ByteArray>()
        val first = ByteArray(reportSize)
        putCid(first, cid)
        first[4] = (cmd or 0x80).toByte()
        first[5] = (payload.size ushr 8).toByte()
        first[6] = payload.size.toByte()
        var sent = minOf(payload.size, reportSize - INIT_HEADER)
        payload.copyInto(first, INIT_HEADER, 0, sent)
        out.add(first)
        var seq = 0
        while (sent < payload.size) {
            val packet = ByteArray(reportSize)
            putCid(packet, cid)
            packet[4] = seq.toByte()
            val n = minOf(payload.size - sent, reportSize - CONT_HEADER)
            payload.copyInto(packet, CONT_HEADER, sent, sent + n)
            out.add(packet)
            sent += n
            seq++
        }
        return out
    }

    private fun putCid(report: ByteArray, cid: Int) {
        report[0] = (cid ushr 24).toByte()
        report[1] = (cid ushr 16).toByte()
        report[2] = (cid ushr 8).toByte()
        report[3] = cid.toByte()
    }

    internal fun be32(b: ByteArray, at: Int): Int =
        ((b[at].toInt() and 0xFF) shl 24) or
            ((b[at + 1].toInt() and 0xFF) shl 16) or
            ((b[at + 2].toInt() and 0xFF) shl 8) or
            (b[at + 3].toInt() and 0xFF)

    /** One reassembled message. */
    class Message(val cmd: Int, val payload: ByteArray)

    /**
     * Puts the reports of one channel back together. Reports for other channels are ignored: a
     * key answers every app on the machine over the same endpoints.
     */
    class Reassembler(private val cid: Int) {
        private var cmd = -1
        private var buffer = ByteArray(0)
        private var filled = 0
        private var nextSeq = 0

        /** Feed one report of [length] bytes. Returns the message once it is complete. */
        fun offer(report: ByteArray, length: Int): Message? {
            if (length < CONT_HEADER || be32(report, 0) != cid) return null
            val b4 = report[4].toInt() and 0xFF
            if ((b4 and 0x80) != 0) {
                if (length < INIT_HEADER) throw UsbLinkException("CTAPHID initialization packet too short")
                // A new initialization packet restarts the message.
                cmd = b4 and 0x7F
                val count = ((report[5].toInt() and 0xFF) shl 8) or (report[6].toInt() and 0xFF)
                buffer = ByteArray(count)
                filled = minOf(count, length - INIT_HEADER)
                report.copyInto(buffer, 0, INIT_HEADER, INIT_HEADER + filled)
                nextSeq = 0
            } else {
                if (cmd < 0) return null // a continuation with nothing to continue: not ours
                if (b4 != nextSeq) throw UsbLinkException("CTAPHID packets out of order: got $b4, expected $nextSeq")
                val n = minOf(buffer.size - filled, length - CONT_HEADER)
                report.copyInto(buffer, filled, CONT_HEADER, CONT_HEADER + n)
                filled += n
                nextSeq++
            }
            if (filled < buffer.size) return null
            val done = Message(cmd, buffer)
            cmd = -1
            buffer = ByteArray(0)
            filled = 0
            return done
        }
    }
}

/**
 * A CTAPHID channel to one key: [initialize] to get a channel id, then [cbor] per CTAP2 command.
 *
 * Bounded the way the NFC transport is (5.1.0, L-11): a key that sends keepalives forever, or
 * floods the endpoint with other channels' reports, ends in a [UsbLinkException] instead of a hang.
 * Nothing is ever sent twice, so a lost answer can't spend a second PIN try (5.1.0, L-8).
 */
class CtapHidChannel(
    private val pipe: HidPipe,
    private val nanoTime: () -> Long = System::nanoTime,
) {
    private var cid = CtapHid.BROADCAST_CID
    private var ready = false

    /** The capability flags byte from the key's INIT answer. */
    var capabilities: Int = 0
        private set

    /** Ask the key for a channel id. [nonce] is 8 fresh random bytes; the answer must echo it. */
    fun initialize(nonce: ByteArray) {
        require(nonce.size == CtapHid.INIT_NONCE_SIZE) { "INIT nonce is 8 bytes" }
        send(CtapHid.BROADCAST_CID, CtapHid.CMD_INIT, nonce)
        val reassembler = CtapHid.Reassembler(CtapHid.BROADCAST_CID)
        var others = 0
        while (true) {
            val message = readMessage(reassembler, INIT_TIMEOUT_MS, UsbLinkException.Reason.NOT_SUPPORTED)
            if (message.cmd == CtapHid.CMD_ERROR) throw errorFrom(message)
            val p = message.payload
            // Another app's INIT answer arrives on the broadcast channel too: only the one that
            // echoes this nonce is ours.
            if (message.cmd == CtapHid.CMD_INIT && p.size >= 17 && p.copyOfRange(0, 8).contentEquals(nonce)) {
                cid = CtapHid.be32(p, 8)
                capabilities = p[16].toInt() and 0xFF
                ready = true
                return
            }
            if (++others > MAX_OTHER_MESSAGES) throw UsbLinkException("no INIT answer for this nonce", UsbLinkException.Reason.NOT_SUPPORTED)
        }
    }

    /**
     * Send one CTAP2 request (command byte + CBOR) and return the answer (status byte + CBOR).
     * [onKeepalive] hears each keepalive status, so the app can ask for a touch while the key
     * reports [CtapHid.STATUS_UPNEEDED].
     */
    fun cbor(frame: ByteArray, onKeepalive: (status: Int) -> Unit = {}): ByteArray {
        check(ready) { "CTAPHID channel not initialized" }
        if (frame.size > CtapHid.maxPayload(pipe.reportSize)) {
            throw UsbLinkException("CTAP request too large for USB", UsbLinkException.Reason.NOT_SUPPORTED)
        }
        send(cid, CtapHid.CMD_CBOR, frame)
        val reassembler = CtapHid.Reassembler(cid)
        val deadline = nanoTime() + MAX_KEEPALIVE_NANOS
        while (true) {
            val message = readMessage(reassembler, READ_TIMEOUT_MS, UsbLinkException.Reason.UNPLUGGED)
            when (message.cmd) {
                CtapHid.CMD_CBOR -> return message.payload
                CtapHid.CMD_KEEPALIVE -> {
                    if (nanoTime() - deadline > 0) {
                        cancel()
                        throw UsbLinkException("security key did not answer in time", UsbLinkException.Reason.TIMED_OUT)
                    }
                    onKeepalive(message.payload.firstOrNull()?.toInt()?.and(0xFF) ?: CtapHid.STATUS_PROCESSING)
                }
                CtapHid.CMD_ERROR -> throw errorFrom(message)
                else -> throw UsbLinkException("unexpected CTAPHID command 0x%02X".format(message.cmd))
            }
        }
    }

    /** Tell the key to stop waiting for a touch. Best effort. */
    fun cancel() {
        if (ready) runCatching { send(cid, CtapHid.CMD_CANCEL, ByteArray(0)) }
    }

    private fun send(channel: Int, cmd: Int, payload: ByteArray) {
        for (report in CtapHid.packets(channel, cmd, payload, pipe.reportSize)) {
            val n = pipe.write(report, WRITE_TIMEOUT_MS)
            if (n < 0) throw UsbLinkException("write failed", UsbLinkException.Reason.UNPLUGGED)
            if (n != report.size) throw UsbLinkException("short write: $n of ${report.size} bytes")
        }
    }

    /** Read reports until [reassembler] has a whole message. A silent key gets [onSilence]. */
    private fun readMessage(
        reassembler: CtapHid.Reassembler,
        timeoutMs: Int,
        onSilence: UsbLinkException.Reason,
    ): CtapHid.Message {
        val buffer = ByteArray(pipe.reportSize)
        var reports = 0
        while (true) {
            val n = pipe.read(buffer, timeoutMs)
            if (n < 0) throw UsbLinkException("no answer from the key", onSilence)
            reassembler.offer(buffer, n)?.let { return it }
            if (++reports > MAX_REPORTS_PER_MESSAGE) throw UsbLinkException("too many reports without a whole message")
        }
    }

    private fun errorFrom(message: CtapHid.Message): UsbLinkException {
        val code = message.payload.firstOrNull()?.toInt()?.and(0xFF) ?: -1
        val reason = when (code) {
            CtapHid.ERR_CHANNEL_BUSY -> UsbLinkException.Reason.BUSY
            CtapHid.ERR_MSG_TIMEOUT -> UsbLinkException.Reason.TIMED_OUT
            else -> UsbLinkException.Reason.BAD_ANSWER
        }
        return UsbLinkException("CTAPHID error 0x%02X".format(code), reason)
    }

    companion object {
        const val WRITE_TIMEOUT_MS = 2_000

        /** A key that is really a FIDO device answers INIT at once. */
        const val INIT_TIMEOUT_MS = 2_000

        /** While it works or waits for a touch a key sends a keepalive every 100 ms. */
        const val READ_TIMEOUT_MS = 5_000

        /** How long keepalives may go on while the key waits for a touch. Same as NFC. */
        const val MAX_KEEPALIVE_NANOS = 120_000_000_000L

        const val MAX_OTHER_MESSAGES = 16
        const val MAX_REPORTS_PER_MESSAGE = 1024
    }
}

/**
 * Just enough of the HID report descriptor format (HID 1.11, section 6.2.2) to find the usage
 * pages a HID interface declares. A FIDO interface declares usage page 0xF1D0, which is how a
 * security key is told from a keyboard or a headset without a vendor list.
 */
object HidReportDescriptor {
    const val FIDO_USAGE_PAGE = 0xF1D0

    fun declaresFido(descriptor: ByteArray, length: Int = descriptor.size): Boolean =
        FIDO_USAGE_PAGE in usagePages(descriptor, length)

    /** Every Usage Page item in the descriptor, in order. */
    fun usagePages(descriptor: ByteArray, length: Int = descriptor.size): List<Int> {
        val pages = ArrayList<Int>()
        val end = minOf(length, descriptor.size)
        var i = 0
        while (i < end) {
            val prefix = descriptor[i].toInt() and 0xFF
            if (prefix == 0xFE) {
                // Long item: bDataSize, bLongItemTag, data.
                if (i + 2 >= end) break
                i += 3 + (descriptor[i + 1].toInt() and 0xFF)
                continue
            }
            val size = when (prefix and 0x03) { 0 -> 0; 1 -> 1; 2 -> 2; else -> 4 }
            if (i + 1 + size > end) break
            // Global item (type 1), tag 0: Usage Page.
            if (((prefix shr 2) and 0x03) == 1 && (prefix shr 4) == 0) {
                var value = 0
                for (k in 0 until size) value = value or ((descriptor[i + 1 + k].toInt() and 0xFF) shl (8 * k))
                pages.add(value)
            }
            i += 1 + size
        }
        return pages
    }
}
