package com.agepony.core.usb

/**
 * A two-way byte pipe to the reader: USB bulk endpoints in the app, a fake in tests. Both calls
 * return the byte count, or a negative number on failure, like `UsbDeviceConnection.bulkTransfer`.
 */
interface CcidPipe {
    fun write(bytes: ByteArray, timeoutMs: Int): Int
    fun read(buffer: ByteArray, timeoutMs: Int): Int

    /** Largest single read to attempt, sized from the reader's descriptor. */
    val readBufferSize: Int
}

/**
 * The CCID conversation, one layer above framing and one below USB. Same code as PGPony
 * Android's `CcidExchange`. Three things make it more than write-then-read: the reader can ask for
 * more time again and again, it echoes a sequence number that tells a stale reply from the current
 * one, and a bulk read returns whatever the endpoint had buffered, which may be part of a message.
 *
 * Nothing is ever sent twice: if a write or read fails the key is treated as unplugged, so a lost
 * answer can't cost a second PIN try (the rule NFC gets from `NfcResendPolicy`).
 */
class CcidExchange(
    private val pipe: CcidPipe,
    private val descriptor: CcidDescriptor,
    private val slot: Int = 0,
) {
    private var sequence = 0

    private fun nextSequence(): Int {
        sequence = (sequence + 1) and 0xFF
        return sequence
    }

    /** Power the card up and return its ATR. */
    fun powerOn(timeoutMs: Int = DEFAULT_TIMEOUT_MS): ByteArray =
        exchange(CcidCommand.powerOn(nextSequence(), slot), timeoutMs).data

    /** Best-effort power down. */
    fun powerOff(timeoutMs: Int = SHORT_TIMEOUT_MS) {
        runCatching { exchange(CcidCommand.powerOff(nextSequence(), slot), timeoutMs) }
    }

    /** Send one APDU and return the card's response, status word included. */
    fun transceiveApdu(apdu: ByteArray, timeoutMs: Int = DEFAULT_TIMEOUT_MS): ByteArray {
        if (apdu.size > descriptor.maxApduLength) {
            throw UsbLinkException(
                "reader takes ${descriptor.maxApduLength} bytes per transfer, APDU is ${apdu.size}",
                UsbLinkException.Reason.NOT_SUPPORTED,
            )
        }
        return exchange(CcidCommand.xfrBlock(nextSequence(), apdu, slot), timeoutMs).data
    }

    /** Write one command and read its reply. */
    fun exchange(command: CcidCommand, timeoutMs: Int = DEFAULT_TIMEOUT_MS): CcidResponse {
        val out = command.toBytes()
        val written = pipe.write(out, timeoutMs)
        if (written < 0) throw UsbLinkException("write failed", UsbLinkException.Reason.UNPLUGGED)
        if (written != out.size) throw UsbLinkException("short write: $written of ${out.size} bytes")

        var timeExtensions = 0
        var staleReplies = 0
        while (true) {
            val response = readOneMessage(timeoutMs)

            if (response.sequence != command.sequence) {
                // A reply to something already given up on. Handing it over would be a wrong
                // answer, not an error, so it is dropped and the read goes on.
                if (++staleReplies > MAX_STALE_REPLIES) {
                    throw UsbLinkException("reader kept answering sequence ${response.sequence}, ${command.sequence} outstanding")
                }
                continue
            }
            if (response.isTimeExtensionRequest) {
                // The card is busy or waiting for a touch. No spec limit on how many arrive; the
                // cap only stops a broken reader from spinning forever.
                if (++timeExtensions > MAX_TIME_EXTENSIONS) {
                    throw UsbLinkException("reader asked for more time $timeExtensions times", UsbLinkException.Reason.TIMED_OUT)
                }
                continue
            }
            if (response.isFailed) {
                if (!response.cardPresent) throw UsbLinkException("no card in the slot", UsbLinkException.Reason.UNPLUGGED)
                throw UsbLinkException("reader rejected the command: bError 0x%02X".format(response.error))
            }
            return response
        }
    }

    /**
     * Read exactly one CCID message. dwLength in the header says how much to expect, so this
     * reads until it has that much instead of trusting the first read to be complete.
     */
    private fun readOneMessage(timeoutMs: Int): CcidResponse {
        val buffer = ByteArray(pipe.readBufferSize)
        var total = pipe.read(buffer, timeoutMs)
        if (total < 0) throw UsbLinkException("read failed", UsbLinkException.Reason.UNPLUGGED)
        if (total < Ccid.HEADER_LEN) throw UsbLinkException("CCID response too short: $total bytes")

        val declared = CcidResponse.declaredLength(buffer)
        val needed = Ccid.HEADER_LEN + declared
        if (needed > buffer.size) {
            throw UsbLinkException("reader announced $declared bytes, read buffer is ${buffer.size}")
        }

        var reads = 0
        while (total < needed) {
            if (++reads > MAX_CONTINUATION_READS) {
                throw UsbLinkException("reader stopped ${needed - total} bytes short")
            }
            val chunk = ByteArray((needed - total).toInt())
            val n = pipe.read(chunk, timeoutMs)
            if (n < 0) throw UsbLinkException("read failed", UsbLinkException.Reason.UNPLUGGED)
            chunk.copyInto(buffer, total, 0, n)
            total += n
        }
        return CcidResponse.parse(buffer.copyOfRange(0, total))
    }

    companion object {
        /** Generous: a touch-confirmed operation runs for seconds. */
        const val DEFAULT_TIMEOUT_MS = 20_000

        /** Power-down, where a hang is worse than a failure. */
        const val SHORT_TIMEOUT_MS = 2_000

        const val MAX_TIME_EXTENSIONS = 60
        const val MAX_STALE_REPLIES = 8
        const val MAX_CONTINUATION_READS = 64
    }
}
