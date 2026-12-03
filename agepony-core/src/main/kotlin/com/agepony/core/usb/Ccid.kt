package com.agepony.core.usb

/**
 * CCID (USB smart card class 0x0B) message framing, CCID 1.1 sections 4 to 6. This is the layer
 * IsoDep gives for free over NFC and Android doesn't give at all over USB: the host builds and
 * parses the bulk-transfer envelopes itself. Same code as PGPony Android's `Ccid.kt`.
 *
 * It only carries APDUs. Chaining (61xx, 6Cxx) stays above the transport in [com.agepony.core.piv.Piv],
 * exactly as over NFC.
 *
 * Every multi-byte field in CCID is little-endian, the opposite of ISO 7816 and of the rest of
 * this codebase.
 */
object Ccid {
    const val PC_TO_RDR_ICC_POWER_ON = 0x62
    const val PC_TO_RDR_ICC_POWER_OFF = 0x63
    const val PC_TO_RDR_GET_SLOT_STATUS = 0x65
    const val PC_TO_RDR_XFR_BLOCK = 0x6F

    const val RDR_TO_PC_DATA_BLOCK = 0x80
    const val RDR_TO_PC_SLOT_STATUS = 0x81

    /** Every CCID message begins with a 10-byte header. */
    const val HEADER_LEN = 10

    // bStatus bits 6 and 7: bmCommandStatus
    const val CMD_STATUS_SUCCESS = 0
    const val CMD_STATUS_FAILED = 1

    /** The reader needs longer; read another response from bulk-IN. */
    const val CMD_STATUS_TIME_EXTENSION = 2

    // bStatus bits 0 and 1: bmICCStatus
    const val ICC_PRESENT_ACTIVE = 0
    const val ICC_PRESENT_INACTIVE = 1
    const val ICC_ABSENT = 2
}

/**
 * A PC_to_RDR message. [param0] to [param2] are the three message-specific header bytes at
 * offsets 7 to 9. The reader echoes [sequence], which is the only way to tell a stale reply from
 * the current one.
 */
class CcidCommand(
    val messageType: Int,
    val sequence: Int,
    val slot: Int = 0,
    val param0: Int = 0,
    val param1: Int = 0,
    val param2: Int = 0,
    val data: ByteArray = ByteArray(0),
) {
    fun toBytes(): ByteArray {
        val out = ByteArray(Ccid.HEADER_LEN + data.size)
        out[0] = messageType.toByte()
        // dwLength: little-endian, and it counts abData only, not the header.
        val n = data.size
        out[1] = n.toByte()
        out[2] = (n ushr 8).toByte()
        out[3] = (n ushr 16).toByte()
        out[4] = (n ushr 24).toByte()
        out[5] = slot.toByte()
        out[6] = sequence.toByte()
        out[7] = param0.toByte()
        out[8] = param1.toByte()
        out[9] = param2.toByte()
        data.copyInto(out, Ccid.HEADER_LEN)
        return out
    }

    companion object {
        /** Power the card up and read its ATR. Power select 0 is automatic voltage selection. */
        fun powerOn(sequence: Int, slot: Int = 0) = CcidCommand(Ccid.PC_TO_RDR_ICC_POWER_ON, sequence, slot)

        fun powerOff(sequence: Int, slot: Int = 0) = CcidCommand(Ccid.PC_TO_RDR_ICC_POWER_OFF, sequence, slot)

        fun getSlotStatus(sequence: Int, slot: Int = 0) = CcidCommand(Ccid.PC_TO_RDR_GET_SLOT_STATUS, sequence, slot)

        /** Carry one APDU to the card. */
        fun xfrBlock(sequence: Int, apdu: ByteArray, slot: Int = 0) =
            CcidCommand(Ccid.PC_TO_RDR_XFR_BLOCK, sequence, slot, data = apdu)
    }
}

/** An RDR_to_PC message. */
class CcidResponse(
    val messageType: Int,
    val sequence: Int,
    val slot: Int,
    val status: Int,
    val error: Int,
    val data: ByteArray,
) {
    /** bmCommandStatus: bits 6 and 7 of bStatus. */
    val commandStatus: Int get() = (status shr 6) and 0x03

    /** bmICCStatus: bits 0 and 1 of bStatus. */
    val iccStatus: Int get() = status and 0x03

    val isFailed: Boolean get() = commandStatus == Ccid.CMD_STATUS_FAILED

    /**
     * The reader is still working and asks for more time. Not an error: keep reading from
     * bulk-IN. A key waiting for a touch produces a run of these.
     */
    val isTimeExtensionRequest: Boolean get() = commandStatus == Ccid.CMD_STATUS_TIME_EXTENSION

    val cardPresent: Boolean get() = iccStatus != Ccid.ICC_ABSENT

    companion object {
        /**
         * Parse one RDR_to_PC message. [raw] may be longer than the message, so dwLength decides
         * where abData ends. A message that claims more data than arrived is refused.
         */
        fun parse(raw: ByteArray): CcidResponse {
            if (raw.size < Ccid.HEADER_LEN) {
                throw UsbLinkException("CCID response too short: ${raw.size} bytes")
            }
            val declared = declaredLength(raw)
            val available = (raw.size - Ccid.HEADER_LEN).toLong()
            if (declared > available) {
                throw UsbLinkException("CCID response declared $declared bytes, $available arrived")
            }
            return CcidResponse(
                messageType = raw[0].toInt() and 0xFF,
                slot = raw[5].toInt() and 0xFF,
                sequence = raw[6].toInt() and 0xFF,
                status = raw[7].toInt() and 0xFF,
                error = raw[8].toInt() and 0xFF,
                data = raw.copyOfRange(Ccid.HEADER_LEN, Ccid.HEADER_LEN + declared.toInt()),
            )
        }

        /** dwLength, little-endian, as a Long so a hostile value can't wrap negative. */
        fun declaredLength(raw: ByteArray): Long =
            (raw[1].toLong() and 0xFF) or
                ((raw[2].toLong() and 0xFF) shl 8) or
                ((raw[3].toLong() and 0xFF) shl 16) or
                ((raw[4].toLong() and 0xFF) shl 24)
    }
}

/** How much of the T=0 / T=1 protocol the reader handles for the host. */
enum class CcidExchangeLevel {
    SHORT_AND_EXTENDED_APDU,
    SHORT_APDU,
    TPDU,
    CHARACTER;

    /** True when the reader accepts whole APDUs, which is all this transport sends. */
    val acceptsApdus: Boolean get() = this == SHORT_AND_EXTENDED_APDU || this == SHORT_APDU
}

/** The part of the 54-byte CCID class descriptor (bDescriptorType 0x21) this transport uses. */
class CcidDescriptor(val features: Long, val maxMessageLength: Long) {
    val exchangeLevel: CcidExchangeLevel
        get() = when (features and EXCHANGE_LEVEL_MASK) {
            0x00040000L -> CcidExchangeLevel.SHORT_AND_EXTENDED_APDU
            0x00020000L -> CcidExchangeLevel.SHORT_APDU
            0x00010000L -> CcidExchangeLevel.TPDU
            else -> CcidExchangeLevel.CHARACTER
        }

    /** Largest APDU that fits in one XfrBlock, after the 10-byte header. */
    val maxApduLength: Long get() = (maxMessageLength - Ccid.HEADER_LEN).coerceAtLeast(0L)

    companion object {
        const val DESCRIPTOR_TYPE = 0x21
        const val LENGTH = 54
        private const val EXCHANGE_LEVEL_MASK = 0x00070000L

        private fun le32(b: ByteArray, at: Int): Long =
            (b[at].toLong() and 0xFF) or
                ((b[at + 1].toLong() and 0xFF) shl 8) or
                ((b[at + 2].toLong() and 0xFF) shl 16) or
                ((b[at + 3].toLong() and 0xFF) shl 24)

        /** Parse the class descriptor at [offset] in [raw]; use [findIn] to locate it. */
        fun parse(raw: ByteArray, offset: Int = 0): CcidDescriptor {
            if (offset < 0 || raw.size - offset < LENGTH) {
                throw UsbLinkException("CCID class descriptor needs $LENGTH bytes")
            }
            if ((raw[offset + 1].toInt() and 0xFF) != DESCRIPTOR_TYPE) {
                throw UsbLinkException("not a CCID class descriptor")
            }
            return CcidDescriptor(features = le32(raw, offset + 40), maxMessageLength = le32(raw, offset + 44))
        }

        /**
         * Walk a configuration-descriptor blob by bLength and return the offset of the first CCID
         * class descriptor, or -1. Walking, not scanning: the byte 0x21 turns up inside other
         * descriptors all the time. A zero bLength ends the walk.
         */
        fun findIn(raw: ByteArray): Int {
            var i = 0
            while (i + 1 < raw.size) {
                val len = raw[i].toInt() and 0xFF
                if (len == 0) return -1
                val type = raw[i + 1].toInt() and 0xFF
                if (type == DESCRIPTOR_TYPE && len >= LENGTH && i + LENGTH <= raw.size) return i
                i += len
            }
            return -1
        }
    }
}
