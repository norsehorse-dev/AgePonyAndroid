package com.agepony.core.recipients

import com.agepony.core.Stanza
import com.agepony.core.bech32.Bech32
import com.agepony.core.crypto.ChaChaPoly
import com.agepony.core.crypto.HKDF
import com.agepony.core.crypto.HpkeP256
import com.agepony.core.crypto.MLKEM768
import com.agepony.core.crypto.P256Curve
import com.agepony.core.crypto.P256KeyAgreement
import java.security.MessageDigest

/**
 * A key held in a YubiKey PIV slot, as age-plugin-yubikey sets it up.
 *
 * The identity file line (`AGE-PLUGIN-YUBIKEY-1...`) is only a pointer. The private key never
 * leaves the YubiKey. Bech32 of serial (u32 little-endian) || retired slot id (0x82..0x95) ||
 * binding, where the binding says which key the slot has to hold and comes in three layouts:
 *
 *   - legacy (through 0.5.x), 4 bytes: SHA-256 of the compressed public key, truncated;
 *   - typed classic (0.6.0), `01` || SHA-256 of the compressed public key, 32 bytes;
 *   - typed hybrid (0.6.0), `02` || SHA-256 of the hybrid public key (ML-KEM-768 encapsulation
 *     key || uncompressed P-256 point), 32 bytes || SHA-256 of the uncompressed point alone,
 *     truncated to 4.
 *
 * A stub is written back out in the layout it was read in. [tag] is the 4-byte tag in every
 * layout: for a classic key it is what `piv-p256` stanzas carry.
 */
class YubiKeyStub private constructor(
    val serial: Long,
    val slot: Int,
    tag: ByteArray,
    digest: ByteArray?,
    /** A hybrid (`age1tagpq1`) key: P-256 on the YubiKey, ML-KEM-768 seed in a data object on it. */
    val hybrid: Boolean,
) {
    val tag: ByteArray = tag.copyOf()
    private val digest: ByteArray? = digest?.copyOf()

    /** A legacy stub, as age-plugin-yubikey wrote them through 0.5.x. */
    constructor(serial: Long, slot: Int, tag: ByteArray) : this(serial, slot, tag, null, false)

    init {
        require(slot in 0x82..0x95) { "not a PIV retired slot: 0x%02x".format(slot) }
        require(tag.size == 4) { "tag must be 4 bytes" }
        require(digest == null || digest.size == 32) { "binding digest must be 32 bytes" }
        require(!hybrid || digest != null) { "a hybrid stub carries its key's digest" }
    }

    /** True for the 9-byte layout, which names a key only by its 4-byte tag. */
    val isLegacy: Boolean get() = digest == null

    fun toBytes(): ByteArray {
        val head = byteArrayOf(
            serial.toByte(), (serial ushr 8).toByte(), (serial ushr 16).toByte(), (serial ushr 24).toByte(),
            slot.toByte(),
        )
        val d = digest
        return when {
            d == null -> head + tag
            hybrid -> head + byteArrayOf(VERSION_HYBRID) + d + tag
            else -> head + byteArrayOf(VERSION_CLASSIC) + d
        }
    }

    fun encode(): String = Bech32.encode(HRP, toBytes()).uppercase()

    /**
     * Does [publicKey] belong to this stub? A P-256 point (compressed or uncompressed) for a
     * classic stub, the 1249-byte hybrid public key for a hybrid one. Anything else is no.
     */
    fun matchesKey(publicKey: ByteArray): Boolean {
        val sha256 = MessageDigest.getInstance("SHA-256")
        if (hybrid) {
            if (publicKey.size != HpkeP256.HYBRID_PUBLIC_KEY_SIZE) return false
            val point = publicKey.copyOfRange(MLKEM768.ENCAPS_KEY_SIZE, publicKey.size)
            return MessageDigest.isEqual(digest, sha256.digest(publicKey)) &&
                MessageDigest.isEqual(tag, sha256.digest(point).copyOf(4))
        }
        val compressed = runCatching { P256Curve.toCompressed(publicKey) }.getOrNull() ?: return false
        val hash = sha256.digest(compressed)
        return if (digest != null) MessageDigest.isEqual(digest, hash) else MessageDigest.isEqual(tag, hash.copyOf(4))
    }

    override fun equals(other: Any?): Boolean = other is YubiKeyStub && other.toBytes().contentEquals(toBytes())
    override fun hashCode(): Int = toBytes().contentHashCode()

    companion object {
        const val HRP = "age-plugin-yubikey-"
        private const val VERSION_CLASSIC: Byte = 1
        private const val VERSION_HYBRID: Byte = 2

        fun isStub(s: String): Boolean = s.trim().uppercase().startsWith("AGE-PLUGIN-YUBIKEY-1")

        fun parse(s: String): YubiKeyStub {
            val (hrp, bytes) = Bech32.decode(s.trim())
            require(hrp == HRP) { "expected an AGE-PLUGIN-YUBIKEY-1… identity" }
            return fromBytes(bytes)
        }

        fun fromBytes(bytes: ByteArray): YubiKeyStub {
            require(bytes.size >= 9) { "YubiKey identity is too short" }
            val serial = (bytes[0].toLong() and 0xff) or ((bytes[1].toLong() and 0xff) shl 8) or
                ((bytes[2].toLong() and 0xff) shl 16) or ((bytes[3].toLong() and 0xff) shl 24)
            val slot = bytes[4].toInt() and 0xff
            val binding = bytes.copyOfRange(5, bytes.size)
            return when {
                // Four bytes are always a legacy tag, even when they start with 01 or 02.
                binding.size == 4 -> YubiKeyStub(serial, slot, binding, null, false)
                binding.size == 33 && binding[0] == VERSION_CLASSIC ->
                    YubiKeyStub(serial, slot, binding.copyOfRange(1, 5), binding.copyOfRange(1, 33), false)
                binding.size == 37 && binding[0] == VERSION_HYBRID ->
                    YubiKeyStub(serial, slot, binding.copyOfRange(33, 37), binding.copyOfRange(1, 33), true)
                else -> throw IllegalArgumentException("unsupported YubiKey identity layout")
            }
        }

        /** The typed stub age-plugin-yubikey 0.6.0 writes for a classic key. */
        fun forKey(serial: Long, slot: Int, compressedPublicKey: ByteArray): YubiKeyStub {
            val hash = MessageDigest.getInstance("SHA-256").digest(P256Curve.toCompressed(compressedPublicKey))
            return YubiKeyStub(serial, slot, hash.copyOf(4), hash, false)
        }

        /** The typed stub for a hybrid key. [publicKey] is the 1249-byte `age1tagpq1` encoding. */
        fun forHybridKey(serial: Long, slot: Int, publicKey: ByteArray): YubiKeyStub {
            require(publicKey.size == HpkeP256.HYBRID_PUBLIC_KEY_SIZE) { "not a hybrid public key" }
            val sha256 = MessageDigest.getInstance("SHA-256")
            val point = publicKey.copyOfRange(MLKEM768.ENCAPS_KEY_SIZE, publicKey.size)
            return YubiKeyStub(serial, slot, sha256.digest(point).copyOf(4), sha256.digest(publicKey), true)
        }

        /** The 4-byte static tag age-plugin-yubikey uses for a classic key. */
        fun staticTag(compressedPublicKey: ByteArray): ByteArray =
            MessageDigest.getInstance("SHA-256").digest(compressedPublicKey).copyOf(4)
    }
}

/**
 * The decrypting side of a `piv-p256` (`age1yubikey1…`) recipient. ECDH goes through [ka],
 * which for a real YubiKey is a PIV GENERAL AUTHENTICATE over NFC.
 *
 * Stanza `piv-p256 <tag> <epk>`: tag = SHA-256(recipient)[:4], epk a compressed point.
 * wrapKey = HKDF-SHA256(ikm = ECDH x, salt = epk || recipient, info = "piv-p256").
 */
class PivP256Identity(compressedPublicKey: ByteArray, private val ka: P256KeyAgreement) : HardwareIdentity {
    val compressedPublicKey: ByteArray = P256Curve.toCompressed(compressedPublicKey)
    private val tag = YubiKeyStub.staticTag(this.compressedPublicKey)

    override fun matches(stanza: Stanza): Boolean = parse(stanza) != null

    /** Costs a tap: tried after on-device hardware keys (5.1.0, M-4). */
    override val isExternalDevice: Boolean get() = true

    override fun unwrap(stanza: Stanza): ByteArray? {
        val epk = parse(stanza) ?: return null
        val shared = ka.sharedX(P256Curve.toUncompressed(epk))
        val wrapKey = HKDF.derive(shared, epk + compressedPublicKey, "piv-p256".toByteArray(Charsets.US_ASCII), 32)
        return try {
            ChaChaPoly.decrypt(wrapKey, ByteArray(12), stanza.body)
        } catch (e: Exception) {
            null
        }
    }

    private fun parse(stanza: Stanza): ByteArray? {
        if (stanza.type != "piv-p256" || stanza.args.size != 2 || stanza.body.size != 32) return null
        val t = runCatching { Stanza.base64Decode(stanza.args[0]) }.getOrNull() ?: return null
        val epk = runCatching { Stanza.base64Decode(stanza.args[1]) }.getOrNull() ?: return null
        if (t.size != 4 || epk.size != 33 || !MessageDigest.isEqual(t, tag)) return null
        return if (runCatching { P256Curve.decode(epk) }.isSuccess) epk else null
    }
}

/**
 * A YubiKey age identity: one PIV key that answers the older `piv-p256` stanzas and the tag
 * stanzas, `p256tag` from age 1.3 and `p256tagv2` from age 1.4 (newer age-plugin-yubikey
 * versions write those), with a single key agreement so any of them costs one tap.
 */
class YubiKeyIdentity(val stub: YubiKeyStub, compressedPublicKey: ByteArray, ka: P256KeyAgreement) : HardwareIdentity {
    private val piv = PivP256Identity(compressedPublicKey, ka)
    private val tag = TagIdentity.classic(compressedPublicKey, ka)

    init {
        require(stub.matchesKey(piv.compressedPublicKey)) { "that public key doesn't belong to this YubiKey identity" }
    }

    override fun matches(stanza: Stanza): Boolean = piv.matches(stanza) || tag.matches(stanza)

    /** Costs a tap: tried after on-device hardware keys (5.1.0, M-4). */
    override val isExternalDevice: Boolean get() = true

    override fun unwrap(stanza: Stanza): ByteArray? = when (stanza.type) {
        "piv-p256" -> piv.unwrap(stanza)
        P256TAG_STANZA_TYPE, P256TAGV2_STANZA_TYPE -> tag.unwrap(stanza)
        else -> null
    }
}

/** What one exchange with a hybrid slot gives: the P-256 shared x-coordinate and the ML-KEM seed. */
class YubiKeyHybridSecrets(val sharedX: ByteArray, val mlkemSeed: ByteArray)

/**
 * The hardware half of a hybrid YubiKey identity. One call is one tap: the ECDH with
 * [peerUncompressed] on the key, then the ML-KEM seed read from the slot's data object.
 */
fun interface YubiKeyHybridAgreement {
    fun open(peerUncompressed: ByteArray): YubiKeyHybridSecrets
}

/** The seed read from the YubiKey is not the ML-KEM key this identity's recipient was made from. */
class YubiKeyHybridSeedMismatch : Exception("the ML-KEM seed on the YubiKey doesn't belong to this identity")

/**
 * A hybrid YubiKey age identity (age-plugin-yubikey 0.6.0, `age1tagpq1`): the P-256 key is in a
 * PIV slot and does its ECDH there; the ML-KEM-768 seed sits in a data object on the same
 * YubiKey (C2SP piv-hybrid) and is read out for each decrypt. It answers `mlkem768p256tag` and
 * `mlkem768p256tagv2`.
 *
 * The tag is checked first, so the key is asked only for a stanza addressed to it. The seed
 * lives for one [unwrap] and is wiped afterwards; nothing of it is kept in the vault.
 */
class YubiKeyHybridIdentity(
    val stub: YubiKeyStub,
    publicKey: ByteArray,
    private val key: YubiKeyHybridAgreement,
) : HardwareIdentity {
    val recipient = TagRecipient(publicKey)

    init {
        require(recipient.hybrid) { "not a hybrid public key" }
        require(stub.matchesKey(recipient.publicKey)) { "that public key doesn't belong to this YubiKey identity" }
    }

    override fun matches(stanza: Stanza): Boolean = parse(stanza) != null

    /** Costs a tap: tried after on-device hardware keys (5.1.0, M-4). */
    override val isExternalDevice: Boolean get() = true

    override fun unwrap(stanza: Stanza): ByteArray? {
        val enc = parse(stanza) ?: return null
        val ctT = enc.copyOfRange(MLKEM768.CIPHERTEXT_SIZE, enc.size)
        val secrets = key.open(ctT)
        try {
            // The ECDH has already happened on the key; hand its answer to the software decap.
            val answered = P256KeyAgreement { peer ->
                check(peer.contentEquals(ctT)) { "unexpected peer point" }
                secrets.sharedX
            }
            val software = try {
                TagIdentity.hybrid(secrets.mlkemSeed, recipient.p256Part(), answered)
            } catch (e: IllegalArgumentException) {
                throw YubiKeyHybridSeedMismatch()
            }
            if (software.recipient != recipient) throw YubiKeyHybridSeedMismatch()
            return software.unwrap(stanza)
        } finally {
            secrets.mlkemSeed.fill(0)
            secrets.sharedX.fill(0)
        }
    }

    /** The stanza's `enc` when it is a well-formed hybrid tag stanza carrying this recipient's tag. */
    private fun parse(stanza: Stanza): ByteArray? {
        val version = recipient.versionOf(stanza.type) ?: return null
        if (stanza.args.size != 2 || stanza.body.size != 32) return null
        val tag = runCatching { Stanza.base64Decode(stanza.args[0]) }.getOrNull() ?: return null
        val enc = runCatching { Stanza.base64Decode(stanza.args[1]) }.getOrNull() ?: return null
        if (tag.size != 4 || enc.size != HpkeP256.HYBRID_ENC_SIZE) return null
        return if (MessageDigest.isEqual(tag, recipient.tag(enc, version))) enc else null
    }
}
