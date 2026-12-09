package com.agepony.core.piv

import com.agepony.core.crypto.MLKEM768
import com.agepony.core.crypto.P256Curve
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Where a hybrid YubiKey identity keeps its ML-KEM-768 seed (5.3.0): the C2SP `piv-data` and
 * `piv-hybrid` layouts, as age-plugin-yubikey 0.6.0 writes them. Parsing only, and no card I/O:
 * [Piv.readHybridSeed] fetches the objects and hands them here.
 *
 * Each key slot has one data object, id `5FA1xx` with the slot's key reference as `xx`:
 *
 *     "c2sp.org/piv-data" || binding (32) || entries
 *     entry = name length (1) || name || type (1) || value length (2, big-endian) || value
 *
 * The binding is SHA-256 of the slot key's SubjectPublicKeyInfo, so an object left behind by
 * an earlier key in the slot is not taken for this one. The entry `c2sp.org/piv-hybrid` holds
 * the ML-KEM private key as a seed-only OneAsymmetricKey (RFC 9935): type 0 in the clear, for a
 * slot whose PIN policy is "never", or type 1 sealed with AES-256-GCM as nonce (12) ||
 * ciphertext, with the object id, the binding and the entry name as associated data.
 *
 * The sealing key is one 32-byte key for the whole YubiKey, field `C1` of the `E1` template in
 * the Printed Information object (`5FC121`), which the card gives out only after the PIN.
 *
 * The seed can be read off the YubiKey by anyone with the PIN, and touch does not protect it.
 * That is the plugin's design for keys with no post-quantum hardware; the P-256 half still
 * never leaves the key.
 */
object PivData {
    /** A hybrid slot's seed is missing, unreadable or not this key's. [reason] is what the app shows. */
    class HybridKeyException(val reason: Reason, message: String) : Exception(message) {
        enum class Reason {
            /** No data object, none for this key, or no hybrid entry in it. */
            MISSING,

            /** The entry is sealed and the YubiKey has no sealing key to open it with. */
            NO_SEALING_KEY,

            /** The object, the entry or the key inside it doesn't read, or doesn't unseal. */
            DAMAGED,
        }
    }

    /** Printed Information: holds the sealing key, readable after the PIN. */
    val IRIS_OBJECT: ByteArray get() = byteArrayOf(0x5F, 0xC1.toByte(), 0x21)

    const val HYBRID_ENTRY = "c2sp.org/piv-hybrid"
    private const val TYPE_PLAIN = 0
    private const val TYPE_SEALED = 1

    private val MAGIC = "c2sp.org/piv-data".toByteArray(Charsets.US_ASCII)

    /** SubjectPublicKeyInfo for id-ecPublicKey with prime256v1, up to the 65-byte point. */
    private val P256_SPKI_PREFIX = hex("3059301306072a8648ce3d020106082a8648ce3d030107034200")

    /** SubjectPublicKeyInfo for id-alg-ml-kem-768, up to the 1184-byte encapsulation key. */
    private val MLKEM_SPKI_PREFIX = hex("308204b2300b0609608648016503040402038204a100")

    /** OneAsymmetricKey v1 for id-alg-ml-kem-768, up to the 64-byte seed (RFC 9935 seed choice). */
    private val MLKEM_PRIVATE_PREFIX = hex("3054020100300b060960864801650304040204428040")

    class Entry(val name: String, val type: Int, val value: ByteArray)

    /** Object id of [slot]'s data object: 82 -> 5FA182 ... 95 -> 5FA195. */
    fun slotObjectId(slot: Int): ByteArray {
        require(slot in 0x82..0x95) { "not a retired slot" }
        return byteArrayOf(0x5F, 0xA1.toByte(), slot.toByte())
    }

    /** The SubjectPublicKeyInfo of a P-256 key, as the binding hashes it. Any SEC1 encoding in. */
    fun p256Spki(publicKey: ByteArray): ByteArray = P256_SPKI_PREFIX + P256Curve.toUncompressed(publicKey)

    /** The P-256 point (65 bytes, uncompressed) of [spki], or null when it isn't exactly a P-256 SPKI. */
    fun p256FromSpki(spki: ByteArray): ByteArray? {
        if (spki.size != P256_SPKI_PREFIX.size + P256Curve.UNCOMPRESSED_SIZE) return null
        if (!spki.copyOf(P256_SPKI_PREFIX.size).contentEquals(P256_SPKI_PREFIX)) return null
        val point = spki.copyOfRange(P256_SPKI_PREFIX.size, spki.size)
        if (point[0] != 0x04.toByte()) return null
        return if (runCatching { P256Curve.decode(point) }.isSuccess) point else null
    }

    /** The encapsulation key in an ML-KEM-768 SubjectPublicKeyInfo, or null for anything else. */
    fun mlkemFromSpki(spki: ByteArray): ByteArray? {
        if (spki.size != MLKEM_SPKI_PREFIX.size + MLKEM768.ENCAPS_KEY_SIZE) return null
        if (!spki.copyOf(MLKEM_SPKI_PREFIX.size).contentEquals(MLKEM_SPKI_PREFIX)) return null
        val key = spki.copyOfRange(MLKEM_SPKI_PREFIX.size, spki.size)
        return if (MLKEM768.isValidEncapsulationKey(key)) key else null
    }

    fun binding(p256PublicKey: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(p256Spki(p256PublicKey))

    /**
     * The entries of a slot data object bound to [binding]. Null when the object was not
     * written for piv-data, or belongs to another key: neither says anything about this one.
     * A piv-data object for this key that doesn't parse throws DAMAGED.
     */
    fun entries(obj: ByteArray, binding: ByteArray): List<Entry>? {
        if (obj.size < MAGIC.size || !obj.copyOf(MAGIC.size).contentEquals(MAGIC)) return null
        var at = MAGIC.size
        fun take(n: Int): ByteArray {
            if (n < 0 || n > obj.size - at) throw damaged("slot data object is cut short")
            return obj.copyOfRange(at, at + n).also { at += n }
        }
        if (!MessageDigest.isEqual(take(32), binding)) return null
        val out = ArrayList<Entry>()
        while (at < obj.size) {
            val name = take(take(1)[0].toInt() and 0xff)
            if (name.isEmpty() || name.any { it < 0x21 || it > 0x7e }) throw damaged("bad entry name")
            val header = take(3)
            val length = ((header[1].toInt() and 0xff) shl 8) or (header[2].toInt() and 0xff)
            val value = take(length)
            val text = String(name, Charsets.US_ASCII)
            if (out.any { it.name == text }) throw damaged("entry listed twice")
            out.add(Entry(text, header[0].toInt() and 0xff, value))
        }
        if (out.isEmpty()) throw damaged("slot data object has no entries")
        return out
    }

    /**
     * The sealing key in the Printed Information object's contents, or null when the object
     * isn't in the piv-data layout or has no key. Other fields are skipped, whatever they are.
     */
    fun sealingKey(iris: ByteArray): ByteArray? = runCatching { parseIris(iris) }.getOrNull()

    private fun parseIris(iris: ByteArray): ByteArray? {
        if (iris.isEmpty() || iris[0] != 0xE1.toByte()) return null
        var at = 1
        fun length(): Int {
            val first = iris[at++].toInt() and 0xff
            return when {
                first < 0x80 -> first
                first == 0x81 -> iris[at++].toInt() and 0xff
                first == 0x82 -> (((iris[at++].toInt() and 0xff) shl 8) or (iris[at++].toInt() and 0xff))
                else -> throw IllegalArgumentException("length form")
            }
        }
        val end = length().let { at + it }
        require(end == iris.size) { "trailing bytes" }
        var key: ByteArray? = null
        while (at < end) {
            val tag = iris[at++].toInt() and 0xff
            if (tag and 0x1f == 0x1f) {
                // High-tag-number form: skip the rest of the tag.
                while (iris[at++].toInt() and 0x80 != 0) { /* more tag bytes */ }
            }
            val n = length()
            require(n <= end - at) { "field runs past the end" }
            if (tag == 0xC1) {
                require(key == null && n == 32) { "sealing key field" }
                key = iris.copyOfRange(at, at + n)
            }
            at += n
        }
        return key
    }

    /**
     * The 64-byte ML-KEM seed of the hybrid key in [slot], whose P-256 public key is
     * [p256PublicKey]. [slotObject] is the contents of the slot's data object, null when the
     * card has none. [sealingKey] is asked only for a sealed entry; it reads the Printed
     * Information object, which needs the PIN, and may throw what the card read throws.
     */
    fun hybridSeed(
        slot: Int,
        p256PublicKey: ByteArray,
        slotObject: ByteArray?,
        sealingKey: () -> ByteArray?,
    ): ByteArray {
        val binding = binding(p256PublicKey)
        val entry = slotObject?.let { entries(it, binding) }?.firstOrNull { it.name == HYBRID_ENTRY }
            ?: throw HybridKeyException(HybridKeyException.Reason.MISSING, "no hybrid key stored for this slot")
        val der = when (entry.type) {
            TYPE_PLAIN -> entry.value
            TYPE_SEALED -> {
                val key = sealingKey()
                    ?: throw HybridKeyException(HybridKeyException.Reason.NO_SEALING_KEY, "no sealing key on this YubiKey")
                try {
                    unseal(entry.value, key, slotObjectId(slot) + binding + HYBRID_ENTRY.toByteArray(Charsets.US_ASCII))
                } finally {
                    key.fill(0)
                }
            }
            else -> throw damaged("unsupported hybrid entry type ${entry.type}")
        }
        try {
            if (der.size != MLKEM_PRIVATE_PREFIX.size + MLKEM768.SEED_SIZE ||
                !der.copyOf(MLKEM_PRIVATE_PREFIX.size).contentEquals(MLKEM_PRIVATE_PREFIX)
            ) {
                throw damaged("hybrid entry is not a seed-only ML-KEM-768 private key")
            }
            return der.copyOfRange(MLKEM_PRIVATE_PREFIX.size, der.size)
        } finally {
            if (entry.type == TYPE_SEALED) der.fill(0)
        }
    }

    private fun unseal(value: ByteArray, key: ByteArray, aad: ByteArray): ByteArray {
        if (key.size != 32 || value.size < 12 + 16) throw damaged("sealed entry is too short")
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, value, 0, 12))
            cipher.updateAAD(aad)
            cipher.doFinal(value, 12, value.size - 12)
        } catch (e: java.security.GeneralSecurityException) {
            throw damaged("sealed entry doesn't open")
        }
    }

    private fun damaged(message: String) = HybridKeyException(HybridKeyException.Reason.DAMAGED, message)

    private fun hex(s: String): ByteArray = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
}

/**
 * The two public keys an age-plugin-yubikey slot certificate can carry: the slot's P-256 key
 * and, for a hybrid identity, the ML-KEM-768 encapsulation key in the piv-hybrid extension
 * (`1.3.6.1.4.1.64829.3.1`, critical, holding a SubjectPublicKeyInfo).
 *
 * Read with a small DER walk of its own instead of the platform's X.509 parser: a hybrid slot
 * certificate is unsigned (RFC 9925) and carries a critical extension no parser knows, and
 * nothing here depends on how a given Android version treats either.
 */
class SlotCertificate(
    /** 65 bytes, uncompressed. */
    val p256PublicKey: ByteArray,
    /** 1184 bytes, or null for a classic key. */
    val mlkemPublicKey: ByteArray?,
) {
    /** The `age1tagpq1` public key, when this is a hybrid slot. */
    val hybridPublicKey: ByteArray? get() = mlkemPublicKey?.let { it + p256PublicKey }

    companion object {
        private val HYBRID_EXTENSION_OID = byteArrayOf(0x2B, 0x06, 0x01, 0x04, 0x01, 0x83.toByte(), 0xFA.toByte(), 0x3D, 0x03, 0x01)

        /** Parse a certificate. Throws [Piv.PivException] for anything that isn't a P-256 slot certificate. */
        fun parse(der: ByteArray): SlotCertificate = try {
            read(der)
        } catch (e: Piv.PivException) {
            throw e
        } catch (e: RuntimeException) {
            throw Piv.PivException("Slot certificate doesn't parse.")
        }

        private class Item(val tag: Int, val start: Int, val contentStart: Int, val end: Int)

        private fun item(d: ByteArray, at: Int, limit: Int): Item {
            require(at + 2 <= limit)
            val tag = d[at].toInt() and 0xff
            require(tag and 0x1f != 0x1f) { "high tag numbers aren't used here" }
            var i = at + 1
            var len = d[i++].toInt() and 0xff
            if (len >= 0x80) {
                val n = len and 0x7f
                require(n in 1..3 && i + n <= limit)
                len = 0
                repeat(n) { len = (len shl 8) or (d[i++].toInt() and 0xff) }
            }
            require(len <= limit - i)
            return Item(tag, at, i, i + len)
        }

        private fun children(d: ByteArray, parent: Item): List<Item> {
            val out = ArrayList<Item>()
            var at = parent.contentStart
            while (at < parent.end) {
                val child = item(d, at, parent.end)
                out.add(child)
                at = child.end
            }
            return out
        }

        private fun read(der: ByteArray): SlotCertificate {
            val cert = item(der, 0, der.size)
            require(cert.tag == 0x30)
            val tbs = children(der, cert).first()
            require(tbs.tag == 0x30)
            // version [0] is optional; then serial, signature, issuer, validity, subject, SPKI.
            val fields = children(der, tbs).dropWhile { it.tag == 0xA0 }
            require(fields.size >= 6)
            val spkiItem = fields[5]
            val point = PivData.p256FromSpki(der.copyOfRange(spkiItem.start, spkiItem.end))
                ?: throw Piv.PivException("Slot key isn't P-256.", reason = Piv.PivException.Reason.NOT_P256)

            var mlkem: ByteArray? = null
            val extensions = fields.drop(6).firstOrNull { it.tag == 0xA3 }
            if (extensions != null) {
                val list = children(der, extensions).single()
                require(list.tag == 0x30)
                val found = children(der, list).filter { ext ->
                    val parts = children(der, ext)
                    parts.isNotEmpty() && parts[0].tag == 0x06 &&
                        der.copyOfRange(parts[0].contentStart, parts[0].end).contentEquals(HYBRID_EXTENSION_OID)
                }
                if (found.isNotEmpty()) {
                    // Exactly one, marked critical, or the certificate doesn't say what it holds.
                    val parts = children(der, found.single())
                    require(parts.size == 3 && parts[1].tag == 0x01 && parts[2].tag == 0x04)
                    require(parts[1].end - parts[1].contentStart == 1 && der[parts[1].contentStart] != 0.toByte())
                    mlkem = PivData.mlkemFromSpki(der.copyOfRange(parts[2].contentStart, parts[2].end))
                        ?: throw Piv.PivException("Slot certificate's ML-KEM key doesn't parse.")
                }
            }
            return SlotCertificate(point, mlkem)
        }
    }
}
