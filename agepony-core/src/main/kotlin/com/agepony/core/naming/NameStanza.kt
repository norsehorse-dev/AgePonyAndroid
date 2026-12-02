package com.agepony.core.naming

import com.agepony.core.Stanza
import com.agepony.core.crypto.ChaChaPoly
import com.agepony.core.crypto.HKDF
import java.security.SecureRandom

/**
 * AgePony's file name stanza, `agepony.com/name v1` (5.2.0, AgePonyiOS #4).
 *
 * age has nowhere to keep a file name, so AgePony used to carry it in the outer name
 * (`photo.jpg.age`), where anyone could read it. With "Hide file name" the outer name is random
 * and the real one rides in this header stanza, encrypted under a key derived from the file key:
 *
 *   - plain age ignores the unrecognized stanza and returns the bare payload,
 *   - only a recipient who can unwrap the file key can read the name,
 *   - the header MAC covers every stanza, so the name can't be swapped, and a v2 signature
 *     stanza covers it too (its recipients digest takes every stanza that isn't a signature).
 *
 * age requires an scrypt stanza to stand alone, so this is only used with public-key recipients.
 * Passphrase files carry the name in a [com.agepony.core.archive.NamedBundle] instead.
 *
 * Body: 12-byte random nonce || ChaCha20-Poly1305(key, nonce, P), no associated data.
 * key = HKDF-SHA256(ikm = file key, salt = empty, info = "agepony.com/name-v1", L = 32).
 * P is always 256 bytes, so the header says nothing about the name's length:
 *
 * ```
 * P = uint16 BE n || n bytes of UTF-8 name || (254 - n) zero bytes,  n <= 254
 * ```
 *
 * Byte-for-byte mirror of iOS AgePonyCore `Naming/NameStanza.swift`. Layout and the test vector
 * are in the iOS PLANNED_FEATURES.md, item 6.
 */
object NameStanza {
    const val TYPE = "agepony.com/name"
    const val VERSION_V1 = "v1"

    private const val KEY_INFO_V1 = "agepony.com/name-v1"
    private const val KEY_LEN = 32
    internal const val NONCE_LEN = 12
    private const val TAG_LEN = 16
    internal const val PADDED_LEN = 256
    private val EMPTY_SALT = ByteArray(0)
    private val rng = SecureRandom()

    /** Exact body length of a v1 stanza. */
    const val BODY_LENGTH = NONCE_LEN + PADDED_LEN + TAG_LEN

    /** A passphrase file can't carry another stanza. Use [com.agepony.core.archive.NamedBundle]. */
    class PassphraseRecipientException : IllegalArgumentException(
        "a file name stanza can't go with a passphrase recipient (age requires scrypt to stand alone)"
    )

    // --- Build ---

    /** A v1 stanza sealing [name] (normalized first) under [fileKey]. */
    fun build(fileKey: ByteArray, name: String): Stanza =
        build(fileKey, name, ByteArray(NONCE_LEN).also { rng.nextBytes(it) })

    /** [build] with a chosen nonce, for the test vector. */
    internal fun build(fileKey: ByteArray, name: String, nonce: ByteArray): Stanza {
        require(nonce.size == NONCE_LEN) { "nonce must be $NONCE_LEN bytes" }
        val sealed = ChaChaPoly.encrypt(key(fileKey), nonce, padded(HiddenName.normalize(name)))
        return Stanza(TYPE, listOf(VERSION_V1), nonce + sealed)
    }

    // --- Open ---

    /** What a header's name stanza holds. */
    sealed class Opening {
        /** The opened name, or null for [Absent] and [Unreadable]. */
        open val name: String? get() = null

        /** No name stanza: the outer name is the only name. */
        object Absent : Opening() {
            override fun toString(): String = "Absent"
        }

        /**
         * A name stanza is there but can't be read. Decrypt still succeeds; the outer name is
         * used and the UI says the real one couldn't be read.
         */
        data class Unreadable(val reason: String) : Opening()

        /**
         * The stanza opened. The name is as sealed: pass it through
         * [com.agepony.core.archive.SignedBundle.safeFileName] before using it on disk.
         */
        data class Opened(override val name: String) : Opening()
    }

    /** The name stanza among [stanzas], or null. */
    fun find(stanzas: List<Stanza>): Stanza? = stanzas.firstOrNull { it.type == TYPE }

    /**
     * Three-way read of a header's name stanza. The header MAC must already have been checked
     * under [fileKey].
     */
    fun openHeader(fileKey: ByteArray, stanzas: List<Stanza>): Opening {
        val found = stanzas.filter { it.type == TYPE }
        if (found.isEmpty()) return Opening.Absent
        if (found.size > 1) return Opening.Unreadable("the header has more than one name stanza")
        return openOne(fileKey, found[0])
    }

    // --- Internals ---

    internal fun key(fileKey: ByteArray): ByteArray =
        HKDF.derive(fileKey, EMPTY_SALT, KEY_INFO_V1.toByteArray(Charsets.UTF_8), KEY_LEN)

    internal fun padded(name: String): ByteArray {
        val bytes = name.toByteArray(Charsets.UTF_8)
        check(bytes.size <= HiddenName.MAX_NAME_BYTES) { "name was not normalized" }
        val p = ByteArray(PADDED_LEN)
        p[0] = (bytes.size ushr 8).toByte()
        p[1] = (bytes.size and 0xff).toByte()
        System.arraycopy(bytes, 0, p, 2, bytes.size)
        return p
    }

    internal fun openOne(fileKey: ByteArray, stanza: Stanza): Opening {
        if (stanza.args.size != 1) return Opening.Unreadable("name stanza has unexpected arguments")
        if (stanza.args[0] != VERSION_V1) {
            return Opening.Unreadable("unsupported name stanza version '${stanza.args[0]}'")
        }
        if (stanza.body.size != BODY_LENGTH) return Opening.Unreadable("name stanza body is the wrong length")
        val nonce = stanza.body.copyOfRange(0, NONCE_LEN)
        val sealed = stanza.body.copyOfRange(NONCE_LEN, stanza.body.size)
        val p = try {
            ChaChaPoly.decrypt(key(fileKey), nonce, sealed)
        } catch (_: Exception) {
            return Opening.Unreadable("name stanza does not open under this file's key")
        }
        if (p.size != PADDED_LEN) return Opening.Unreadable("name stanza holds the wrong length")
        val n = ((p[0].toInt() and 0xff) shl 8) or (p[1].toInt() and 0xff)
        if (n > HiddenName.MAX_NAME_BYTES) return Opening.Unreadable("name stanza length is out of range")
        for (i in 2 + n until p.size) {
            if (p[i].toInt() != 0) return Opening.Unreadable("name stanza padding is not zero")
        }
        for (i in 2 until 2 + n) {
            if (p[i].toInt() == 0) return Opening.Unreadable("name stanza is not valid UTF-8")
        }
        val name = HiddenName.decodeUtf8(p, 2, n) ?: return Opening.Unreadable("name stanza is not valid UTF-8")
        return Opening.Opened(name)
    }
}
