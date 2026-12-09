package com.agepony.core.recipients

import com.agepony.core.Stanza
import com.agepony.core.bech32.Bech32

/**
 * age-plugin-fido2-hmac (5.3.0, as of the plugin's 0.6.0): an age key that is the output of a
 * FIDO2 security key's hmac-secret extension. The 32 bytes the key returns for a credential
 * and a salt are used directly as a native age secret: an X25519 scalar, or the seed of a
 * post-quantum (`mlkem768x25519`) identity, which is the plugin's default since 0.6.0. So the
 * long-term age key exists in memory for the length of a decrypt, and only there.
 *
 * Two ways a file can be made:
 *
 *   - with a separate identity (`AGE-PLUGIN-FIDO2-HMAC-1...`, which holds the credential id
 *     and the salt and no secret): the file carries ordinary `X25519` or `mlkem768x25519`
 *     stanzas for the key's native recipient (`age1...` or `age1pq1...`), and nothing in it
 *     says a security key is involved;
 *   - without one, to an `age1fido2-hmac1...` recipient: the credential id and salt travel
 *     in a `fido2-hmac` stanza, so any copy of the file can be opened with the right key
 *     and nothing else, at the cost that such files can be linked to each other.
 *
 * Layouts, all with a big-endian u16 version first:
 *
 *     identity  v2   02 || pin flag (1) || salt (32) || credential id
 *     recipient v2   02 || X25519 public key (32) || pin flag || salt (32) || credential id
 *     recipient v3   03 || hybrid public key (1216) || pin flag || salt (32) || credential id
 *     stanza         fido2-hmac b64(00 02) <native share> b64(pin flag) b64(salt) b64(credential id)
 *                    with the native stanza's body; the share is an X25519 share (43
 *                    characters) or a mlkem768x25519 `enc`
 *
 * Version 1 of each, the plugin's symmetric format from before April 2024, is not read.
 */
object Fido2Hmac {
    const val PLUGIN_NAME = "fido2-hmac"
    const val RECIPIENT_HRP = "age1fido2-hmac"
    const val IDENTITY_HRP = "age-plugin-fido2-hmac-"
    const val RELYING_PARTY = "age-encryption.org"
    const val SALT_SIZE = 32
    private const val X25519_KEY_SIZE = 32
    private const val HYBRID_KEY_SIZE = 1216
    private const val X25519_SHARE_CHARS = 43
    private const val MAX_CREDENTIAL_ID = 1023

    /** Thrown for a string in the plugin's formats that AgePony can't use. [reason] is what the app shows. */
    class FormatException(val reason: Reason, message: String) : IllegalArgumentException(message) {
        enum class Reason { MALFORMED, LEGACY_VERSION, UNSUPPORTED_VERSION }
    }

    /** What it takes to ask a security key for the secret: which credential, which salt, and whether with the PIN. */
    class Challenge(val credentialId: ByteArray, val salt: ByteArray, val requirePin: Boolean) {
        init {
            if (credentialId.isEmpty() || credentialId.size > MAX_CREDENTIAL_ID || salt.size != SALT_SIZE) {
                throw FormatException(FormatException.Reason.MALFORMED, "bad credential id or salt")
            }
        }

        override fun equals(other: Any?): Boolean = other is Challenge && requirePin == other.requirePin &&
            credentialId.contentEquals(other.credentialId) && salt.contentEquals(other.salt)

        override fun hashCode(): Int = credentialId.contentHashCode() * 31 + salt.contentHashCode() + (if (requirePin) 1 else 0)
    }

    fun isIdentity(s: String): Boolean = s.trim().uppercase().startsWith("AGE-PLUGIN-FIDO2-HMAC-1")
    fun isRecipient(s: String): Boolean = s.trim().lowercase().startsWith(RECIPIENT_HRP + "1")

    /** The two fixed strings the plugin accepts as "no identity, use what the stanza says". */
    fun isDatalessIdentity(s: String): Boolean = s.trim().uppercase().let {
        it == "AGE-PLUGIN-FIDO2-HMAC-1VE5KGMEJ945X6CTRM2TF76" || it == "AGE-PLUGIN-FIDO2-HMAC-188VDVA"
    }

    private fun version(data: ByteArray): Int {
        if (data.size < 2) throw FormatException(FormatException.Reason.MALFORMED, "too short")
        return ((data[0].toInt() and 0xff) shl 8) or (data[1].toInt() and 0xff)
    }

    private fun pinFlag(b: Byte): Boolean = when (b.toInt()) {
        0 -> false
        1 -> true
        else -> throw FormatException(FormatException.Reason.MALFORMED, "bad pin flag")
    }

    /** The payload of an identity string: `02 || pin || salt || credential id`. */
    fun identityBytes(challenge: Challenge): ByteArray =
        byteArrayOf(0, 2, if (challenge.requirePin) 1 else 0) + challenge.salt + challenge.credentialId

    fun encodeIdentity(challenge: Challenge): String = Bech32.encode(IDENTITY_HRP, identityBytes(challenge)).uppercase()

    fun parseIdentity(s: String): Challenge {
        val (hrp, data) = try {
            Bech32.decode(s.trim())
        } catch (e: Exception) {
            throw FormatException(FormatException.Reason.MALFORMED, "not Bech32")
        }
        if (hrp != IDENTITY_HRP) throw FormatException(FormatException.Reason.MALFORMED, "not a fido2-hmac identity")
        return identityFromBytes(data)
    }

    fun identityFromBytes(data: ByteArray): Challenge = when (version(data)) {
        2 -> {
            if (data.size < 3 + SALT_SIZE + 1) throw FormatException(FormatException.Reason.MALFORMED, "identity is too short")
            Challenge(data.copyOfRange(3 + SALT_SIZE, data.size), data.copyOfRange(3, 3 + SALT_SIZE), pinFlag(data[2]))
        }
        1 -> throw FormatException(FormatException.Reason.LEGACY_VERSION, "version 1 identity")
        else -> throw FormatException(FormatException.Reason.UNSUPPORTED_VERSION, "identity version ${version(data)}")
    }

    /** A `fido2-hmac` stanza's parts, or null when [stanza] isn't a version 2 one that reads. */
    internal class PluginStanza(val challenge: Challenge, val native: Stanza)

    internal fun parseStanza(stanza: Stanza): PluginStanza? {
        if (stanza.type != PLUGIN_NAME || stanza.args.size != 5) return null
        return try {
            val v = Stanza.base64Decode(stanza.args[0])
            if (v.size != 2 || version(v) != 2) return null
            val pin = Stanza.base64Decode(stanza.args[2])
            if (pin.size != 1) return null
            val challenge = Challenge(Stanza.base64Decode(stanza.args[4]), Stanza.base64Decode(stanza.args[3]), pinFlag(pin[0]))
            val share = stanza.args[1]
            val type = if (share.length == X25519_SHARE_CHARS) "X25519" else "mlkem768x25519"
            PluginStanza(challenge, Stanza(type, listOf(share), stanza.body))
        } catch (e: Exception) {
            null
        }
    }

    /** The credential-and-salt of every readable `fido2-hmac` stanza in [stanzas], each once, in header order. */
    fun challenges(stanzas: List<Stanza>): List<Challenge> = stanzas.mapNotNull { parseStanza(it)?.challenge }.distinct()

    /** True when [stanzas] has a native stanza a fido2-hmac key with a separate identity could be behind. */
    fun hasNativeStanza(stanzas: List<Stanza>): Boolean = stanzas.any { it.type == "X25519" || it.type == "mlkem768x25519" }

    /** The native public key for [secret] (the hmac-secret output): post-quantum (1216 bytes) or X25519 (32). */
    fun publicKey(secret: ByteArray, postQuantum: Boolean): ByteArray =
        if (postQuantum) HybridIdentity(secret).publicKey else X25519Identity(secret).publicKey

    /** [publicKey] as the native recipient it is, by its length. */
    fun nativeRecipient(publicKey: ByteArray): AgeRecipient = when (publicKey.size) {
        X25519_KEY_SIZE -> X25519Recipient(publicKey)
        HYBRID_KEY_SIZE -> HybridRecipient(publicKey)
        else -> throw FormatException(FormatException.Reason.MALFORMED, "not an X25519 or post-quantum public key")
    }

    fun nativeRecipientString(publicKey: ByteArray): String = when (publicKey.size) {
        X25519_KEY_SIZE -> X25519Recipient(publicKey).toBech32()
        HYBRID_KEY_SIZE -> HybridRecipient(publicKey).toBech32()
        else -> throw FormatException(FormatException.Reason.MALFORMED, "not an X25519 or post-quantum public key")
    }
}

/**
 * An `age1fido2-hmac1...` recipient: a native public key with the credential id and salt of
 * the security key behind it. Encrypting needs no key present; it wraps to the native key and
 * writes a `fido2-hmac` stanza that carries what decrypting will need.
 */
class Fido2HmacRecipient(val publicKey: ByteArray, val challenge: Fido2Hmac.Challenge) : LabeledAgeRecipient {
    private val native: AgeRecipient = Fido2Hmac.nativeRecipient(publicKey)

    val postQuantum: Boolean get() = native is HybridRecipient

    constructor(bech32: String) : this(parse(bech32))
    private constructor(parsed: Pair<ByteArray, Fido2Hmac.Challenge>) : this(parsed.first, parsed.second)

    /** A post-quantum one shares a file only with other post-quantum recipients, as its native key does. */
    override fun labels(): Set<String> = (native as? LabeledAgeRecipient)?.labels() ?: emptySet()

    override fun wrap(fileKey: ByteArray): Stanza {
        val inner = native.wrap(fileKey)
        return Stanza(
            Fido2Hmac.PLUGIN_NAME,
            listOf(
                Stanza.base64NoPad(byteArrayOf(0, 2)),
                inner.args[0],
                Stanza.base64NoPad(byteArrayOf(if (challenge.requirePin) 1 else 0)),
                Stanza.base64NoPad(challenge.salt),
                Stanza.base64NoPad(challenge.credentialId),
            ),
            inner.body,
        )
    }

    /** The payload of the recipient string. */
    fun toBytes(): ByteArray =
        byteArrayOf(0, if (postQuantum) 3 else 2) + publicKey + byteArrayOf(if (challenge.requirePin) 1 else 0) +
            challenge.salt + challenge.credentialId

    fun toBech32(): String = Bech32.encode(Fido2Hmac.RECIPIENT_HRP, toBytes())

    override fun equals(other: Any?): Boolean = other is Fido2HmacRecipient && other.toBytes().contentEquals(toBytes())
    override fun hashCode(): Int = toBytes().contentHashCode()

    companion object {
        fun fromBytes(data: ByteArray): Fido2HmacRecipient {
            val malformed = { Fido2Hmac.FormatException(Fido2Hmac.FormatException.Reason.MALFORMED, "recipient is too short") }
            if (data.size < 2) throw malformed()
            val keySize = when (((data[0].toInt() and 0xff) shl 8) or (data[1].toInt() and 0xff)) {
                2 -> 32
                3 -> 1216
                1 -> throw Fido2Hmac.FormatException(Fido2Hmac.FormatException.Reason.LEGACY_VERSION, "version 1 recipient")
                else -> throw Fido2Hmac.FormatException(Fido2Hmac.FormatException.Reason.UNSUPPORTED_VERSION, "recipient version")
            }
            val rest = 2 + keySize
            if (data.size < rest + 1 + Fido2Hmac.SALT_SIZE + 1) throw malformed()
            val pin = when (data[rest].toInt()) {
                0 -> false
                1 -> true
                else -> throw malformed()
            }
            val challenge = Fido2Hmac.Challenge(
                data.copyOfRange(rest + 1 + Fido2Hmac.SALT_SIZE, data.size),
                data.copyOfRange(rest + 1, rest + 1 + Fido2Hmac.SALT_SIZE),
                pin,
            )
            return try {
                Fido2HmacRecipient(data.copyOfRange(2, rest), challenge)
            } catch (e: Fido2Hmac.FormatException) {
                throw e
            } catch (e: Exception) {
                throw malformed()
            }
        }

        private fun parse(s: String): Pair<ByteArray, Fido2Hmac.Challenge> {
            val (hrp, data) = try {
                Bech32.decode(s.trim())
            } catch (e: Exception) {
                throw Fido2Hmac.FormatException(Fido2Hmac.FormatException.Reason.MALFORMED, "not Bech32")
            }
            if (hrp != Fido2Hmac.RECIPIENT_HRP) {
                throw Fido2Hmac.FormatException(Fido2Hmac.FormatException.Reason.MALFORMED, "not a fido2-hmac recipient")
            }
            val r = fromBytes(data)
            return r.publicKey to r.challenge
        }
    }
}

/** Asks a security key for the hmac-secret output of one challenge. One call is one tap (and the PIN first, when the challenge wants it). */
fun interface Fido2HmacKey {
    fun secret(challenge: Fido2Hmac.Challenge): ByteArray
}

/**
 * A key whose secret has already been read from the security key: an ordinary identity for the
 * rest of one decrypt. It opens the `fido2-hmac` stanzas written for [challenge], and the
 * file's `X25519` and `mlkem768x25519` stanzas, which is how a file made for a separate
 * identity looks. Trying it on someone else's native stanza costs nothing and finds nothing.
 *
 * [secret] is the long-term age key. Hold this only as long as the decrypt takes, then [close].
 */
class Fido2HmacUnlocked(val challenge: Fido2Hmac.Challenge, secret: ByteArray) : AgeIdentity {
    private val secret: ByteArray = secret.copyOf()

    init {
        require(secret.size == 32) { "hmac-secret output must be 32 bytes" }
    }

    override fun unwrap(stanza: Stanza): ByteArray? {
        val native = when (stanza.type) {
            "X25519", "mlkem768x25519" -> stanza
            else -> Fido2Hmac.parseStanza(stanza)?.takeIf { it.challenge == challenge }?.native ?: return null
        }
        return try {
            if (native.type == "X25519") X25519Identity(secret.copyOf()).unwrap(native) else HybridIdentity(secret.copyOf()).unwrap(native)
        } catch (e: Exception) {
            null
        }
    }

    /** The native public key this secret gives. */
    fun publicKey(postQuantum: Boolean): ByteArray = Fido2Hmac.publicKey(secret.copyOf(), postQuantum)

    fun close() = secret.fill(0)
}

/**
 * The decrypting side while the secret is still on the security key. It answers for the
 * `fido2-hmac` stanzas that name its credential and salt, and asks [key] (a tap) only when
 * one is really being opened. With [own] null it answers for any `fido2-hmac` stanza, which
 * is the plugin's "no identity" mode.
 *
 * It never touches a native stanza: those don't say who they are for, so opening one means
 * a tap on a file that may be someone else's. That is [Fido2HmacUnlocked]'s job, after the
 * user has asked for it.
 *
 * Each distinct challenge is asked of the key once and the answer kept for the life of this
 * object, which is one decrypt. [close] wipes what was kept.
 */
class Fido2HmacIdentity(val own: Fido2Hmac.Challenge?, private val key: Fido2HmacKey) : HardwareIdentity {
    private val unlocked = HashMap<Fido2Hmac.Challenge, Fido2HmacUnlocked>()

    /** Costs a tap: tried after on-device hardware keys (5.1.0, M-4). */
    override val isExternalDevice: Boolean get() = true

    override fun matches(stanza: Stanza): Boolean {
        val plugin = Fido2Hmac.parseStanza(stanza) ?: return false
        return own == null || plugin.challenge == own
    }

    override fun unwrap(stanza: Stanza): ByteArray? {
        if (!matches(stanza)) return null
        val challenge = Fido2Hmac.parseStanza(stanza)?.challenge ?: return null
        val opened = synchronized(unlocked) { unlocked[challenge] } ?: run {
            val secret = key.secret(challenge)
            try {
                Fido2HmacUnlocked(challenge, secret).also { synchronized(unlocked) { unlocked[challenge] = it } }
            } finally {
                secret.fill(0)
            }
        }
        return opened.unwrap(stanza)
    }

    /** Wipe the secrets this decrypt read from the key. */
    fun close() {
        synchronized(unlocked) {
            unlocked.values.forEach { it.close() }
            unlocked.clear()
        }
    }
}
