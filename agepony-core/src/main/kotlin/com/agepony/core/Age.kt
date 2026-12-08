package com.agepony.core

import com.agepony.core.naming.NameStanza
import com.agepony.core.recipients.AgeIdentity
import com.agepony.core.recipients.AgeRecipient
import com.agepony.core.recipients.LabeledAgeRecipient
import com.agepony.core.recipients.HardwareIdentity
import com.agepony.core.recipients.ScryptIdentity
import com.agepony.core.recipients.ScryptRecipient
import com.agepony.core.signing.SignatureStanza
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.security.SecureRandom

/**
 * Top-level age encryption and decryption.
 *
 * `encrypt` produces binary age-encryption.org/v1 output. Use `Armor.encode` separately
 * if you want ASCII armor.
 *
 * `encryptStream` / `decryptStream` are the bounded-memory equivalents for large files: the
 * (small) header is buffered, while the payload is streamed one 64 KiB chunk at a time. Output
 * is byte-identical to the whole-buffer methods for the same inputs.
 */
object Age {
    private const val FILE_KEY_SIZE = 16

    /**
     * Most stanzas addressed to one hardware key that a decrypt will try (5.1.0, L-7). A valid
     * file has one per recipient; more than this is a crafted header. Same value as iOS.
     */
    const val MAX_STANZAS_PER_HARDWARE_IDENTITY = 4

    // Marker that begins the header MAC line: newline, three dashes, space.
    private val MAC_MARKER = "\n--- ".toByteArray(Charsets.US_ASCII)

    class NoMatchingIdentityException : Exception(
        "no identity could decrypt any stanza in the header"
    )

    /** Recipients with different labels (quantum-safe and classic) in one file. An IllegalArgumentException as before. */
    class MismatchedRecipientLabelsException : IllegalArgumentException(
        "recipients disagree on labels: all recipients must share the same labels " +
            "(e.g. a post-quantum recipient cannot be combined with a non-post-quantum one)"
    )

    /**
     * Encrypt `plaintext` to one or more recipients. Returns binary ciphertext.
     *
     * Note: per the age spec, a scrypt recipient must be the only recipient in the file.
     * This method enforces that constraint by checking the stanza types after wrapping.
     *
     * [extraStanzas] go after the recipient stanzas (an `agepony.com/sig v1` stanza, say).
     */
    fun encrypt(
        plaintext: ByteArray,
        to: List<AgeRecipient>,
        extraStanzas: (fileKey: ByteArray) -> List<Stanza> = { emptyList() },
    ): ByteArray = encrypt(plaintext, to, hidingName = null, extraStanzas = extraStanzas)

    /**
     * [encrypt], also sealing [hidingName] in an `agepony.com/name` stanza (5.2.0) after the
     * recipient stanzas and before any [extraStanzas]; null writes no name stanza. Not allowed
     * with a passphrase recipient ([NameStanza.PassphraseRecipientException]): use
     * [com.agepony.core.archive.NamedBundle]. A separate overload so existing calls that pass
     * [extraStanzas] positionally or as a trailing lambda keep resolving to the one above.
     */
    fun encrypt(
        plaintext: ByteArray,
        to: List<AgeRecipient>,
        hidingName: String?,
        extraStanzas: (fileKey: ByteArray) -> List<Stanza> = { emptyList() },
    ): ByteArray {
        require(to.isNotEmpty()) { "must have at least one recipient" }
        enforceRecipientLabels(to)
        if (hidingName != null) refuseNameWithPassphrase(to)
        val fileKey = ByteArray(FILE_KEY_SIZE).also { SecureRandom().nextBytes(it) }
        val stanzas = to.map { it.wrap(fileKey) } + nameStanzas(hidingName, fileKey) + extraStanzas(fileKey)

        val scryptCount = stanzas.count { it.type == "scrypt" }
        if (scryptCount > 0 && stanzas.size > 1) {
            throw IllegalArgumentException(
                "scrypt recipient must be the only recipient (age spec)"
            )
        }

        val header = AgeHeader.serialize(stanzas, fileKey)
        val payload = AgePayload.encrypt(fileKey, plaintext)
        return header + payload
    }

    /**
     * Decrypt `ciphertext` with one or more identities. Tries each identity against each
     * stanza in turn; the first successful unwrap unlocks the file. Throws
     * `NoMatchingIdentityException` if no identity matched any stanza.
     */
    /**
     * Plaintext plus the armored SSHSIG recovered from an `agepony.com/sig` stanza, when the file
     * carried one and it opened under the file key. [signatureArmored] is null for a file with no
     * signature stanza.
     */
    class DecryptedWithSignature(
        val plaintext: ByteArray,
        val signatureArmored: String?,
        /** The sig stanza as a three-way result with its version (audit L-8, L-9). */
        val signature: SignatureStanza.Opening = SignatureStanza.Opening.Absent,
        /** The file's `agepony.com/name` stanza (5.2.0), read three ways. */
        val name: NameStanza.Opening = NameStanza.Opening.Absent,
    )

    /** The AgePony stanzas a decrypt read from the header, once the MAC checked out. */
    class HeaderExtras(
        val signature: SignatureStanza.Opening,
        val name: NameStanza.Opening,
    ) {
        internal companion object {
            fun read(fileKey: ByteArray, stanzas: List<Stanza>): HeaderExtras =
                HeaderExtras(
                    SignatureStanza.openHeader(fileKey, stanzas),
                    NameStanza.openHeader(fileKey, stanzas),
                )
        }
    }

    fun decrypt(ciphertext: ByteArray, identities: List<AgeIdentity>): ByteArray =
        decryptAndRecoverSignature(ciphertext, identities).plaintext

    /**
     * Like [decrypt], but also recovers the AgePony signature stanza if one is present. An
     * unrecognized stanza is otherwise ignored, exactly as plain age ignores it, so this returns
     * the same bare plaintext either way.
     */
    fun decryptAndRecoverSignature(
        ciphertext: ByteArray,
        identities: List<AgeIdentity>,
    ): DecryptedWithSignature {
        require(identities.isNotEmpty()) { "must have at least one identity" }
        val parsed = AgeHeader.parse(ciphertext)
        requireScryptAlone(parsed.stanzas, identities)

        val fileKey = unwrapFileKey(parsed.stanzas, identities)

        AgeHeader.verifyMAC(parsed.macInputBytes, parsed.mac, fileKey)
        val payloadBytes = ciphertext.copyOfRange(parsed.payloadStart, ciphertext.size)
        val plaintext = AgePayload.decrypt(fileKey, payloadBytes)
        val opening = SignatureStanza.openHeader(fileKey, parsed.stanzas)
        val signature = (opening as? SignatureStanza.Opening.Opened)?.signatureArmored
        return DecryptedWithSignature(plaintext, signature, opening, NameStanza.openHeader(fileKey, parsed.stanzas))
    }

    /**
     * Streaming encrypt: read plaintext from `plaintext`, write binary age ciphertext to `out`
     * in bounded memory. Equivalent to [encrypt] but for large inputs. Does not close streams.
     * [hidingName] is as for [encrypt].
     */
    fun encryptStream(plaintext: InputStream, to: List<AgeRecipient>, out: OutputStream, hidingName: String? = null) {
        require(to.isNotEmpty()) { "must have at least one recipient" }
        enforceRecipientLabels(to)
        if (hidingName != null) refuseNameWithPassphrase(to)
        val fileKey = ByteArray(FILE_KEY_SIZE).also { SecureRandom().nextBytes(it) }
        val stanzas = to.map { it.wrap(fileKey) } + nameStanzas(hidingName, fileKey)

        val scryptCount = stanzas.count { it.type == "scrypt" }
        if (scryptCount > 0 && stanzas.size > 1) {
            throw IllegalArgumentException(
                "scrypt recipient must be the only recipient (age spec)"
            )
        }

        val header = AgeHeader.serialize(stanzas, fileKey)
        out.write(header)
        AgePayload.encryptStream(fileKey, plaintext, out)
    }

    /**
     * Streaming decrypt: read binary age ciphertext from `ciphertext`, write plaintext to `out`
     * in bounded memory. The (small) header is buffered and parsed; the payload is then streamed
     * chunk by chunk. Throws `NoMatchingIdentityException` if no identity matched any stanza, or a
     * header/payload exception on malformed or tampered input. Does not close streams.
     */
    fun decryptStream(ciphertext: InputStream, identities: List<AgeIdentity>, out: OutputStream) {
        decryptStreamReadingHeader(ciphertext, identities, out)
    }

    /**
     * [decryptStream], also returning the file's signature and name stanzas (5.2.0), read once
     * the header MAC has checked out and the payload has been written.
     */
    fun decryptStreamReadingHeader(
        ciphertext: InputStream,
        identities: List<AgeIdentity>,
        out: OutputStream,
    ): HeaderExtras {
        require(identities.isNotEmpty()) { "must have at least one identity" }

        val headerBytes = readHeaderBytes(ciphertext)
        val parsed = AgeHeader.parse(headerBytes)
        requireScryptAlone(parsed.stanzas, identities)

        val fileKey = unwrapFileKey(parsed.stanzas, identities)

        AgeHeader.verifyMAC(parsed.macInputBytes, parsed.mac, fileKey)
        // `ciphertext` is now positioned exactly at the first payload byte.
        AgePayload.decryptStream(fileKey, ciphertext, out)
        return HeaderExtras.read(fileKey, parsed.stanzas)
    }

    /** What [peekStream] learned without decrypting the whole file. */
    class Peek(
        val extras: HeaderExtras,
        /** The first plaintext bytes, at most the `prefixBytes` asked for. */
        val prefix: ByteArray,
    )

    /**
     * Open [ciphertext] and decrypt only its first payload chunk (5.2.0, Hide file name): the
     * header's signature and name stanzas plus up to [prefixBytes] of plaintext, so a caller can
     * learn a hidden name before asking where to save. Null when no identity opens the file.
     * The header MAC and the chunk are checked as in a full decrypt.
     *
     * Hardware identities are left out: a peek must never cost a tap or a PIN that the real
     * decrypt will ask for again. The exception (5.3.0) is one that says it [opens silently]
     * [HardwareIdentity.opensSilently]: a key in the phone's own hardware with no per-use unlock.
     */
    fun peekStream(ciphertext: InputStream, identities: List<AgeIdentity>, prefixBytes: Int): Peek? {
        val software = identities.filter { it !is HardwareIdentity || it.opensSilently }
        if (software.isEmpty()) return null
        val headerBytes = readHeaderBytes(ciphertext)
        val parsed = AgeHeader.parse(headerBytes)
        requireScryptAlone(parsed.stanzas, software)
        val fileKey = try {
            unwrapFileKey(parsed.stanzas, software)
        } catch (_: NoMatchingIdentityException) {
            return null
        }
        AgeHeader.verifyMAC(parsed.macInputBytes, parsed.mac, fileKey)
        val prefix = AgePayload.decryptFirstChunk(fileKey, ciphertext, prefixBytes)
        return Peek(HeaderExtras.read(fileKey, parsed.stanzas), prefix)
    }

    /**
     * Parse just the header of [ciphertext] and hand back its stanzas, leaving the stream
     * positioned at the first payload byte. Lets a reader show what a file is encrypted to
     * without decrypting it, and without holding more than the (bounded) header.
     */
    fun parseHeaderStream(ciphertext: InputStream): AgeHeader.ParsedHeader =
        AgeHeader.parse(readHeaderBytes(ciphertext))

    /**
     * True if any of [identities] can unwrap this file's header. Reads the header and stops
     * there, leaving `ciphertext` positioned at the first payload byte, so a caller can find out
     * which key a file needs without decrypting it. Throws the usual header exceptions for input
     * that is not age at all, including a header that mixes scrypt with other stanzas when a
     * passphrase identity is offered, which no decrypt would accept (audit L-2).
     */
    fun canDecryptStream(ciphertext: InputStream, identities: List<AgeIdentity>): Boolean {
        if (identities.isEmpty()) return false
        val parsed = AgeHeader.parse(readHeaderBytes(ciphertext))
        requireScryptAlone(parsed.stanzas, identities)
        for (stanza in parsed.stanzas) {
            for (id in identities) {
                // A hardware identity answers from its key tag, so probing a file never makes a
                // hardware key (or its user prompt) do an ECDH just to find out.
                val opens = if (id is HardwareIdentity) id.matches(stanza) else id.unwrap(stanza) != null
                if (opens) return true
            }
        }
        return false
    }

    // --- Internals ---

    /** A name stanza can't go in a passphrase file, where scrypt stands alone (5.2.0). */
    private fun refuseNameWithPassphrase(to: List<AgeRecipient>) {
        if (to.any { it is ScryptRecipient }) throw NameStanza.PassphraseRecipientException()
    }

    /** The name stanza for [hidingName], or nothing. */
    private fun nameStanzas(hidingName: String?, fileKey: ByteArray): List<Stanza> =
        if (hidingName == null) emptyList() else listOf(NameStanza.build(fileKey, hidingName))

    /**
     * Go age: "an scrypt recipient must be the only one". Checked before any identity runs, so a
     * header that pairs a cheap stanza with a second scrypt stanza at a huge work factor never
     * reaches the KDF (audit L-2). The app's memory guard only reads the first scrypt stanza,
     * which is safe once this holds.
     *
     * Exactly as in Go, where the check lives in `ScryptIdentity.Unwrap`, it applies when a
     * passphrase identity is being tried: only that identity would run scrypt. Decrypting a
     * mixed file with, say, an X25519 key does no KDF work and Go age opens it, so this does too.
     */
    private fun requireScryptAlone(stanzas: List<Stanza>, identities: List<AgeIdentity>) {
        if (stanzas.size > 1 && stanzas.any { it.type == "scrypt" } && identities.any { it is ScryptIdentity }) {
            throw AgeHeader.HeaderException(
                "an scrypt recipient must be the only one in the file",
                AgeHeader.HeaderException.Reason.SCRYPT_NOT_ALONE,
            )
        }
    }

    /**
     * A recovered file key must be exactly 16 bytes. The per-type body length checks catch this
     * earlier for the built-in recipients; this backstop covers ssh-rsa (whose OAEP body is the
     * modulus size) and any hardware or plugin identity (audit L-5).
     */
    private fun checkFileKey(key: ByteArray): ByteArray {
        if (key.size != FILE_KEY_SIZE) {
            throw AgeHeader.HeaderException("unwrapped file key is ${key.size} bytes, expected $FILE_KEY_SIZE")
        }
        return key
    }

    /**
     * Find the file key. Software identities go first across every stanza, so a file that also
     * has a software recipient never waits on (or fails because of) a hardware key. Hardware
     * identities go last, and an error from one (a cancelled prompt, a key the OS invalidated) is
     * held back while the rest are tried; it only surfaces if nothing else opened the file.
     *
     * Keys in the phone's own hardware are tried before external ones (a YubiKey), so a working
     * Keystore key never asks for a tap and a dead one doesn't hide it (5.1.0, M-4). Each hardware
     * identity is bounded (5.1.0, L-7): once it throws it is not asked again for this file, and
     * it is asked to open at most [MAX_STANZAS_PER_HARDWARE_IDENTITY] of the stanzas addressed
     * to it. Mirrors iOS `Age.unwrapFileKey`.
     */
    internal fun unwrapFileKey(stanzas: List<Stanza>, identities: List<AgeIdentity>): ByteArray {
        val (hardwareIds, software) = identities.partition { it is HardwareIdentity }
        for (stanza in stanzas) {
            for (id in software) id.unwrap(stanza)?.let { return checkFileKey(it) }
        }
        val hardware = hardwareIds.map { it as HardwareIdentity }
        val onDevice = hardware.filter { !it.isExternalDevice }
        val external = hardware.filter { it.isExternalDevice }
        var firstError: Exception? = null
        for (group in listOf(onDevice, external)) {
            val tries = IntArray(group.size)
            val failed = BooleanArray(group.size)
            for (stanza in stanzas) {
                for ((i, id) in group.withIndex()) {
                    if (failed[i] || !id.matches(stanza)) continue
                    // A matching tag can be made from the public key, so a crafted header can
                    // address any number of stanzas to one key (5.1.0, L-7).
                    if (tries[i] >= MAX_STANZAS_PER_HARDWARE_IDENTITY) continue
                    tries[i]++
                    val key = try {
                        id.unwrap(stanza)
                    } catch (e: Exception) {
                        // A cancelled prompt or a lost key: don't ask it again for this file (5.1.0, L-7).
                        if (firstError == null) firstError = e
                        failed[i] = true
                        null
                    }
                    if (key != null) return checkFileKey(key)
                }
            }
        }
        throw firstError ?: NoMatchingIdentityException()
    }

    /**
     * Enforce age's recipient-labels rule: every recipient must agree on the exact same set
     * of labels. Recipients that don't implement [LabeledAgeRecipient] have an empty label set.
     * This blocks mixing a post-quantum recipient (label "postquantum") with a classical one
     * that would defeat its quantum resistance.
     */
    private fun enforceRecipientLabels(to: List<AgeRecipient>) {
        val first = labelsOf(to.first())
        for (r in to) {
            if (labelsOf(r) != first) {
                throw MismatchedRecipientLabelsException()
            }
        }
    }

    private fun labelsOf(r: AgeRecipient): Set<String> =
        (r as? LabeledAgeRecipient)?.labels() ?: emptySet()

    /**
     * Read exactly the header bytes from `input`: everything up to and including the newline that
     * terminates the MAC line, leaving the stream positioned at the first payload byte. The header
     * is small and bounded, so buffering it fully is fine; only the payload must stream.
     *
     * The MAC line is the first line beginning with the marker "\n--- "; it ends at the next
     * newline. Base64 stanza bodies contain no dashes, so the marker is unambiguous.
     *
     * At most [AgeHeader.MAX_HEADER_SIZE] bytes are read (audit L-3): a stream with no MAC line
     * throws [AgeHeader.HeaderException] instead of being buffered without limit. Never reading
     * past the cap also keeps a caller's `mark(1 MiB)` valid.
     */
    private fun readHeaderBytes(input: InputStream): ByteArray {
        val buf = ByteArrayOutputStream()
        val window = ByteArray(MAC_MARKER.size)
        var windowLen = 0
        var sawMacMarker = false

        while (true) {
            val b = input.read()
            if (b < 0) throw AgeHeader.HeaderException("unexpected EOF while reading header", AgeHeader.HeaderException.Reason.TRUNCATED)
            buf.write(b)

            if (sawMacMarker && b == '\n'.code) return buf.toByteArray()
            if (buf.size() >= AgeHeader.MAX_HEADER_SIZE) {
                throw AgeHeader.HeaderException("header exceeds ${AgeHeader.MAX_HEADER_SIZE} bytes", AgeHeader.HeaderException.Reason.TOO_LARGE)
            }
            if (sawMacMarker) continue

            // Maintain a sliding window of the last MAC_MARKER.size bytes.
            if (windowLen < window.size) {
                window[windowLen++] = b.toByte()
            } else {
                for (i in 0 until window.size - 1) window[i] = window[i + 1]
                window[window.size - 1] = b.toByte()
            }
            if (windowLen == window.size && window.contentEquals(MAC_MARKER)) {
                sawMacMarker = true
            }
        }
    }
}
