package com.agepony.app.vault

import com.agepony.core.Age
import com.agepony.core.AgeHeader
import com.agepony.core.Armor
import com.agepony.core.crypto.Scrypt
import com.agepony.core.recipients.AgeIdentity
import com.agepony.core.recipients.AgeRecipient
import com.agepony.core.recipients.ScryptIdentity
import com.agepony.core.recipients.ScryptRecipient
import com.agepony.core.Stanza
import com.agepony.core.archive.NamedBundle
import com.agepony.core.archive.SignedBundle
import com.agepony.core.signing.SignatureStanza
import com.agepony.core.signing.SignedEncryption
import java.io.InputStream
import java.io.OutputStream
import java.io.PushbackInputStream

//
// High-level wrap/unwrap used by the Files flows. Two shapes:
//
//   - ByteArray in/out, for small payloads (notes, pasted text, the share sheet).
//   - Stream in/out, for files: the Compose layer hands over a SAF input stream and a SAF
//     output stream and nothing larger than a 64 KiB chunk is ever held. This is what keeps
//     a 1 GB file from needing 1 GB of heap.
//
// The Compose layer owns the SAF (Storage Access Framework) plumbing either way. Android
// counterpart of iOS's FileEncryptor.
//
// Passphrase mode maps to a single scrypt recipient (work factor 2^18), which the age spec
// requires to be the only recipient — enforced here and again in Age.encrypt.
//

/**
 * An encrypt or decrypt step failed. [reason] says which; [cause] is the core error the message
 * mapper reads (5.1.0, UI plan U5). The message is internal and never shown.
 */
class FileEncryptorException(
    val reason: FileEncryptorException.Reason,
    cause: Throwable? = null,
) : Exception(reason.name, cause) {
    enum class Reason { NO_RECIPIENTS, PASSPHRASE_WITH_RECIPIENTS, ENCRYPT_FAILED, DECRYPT_FAILED, ARMOR_UNREADABLE }
}

/** The file is valid age, but no identity in the vault can unwrap it (try a passphrase). */
class NoMatchingVaultIdentityException : Exception("No matching identity in your vault for this file.")

/** Passphrase decrypt failed: wrong passphrase, or the file isn't passphrase-encrypted. */
class WrongPassphraseException : Exception("Wrong passphrase, or this file isn't passphrase-encrypted.")

/**
 * scrypt would need more memory than this device has free. Raised before any work starts, so the
 * user gets an accurate explanation instead of an OutOfMemoryError halfway through a file.
 *
 * The memory is the app's own working memory (its Java heap), not the phone's RAM or storage.
 * [heapLimit] is the most that heap can ever hold, so [exceedsHeapLimit] tells a file this phone
 * can never open from one that didn't fit at this moment (5.4.0).
 */
class ScryptMemoryException(
    val workFactor: Int,
    val needed: Long,
    val available: Long,
    val whileDecrypting: Boolean = false,
    val heapLimit: Long = Runtime.getRuntime().maxMemory(),
) : Exception(scryptMemoryMessage(needed, available, workFactor, whileDecrypting)) {
    /** True when scrypt at this work factor can't fit in the app's memory even when it is empty. */
    val exceedsHeapLimit: Boolean get() = FileEncryptor.scryptExceedsLimit(workFactor, heapLimit)
}

private fun scryptMemoryMessage(needed: Long, available: Long, workFactor: Int, whileDecrypting: Boolean): String {
    val needMb = needed shr 20
    val freeMb = available shr 20
    return if (whileDecrypting) {
        "Opening this file needs about " + needMb + " MB of working memory to derive its passphrase " +
            "key, and the app has only about " + freeMb + " MB free. The work factor was set when the file " +
            "was made (some tools raise it on fast machines), so if you control the original, " +
            "re-encrypt it at a lower work factor."
    } else {
        "Deriving a key at work factor 2^" + workFactor + " needs about " + needMb +
            " MB of working memory, and the app has only about " + freeMb + " MB free. Lower the " +
            "passphrase work factor in Settings, or encrypt to a recipient key instead."
    }
}

object FileEncryptor {

    /** age's default scrypt work factor, and what the age CLI uses. N = 2^18, so 256 MiB. */
    const val DEFAULT_SCRYPT_WORK_FACTOR = 18

    /** 2^16 costs 64 MiB, which fits on modest devices. */
    const val MIN_SCRYPT_WORK_FACTOR = 16

    /** 2^20 costs 1 GiB. Above this nothing on a phone can open the file, including this app. */
    const val MAX_SCRYPT_WORK_FACTOR = 20

    /** Room left for everything else while scrypt holds its block. */
    private const val SCRYPT_HEADROOM = 32L * 1024 * 1024

    /**
     * What scrypt will allocate, in one block, at [workFactor]. Independent of file size. A
     * factor past 30 is more than any device holds, and `1 shl 40` on an Int wraps round to a
     * small number, which would wave the file through; so those report a size nothing fits
     * (half of Long.MAX_VALUE, leaving room to add headroom without overflowing).
     */
    fun scryptMemoryBytes(workFactor: Int): Long =
        if (workFactor !in 0..30) Long.MAX_VALUE / 2 else Scrypt.memoryBytes(1 shl workFactor, 8)

    /** Free heap right now, as the JVM sees it. */
    fun freeHeapBytes(): Long {
        val runtime = Runtime.getRuntime()
        return runtime.maxMemory() - (runtime.totalMemory() - runtime.freeMemory())
    }

    /**
     * Whether scrypt at [workFactor] should fit in what is left, with headroom to spare.
     *
     * 5.4.0: a first "no" is checked again after collecting garbage. Free heap as the runtime
     * reports it still counts blocks nothing uses any more, and the usual one is scrypt's own
     * 256 MiB block from a moment ago (checking which key opens a file derives the key once, and
     * the decrypt derives it again), so a file that fits was being refused by a few MB. The
     * runtime would collect before failing an allocation; this check has to do the same.
     */
    fun scryptFitsInMemory(workFactor: Int): Boolean =
        scryptFitsAfterCollecting(workFactor, ::freeHeapBytes, ::collectGarbage)

    /** Pure form of the retry in [scryptFitsInMemory]: [collect] runs only after a first "no". */
    internal fun scryptFitsAfterCollecting(workFactor: Int, freeBytes: () -> Long, collect: () -> Unit): Boolean {
        if (scryptFitsIn(workFactor, freeBytes())) return true
        repeat(COLLECT_ATTEMPTS) {
            collect()
            if (scryptFitsIn(workFactor, freeBytes())) return true
        }
        return false
    }

    private const val COLLECT_ATTEMPTS = 2

    private fun collectGarbage() {
        // Runtime.gc() and not System.gc(): Android may skip the second.
        Runtime.getRuntime().gc()
        System.runFinalization()
    }

    /** Whether scrypt at [workFactor] can't fit in a heap of [heapLimit] bytes even when empty. */
    fun scryptExceedsLimit(workFactor: Int, heapLimit: Long): Boolean =
        !scryptFitsIn(workFactor, heapLimit)

    /** Pure form of [scryptFitsInMemory], taking the free-byte figure so it can be tested. */
    fun scryptFitsIn(workFactor: Int, freeBytes: Long): Boolean =
        scryptMemoryBytes(workFactor) + SCRYPT_HEADROOM <= freeBytes

    /** Room to read a header while deciding whether a passphrase decrypt can fit. */
    private const val HEADER_PEEK_LIMIT = 1024 * 1024

    /**
     * The scrypt work factor a passphrase-encrypted file will demand on decrypt, read from the
     * header without deriving anything, or null if the header carries no scrypt stanza. With more
     * than one scrypt stanza (not valid age, but the guard runs before the parser's checks can
     * matter) this is the largest, so a cheap first stanza can't hide an expensive later one.
     */
    fun scryptWorkFactorOf(binaryHeader: ByteArray): Int? {
        val header = try { AgeHeader.parse(binaryHeader) } catch (_: Exception) { return null }
        return maxScryptWorkFactor(header.stanzas)
    }

    /** Largest work factor over every scrypt stanza in [stanzas], or null if there is none. */
    internal fun maxScryptWorkFactor(stanzas: List<Stanza>): Int? =
        stanzas.filter { it.type == "scrypt" }
            .mapNotNull { it.args.getOrNull(1)?.toIntOrNull() }
            .maxOrNull()

    /**
     * Refuse a passphrase decrypt before any scrypt work starts when the file's work factor needs
     * more memory than the device has free. The work factor is the encryptor's choice, baked into
     * the file (rage auto-tunes it up on fast desktops), so a file made elsewhere can legitimately
     * ask for more than a phone can give. Throwing here, rather than letting scrypt attempt the
     * allocation and take the process down with it, is the whole point.
     */
    fun ensurePassphraseFileFits(binaryHeader: ByteArray) {
        val factor = scryptWorkFactorOf(binaryHeader) ?: return
        if (!scryptFitsInMemory(factor)) {
            throw ScryptMemoryException(
                factor, scryptMemoryBytes(factor), freeHeapBytes(), whileDecrypting = true,
            )
        }
    }

    /**
     * Streaming counterpart: peek the header of [binary] (already de-armored age), apply the same
     * guard, and hand back a stream still positioned at the start for the real decrypt. Only the
     * small header is read, so the payload is never buffered.
     */
    fun guardedPassphraseSource(binary: InputStream): InputStream {
        val buffered = java.io.BufferedInputStream(binary)
        buffered.mark(HEADER_PEEK_LIMIT)
        val factor = try {
            maxScryptWorkFactor(Age.parseHeaderStream(buffered).stanzas)
        } catch (_: Exception) {
            null
        }
        buffered.reset()
        if (factor != null && !scryptFitsInMemory(factor)) {
            throw ScryptMemoryException(
                factor, scryptMemoryBytes(factor), freeHeapBytes(), whileDecrypting = true,
            )
        }
        return buffered
    }

    /**
     * Encrypt [plaintext] to [recipients] (or, when [passphrase] is non-empty,
     * to a passphrase). Returns binary age bytes, or ASCII-armored text bytes
     * when [armor] is true.
     *
     * [hidingName] (5.2.0, Hide file name) seals that name in an `agepony.com/name` stanza.
     * Public-key recipients only: a passphrase file carries a hidden name in a NamedBundle.
     */
    fun encrypt(
        plaintext: ByteArray,
        recipients: List<AgeRecipient>,
        passphrase: String?,
        armor: Boolean,
        workFactor: Int = DEFAULT_SCRYPT_WORK_FACTOR,
        hidingName: String? = null,
    ): ByteArray {
        val to = recipientsFor(recipients, passphrase, workFactor)

        val ciphertext = try {
            Age.encrypt(plaintext, to, hidingName)
        } catch (e: Exception) {
            throw FileEncryptorException(FileEncryptorException.Reason.ENCRYPT_FAILED, e)
        }

        return if (armor) Armor.encode(ciphertext).toByteArray(Charsets.UTF_8) else ciphertext
    }

    /**
     * Streaming counterpart of [encrypt]: read plaintext from [plaintext] and write age (or
     * armored age) to [out], holding only one chunk at a time. Neither stream is closed.
     *
     * An [OutOfMemoryError] is deliberately not caught here. The passphrase path allocates
     * 128 * 2^workFactor * 8 bytes inside scrypt (256 MiB at the default work factor 18), which
     * has nothing to do with the file's size, so only the caller can say what actually failed.
     *
     * [hidingName] is as for [encrypt]: public-key recipients only. [encryptStreamHidingName]
     * picks the right carrier for either kind of recipient.
     */
    fun encryptStream(
        plaintext: InputStream,
        recipients: List<AgeRecipient>,
        passphrase: String?,
        armor: Boolean,
        out: OutputStream,
        workFactor: Int = DEFAULT_SCRYPT_WORK_FACTOR,
        hidingName: String? = null,
    ) {
        val to = recipientsFor(recipients, passphrase, workFactor)
        try {
            if (armor) {
                val sink = Armor.encodingSink(out)
                Age.encryptStream(plaintext, to, sink, hidingName)
                sink.finish()
            } else {
                Age.encryptStream(plaintext, to, out, hidingName)
            }
        } catch (e: Exception) {
            throw FileEncryptorException(FileEncryptorException.Reason.ENCRYPT_FAILED, e)
        }
    }

    /**
     * Encrypt with [name] sealed inside rather than in the outer name (5.2.0, Hide file name).
     * Public-key recipients get an `agepony.com/name` header stanza, so plain age still returns
     * the bare file. A passphrase file can't carry another stanza (scrypt stands alone), so the
     * file goes inside a NamedBundle instead, which `age -d | tar -x` unpacks under its name.
     *
     * [plaintextSize] must be the exact byte count of [plaintext] when a passphrase is used: the
     * wrapper's tar header carries it ahead of the bytes. The outer name is the caller's, since
     * it names the destination document. Neither stream is closed.
     */
    fun encryptStreamHidingName(
        plaintext: InputStream,
        plaintextSize: Long,
        name: String,
        recipients: List<AgeRecipient>,
        passphrase: String?,
        armor: Boolean,
        out: OutputStream,
        workFactor: Int = DEFAULT_SCRYPT_WORK_FACTOR,
    ) {
        if (passphrase.isNullOrEmpty()) {
            encryptStream(plaintext, recipients, passphrase, armor, out, workFactor, hidingName = name)
            return
        }
        val wrapped = try {
            NamedBundle.source(name, plaintextSize, plaintext)
        } catch (e: Exception) {
            throw FileEncryptorException(FileEncryptorException.Reason.ENCRYPT_FAILED, e)
        }
        encryptStream(wrapped, recipients, passphrase, armor, out, workFactor)
    }

    /** Suggested output name for an encrypt: `secrets.txt` -> `secrets.txt.age`. */
    fun encryptedName(inputName: String): String = "$inputName.age"

    /**
     * Encrypt [plaintext] to public-key [recipients] and attach [signatureArmored] (an armored
     * SSHSIG over the plaintext) as an encrypted agepony.com/sig header stanza. The result is a
     * real age file: plain age returns the bare plaintext, and only a recipient can read or check
     * the signature. Not for passphrase encryption, where the scrypt stanza must stand alone, so
     * that path keeps the SignedBundle wrapper.
     *
     * Writes the v1 stanza, kept for tests and compatibility. New files use [prepareSigned] and
     * [encryptSignedV2], whose signature also covers the recipients (audit L-8).
     */
    fun encryptSigned(
        plaintext: ByteArray,
        recipients: List<AgeRecipient>,
        signatureArmored: String,
        armor: Boolean,
    ): ByteArray {
        if (recipients.isEmpty()) throw FileEncryptorException(FileEncryptorException.Reason.NO_RECIPIENTS)
        val ciphertext = try {
            Age.encrypt(plaintext, recipients) { fileKey ->
                listOf(SignatureStanza.build(fileKey, signatureArmored))
            }
        } catch (e: Exception) {
            throw FileEncryptorException(FileEncryptorException.Reason.ENCRYPT_FAILED, e)
        }
        return if (armor) Armor.encode(ciphertext).toByteArray(Charsets.UTF_8) else ciphertext
    }

    /**
     * Step one of a v2 sign-and-encrypt to public-key [recipients] (audit L-8): make and wrap the
     * file key. Sign [SignedEncryption.messageHash] of the plaintext's SHA-512 under
     * [SignatureStanza.NAMESPACE_V2] (FileSigner.signHashed), then finish with [encryptSignedV2]
     * or [encryptSignedV2Stream]. The v2 signature also covers the recipient stanzas, which is
     * why the file key must exist before signing.
     *
     * [hidingName] (5.2.0) adds an `agepony.com/name` stanza between the recipients and the sig
     * stanza; the v2 signature covers it along with the recipients.
     */
    fun prepareSigned(recipients: List<AgeRecipient>, hidingName: String? = null): SignedEncryption {
        if (recipients.isEmpty()) throw FileEncryptorException(FileEncryptorException.Reason.NO_RECIPIENTS)
        return try {
            SignedEncryption.prepare(recipients, hidingName)
        } catch (e: Exception) {
            throw FileEncryptorException(FileEncryptorException.Reason.ENCRYPT_FAILED, e)
        }
    }

    /** In-memory v2 signed encrypt. Binary age, or armored text bytes when [armor] is true. */
    fun encryptSignedV2(
        prepared: SignedEncryption,
        plaintext: ByteArray,
        signatureArmored: String,
        armor: Boolean,
    ): ByteArray {
        val ciphertext = try {
            prepared.encrypt(plaintext, signatureArmored)
        } catch (e: Exception) {
            throw FileEncryptorException(FileEncryptorException.Reason.ENCRYPT_FAILED, e)
        }
        return if (armor) Armor.encode(ciphertext).toByteArray(Charsets.UTF_8) else ciphertext
    }

    /**
     * Streaming v2 signed encrypt: [plaintext] is read a second time after hashing, and must hash
     * to [plaintextSha512] again or this throws at the end (the caller then discards [out]).
     * Neither stream is closed.
     */
    fun encryptSignedV2Stream(
        prepared: SignedEncryption,
        plaintext: InputStream,
        plaintextSha512: ByteArray,
        signatureArmored: String,
        armor: Boolean,
        out: OutputStream,
    ) {
        try {
            if (armor) {
                val sink = Armor.encodingSink(out)
                prepared.encryptStream(plaintext, plaintextSha512, signatureArmored, sink)
                sink.finish()
            } else {
                prepared.encryptStream(plaintext, plaintextSha512, signatureArmored, out)
            }
        } catch (e: Exception) {
            throw FileEncryptorException(FileEncryptorException.Reason.ENCRYPT_FAILED, e)
        }
    }

    // ---- Decrypt ----

    /** True if [raw] is ASCII-armored age (starts with the BEGIN marker). */
    fun isArmored(raw: ByteArray): Boolean {
        val text = try { String(raw, Charsets.UTF_8) } catch (_: Exception) { return false }
        return text.trimStart().startsWith(Armor.BEGIN_MARKER)
    }

    /** Normalize input to binary age bytes, decoding ASCII armor if present. */
    fun toBinary(raw: ByteArray): ByteArray =
        if (isArmored(raw)) {
            try {
                Armor.decode(String(raw, Charsets.UTF_8))
            } catch (e: Exception) {
                throw FileEncryptorException(FileEncryptorException.Reason.ARMOR_UNREADABLE, e)
            }
        } else {
            raw
        }

    /**
     * Peek at the head of [input] to decide whether it is armored, and hand back a stream that
     * still yields those bytes. Lets the streaming decrypt path make the armor decision without
     * reading the file twice or buffering it.
     */
    fun sniffArmored(input: InputStream): Pair<Boolean, InputStream> {
        val pushback = PushbackInputStream(input, Armor.SNIFF_LEN)
        val head = ByteArray(Armor.SNIFF_LEN)
        var read = 0
        while (read < head.size) {
            val r = pushback.read(head, read, head.size - read)
            if (r < 0) break
            read += r
        }
        if (read > 0) pushback.unread(head, 0, read)
        return Armor.looksArmored(head.copyOfRange(0, read)) to pushback
    }

    /**
     * Try to decrypt [binary] with the given [identities]. Throws
     * [NoMatchingVaultIdentityException] if the file is valid age but no identity
     * matches (the caller should then offer a passphrase).
     */
    fun decryptWithIdentities(binary: ByteArray, identities: List<AgeIdentity>): ByteArray {
        if (identities.isEmpty()) throw NoMatchingVaultIdentityException()
        return try {
            Age.decrypt(binary, identities)
        } catch (e: Age.NoMatchingIdentityException) {
            throw NoMatchingVaultIdentityException()
        } catch (e: Exception) {
            throw FileEncryptorException(FileEncryptorException.Reason.DECRYPT_FAILED, e)
        }
    }

    /** Decrypt [binary] with a passphrase (scrypt). Throws [WrongPassphraseException] on mismatch. */
    fun decryptWithPassphrase(binary: ByteArray, passphrase: String): ByteArray {
        ensurePassphraseFileFits(binary)
        return try {
            Age.decrypt(binary, listOf(ScryptIdentity(passphrase)))
        } catch (e: Age.NoMatchingIdentityException) {
            throw WrongPassphraseException()
        } catch (e: Exception) {
            throw FileEncryptorException(FileEncryptorException.Reason.DECRYPT_FAILED, e)
        }
    }

    /**
     * Streaming counterpart of [decryptWithIdentities]. [armored] comes from [sniffArmored].
     * Neither stream is closed. Returns the header's signature and name stanzas (5.2.0).
     */
    fun decryptStreamWithIdentities(
        ciphertext: InputStream,
        armored: Boolean,
        identities: List<AgeIdentity>,
        out: OutputStream,
    ): Age.HeaderExtras {
        if (identities.isEmpty()) throw NoMatchingVaultIdentityException()
        return try {
            Age.decryptStreamReadingHeader(binarySource(ciphertext, armored), identities, out)
        } catch (e: Age.NoMatchingIdentityException) {
            throw NoMatchingVaultIdentityException()
        } catch (e: Exception) {
            throw FileEncryptorException(FileEncryptorException.Reason.DECRYPT_FAILED, e)
        }
    }

    /** Streaming counterpart of [decryptWithPassphrase]. [armored] comes from [sniffArmored]. */
    fun decryptStreamWithPassphrase(
        ciphertext: InputStream,
        armored: Boolean,
        passphrase: String,
        out: OutputStream,
    ): Age.HeaderExtras {
        val guarded = guardedPassphraseSource(binarySource(ciphertext, armored))
        return try {
            Age.decryptStreamReadingHeader(guarded, listOf(ScryptIdentity(passphrase)), out)
        } catch (e: Age.NoMatchingIdentityException) {
            throw WrongPassphraseException()
        } catch (e: Exception) {
            throw FileEncryptorException(FileEncryptorException.Reason.DECRYPT_FAILED, e)
        }
    }

    /**
     * The name hidden inside a file (5.2.0), read before anything is saved so the save picker can
     * offer it: the header's name stanza for key files, the named bundle at the start of the
     * plaintext for passphrase files. Decrypts the header and the first chunk only. Uses
     * [passphrase] when it is non-null, else [identities]; hardware identities are skipped, so
     * this never asks for a tap. Null when nothing here opens the file.
     */
    fun peekHiddenName(
        ciphertext: InputStream,
        armored: Boolean,
        identities: List<AgeIdentity>,
        passphrase: String?,
    ): HideFileName.Found? {
        val ids = if (passphrase != null) listOf(ScryptIdentity(passphrase)) else identities
        val peek = Age.peekStream(
            guardedPassphraseSource(binarySource(ciphertext, armored)),
            ids,
            NamedBundle.PEEK_BYTES,
        ) ?: return null
        val named = if (passphrase != null) NamedBundle.peekName(peek.prefix) else null
        return HideFileName.found(named, peek.extras.name)
    }

    /** What [peekStart] learned from the header and the first chunk of a file. */
    class StartPeek(
        /** A name hidden inside the file (5.2.0). */
        val hidden: HideFileName.Found,
        /** The plaintext is an archive that can be extracted straight into a folder (5.3.0). */
        val archive: Boolean,
    )

    /**
     * [peekHiddenName], and whether the plaintext is a folder archive or a multi-file bundle
     * (5.3.0), so the Decrypt screen can offer to extract it before anything is saved. Same
     * cost and the same rules: the header and the first chunk only, hardware identities skipped.
     * Null when nothing here opens the file.
     */
    fun peekStart(
        ciphertext: InputStream,
        armored: Boolean,
        identities: List<AgeIdentity>,
        passphrase: String?,
    ): StartPeek? {
        val ids = if (passphrase != null) listOf(ScryptIdentity(passphrase)) else identities
        val peek = Age.peekStream(
            guardedPassphraseSource(binarySource(ciphertext, armored)),
            ids,
            com.agepony.app.batch.FolderUnpack.PEEK_BYTES,
        ) ?: return null
        val named = if (passphrase != null) NamedBundle.peekName(peek.prefix) else null
        return StartPeek(
            HideFileName.found(named, peek.extras.name),
            com.agepony.app.batch.FolderUnpack.startsArchive(peek.prefix, passphrase != null),
        )
    }

    /** What [decryptStreamUnwrapping] found besides the bytes it wrote. */
    class UnwrappedDecrypt(
        /** The signed bundle the plaintext turned out to be, or null. Verify it before trusting it. */
        val signedBundle: SignedBundle.StreamParsed?,
        /** The name a passphrase file's NamedBundle recorded (5.2.0), as sealed, or null. */
        val namedBundleName: String?,
        /** The header's name stanza (5.2.0); key-recipient files only. */
        val nameStanza: com.agepony.core.naming.NameStanza.Opening,
    )

    /**
     * Stream-decrypt [ciphertext] into [out], stripping AgePony's wrappers on the way past. Uses
     * [passphrase] when it is non-null, else [identities]. Neither stream is closed.
     *
     * Two wrappers can sit in the plaintext: a signed bundle, or a named bundle (5.2.0, Hide file
     * name). Each sink passes anything that isn't its own format through untouched, so they
     * chain: decrypt, then signed, then named, then [out]. AgePony only writes a named bundle for
     * an unsigned passphrase file, so the named sink runs only for passphrase decrypts, and it
     * stays out of a signed bundle's payload: unwrapping there would change the bytes the
     * signature covers.
     *
     * Throws [SignedBundle.BundleException] or [NamedBundle.BundleException] when a wrapper
     * identified itself and then turned out damaged; [out] then holds a partial payload.
     */
    fun decryptStreamUnwrapping(
        ciphertext: InputStream,
        armored: Boolean,
        identities: List<AgeIdentity>,
        passphrase: String?,
        out: OutputStream,
    ): UnwrappedDecrypt {
        val named = if (passphrase != null) NamedBundle.UnwrappingSink(out) else null
        val signed = SignedBundle.UnwrappingSink(named ?: out)
        named?.staysOut = { signed.isUnwrapping }
        val extras = if (passphrase != null) {
            decryptStreamWithPassphrase(ciphertext, armored, passphrase, signed)
        } else {
            decryptStreamWithIdentities(ciphertext, armored, identities, signed)
        }
        signed.finish()
        named?.finish()
        val parsed = signed.result()
        val namedName = named?.result()
        return UnwrappedDecrypt(parsed, namedName, extras.name)
    }

    /**
     * Suggested output name for a decrypt: strip every trailing `.age` (case-insensitive),
     * so `notes.txt.age` — or a doubled `notes.txt.age.age` — becomes `notes.txt`. A decrypted
     * file should never keep a `.age` suffix. If the input had no `.age` at all, append
     * `.decrypted` so we still propose a distinct name.
     */
    fun decryptedName(inputName: String): String {
        var name = inputName
        while (name.length > 4 && name.lowercase().endsWith(".age")) {
            name = name.dropLast(4)
        }
        return if (name == inputName) "$inputName.decrypted" else name
    }

    /** True if [binary] (plain, de-armored age) carries an agepony.com/sig stanza in its header. */
    fun headerHasSignatureStanza(binary: InputStream): Boolean =
        try {
            SignatureStanza.find(Age.parseHeaderStream(java.io.BufferedInputStream(binary)).stanzas) != null
        } catch (_: Exception) {
            false
        }

    /**
     * Decrypt [binary] with [identities] and recover the agepony.com/sig signature if present.
     * Buffered: a signed file's signature lives in the header, so this serves the (small) signed
     * documents AgePony produces, not a streaming large-file decrypt.
     */
    fun decryptSignedBytes(binary: ByteArray, identities: List<AgeIdentity>): Age.DecryptedWithSignature {
        if (identities.isEmpty()) throw NoMatchingVaultIdentityException()
        return try {
            Age.decryptAndRecoverSignature(binary, identities)
        } catch (e: Age.NoMatchingIdentityException) {
            throw NoMatchingVaultIdentityException()
        } catch (e: Exception) {
            throw FileEncryptorException(FileEncryptorException.Reason.DECRYPT_FAILED, e)
        }
    }

    // ---- Internals ----

    /** Resolve the recipient list, enforcing the age rule that scrypt stands alone. */
    private fun recipientsFor(
        recipients: List<AgeRecipient>,
        passphrase: String?,
        workFactor: Int,
    ): List<AgeRecipient> {
        val usingPassphrase = !passphrase.isNullOrEmpty()
        if (!usingPassphrase && recipients.isEmpty()) {
            throw FileEncryptorException(FileEncryptorException.Reason.NO_RECIPIENTS)
        }
        if (usingPassphrase && recipients.isNotEmpty()) {
            throw FileEncryptorException(FileEncryptorException.Reason.PASSPHRASE_WITH_RECIPIENTS)
        }
        if (!usingPassphrase) return recipients

        val factor = workFactor.coerceIn(MIN_SCRYPT_WORK_FACTOR, MAX_SCRYPT_WORK_FACTOR)
        if (!scryptFitsInMemory(factor)) {
            throw ScryptMemoryException(factor, scryptMemoryBytes(factor), freeHeapBytes())
        }
        return listOf(ScryptRecipient(passphrase!!, factor))
    }

    private fun binarySource(ciphertext: InputStream, armored: Boolean): InputStream =
        if (armored) Armor.decodingSource(ciphertext) else ciphertext
}
