package com.agepony.app.signing

import com.agepony.app.vault.StoredIdentity
import com.agepony.app.vault.StoredIdentityType
import com.agepony.app.vault.StoredSigner
import com.agepony.app.vault.StoredSignerSource
import com.agepony.app.vault.b64d
import com.agepony.app.vault.b64e
import com.agepony.core.signing.Minisign
import java.io.InputStream
import java.util.UUID

/**
 * Minisign keys in the vault, and signing and checking files with them (5.4.0).
 *
 * A Minisign identity stores the 42-byte Minisign public key and the 64-byte secret key: an
 * Ed25519 key (`minisignEd25519`, `.minisig` files) or, from RC3, a Minisign 2 SLH-DSA key
 * (`minisignSlhDsa`, `.minisig2` files). A Minisign public key saved as a trusted signer is a
 * [StoredSigner] whose [StoredSigner.isMinisign] is true. The formats and the cryptography are in
 * agepony-core's [Minisign].
 */
object MinisignKeys {
    // region Identities

    /** A vault record for [key], of either kind. */
    fun identityOf(name: String, key: Minisign.SecretKey, now: Long = System.currentTimeMillis()): StoredIdentity {
        return StoredIdentity(
            id = UUID.randomUUID().toString(),
            name = name,
            type = typeOf(key.algorithm),
            publicKeyB64 = b64e(key.publicKey.toBytes()),
            privateKeyB64 = b64e(key.secret),
            createdAt = now,
        )
    }

    fun isMinisign(identity: StoredIdentity): Boolean =
        identity.type == StoredIdentityType.MINISIGN_ED25519 || identity.type == StoredIdentityType.MINISIGN_SLHDSA

    /** The identity type for a key of [algorithm]. */
    fun typeOf(algorithm: Minisign.Algorithm): StoredIdentityType = when (algorithm) {
        Minisign.Algorithm.ED25519 -> StoredIdentityType.MINISIGN_ED25519
        Minisign.Algorithm.SLH_DSA -> StoredIdentityType.MINISIGN_SLHDSA
    }

    /** The identity's public key. Throws when the stored bytes don't read. */
    fun publicKeyOf(identity: StoredIdentity): Minisign.PublicKey {
        require(isMinisign(identity)) { "not a Minisign identity" }
        return Minisign.parsePublicKey(identity.publicKeyB64)
    }

    /** The identity's secret key, for signing or exporting. */
    fun secretKeyOf(identity: StoredIdentity): Minisign.SecretKey {
        val public = publicKeyOf(identity)
        return Minisign.SecretKey(public.algorithm, public.keyId, b64d(identity.privateKeyB64))
    }

    /**
     * Whether the stored public key is the one the secret key gives (audit AS-2), for a record
     * arriving by transfer or backup: the secret ends with the public key, and its seed derives it.
     */
    fun isConsistent(identity: StoredIdentity): Boolean = runCatching {
        val public = publicKeyOf(identity)
        val secret = b64d(identity.privateKeyB64)
        public.algorithm == typeAlgorithm(identity.type) &&
            secret.size == Minisign.SECRET_KEY_BYTES &&
            Minisign.fromSeed(public.algorithm, seedOf(public.algorithm, secret), public.keyId).let {
                it.publicKey == public && it.secret.contentEquals(secret)
            }
    }.getOrDefault(false)

    private fun typeAlgorithm(type: StoredIdentityType): Minisign.Algorithm? = when (type) {
        StoredIdentityType.MINISIGN_ED25519 -> Minisign.Algorithm.ED25519
        StoredIdentityType.MINISIGN_SLHDSA -> Minisign.Algorithm.SLH_DSA
        else -> null
    }

    private fun seedOf(algorithm: Minisign.Algorithm, secret: ByteArray): ByteArray = when (algorithm) {
        Minisign.Algorithm.ED25519 -> secret.copyOfRange(0, 32)
        Minisign.Algorithm.SLH_DSA -> secret.copyOfRange(0, Minisign.SLH_DSA_SEED_BYTES)
    }

    /** A new Minisign identity: SLH-DSA (Minisign 2) or Ed25519. */
    fun generate(name: String, algorithm: Minisign.Algorithm = Minisign.Algorithm.ED25519): StoredIdentity =
        identityOf(
            name,
            when (algorithm) {
                Minisign.Algorithm.ED25519 -> Minisign.generateEd25519()
                Minisign.Algorithm.SLH_DSA -> Minisign.generateSlhDsa()
            },
        )

    /**
     * Import a `minisign.key`. [password] is needed when the file has one
     * ([Minisign.SecretKeyFile.needsPassword]); [kdf] is where its scrypt runs.
     */
    fun importSecretKey(name: String, file: Minisign.SecretKeyFile, password: ByteArray?, kdf: Minisign.PasswordKdf): StoredIdentity =
        identityOf(name, file.open(password, kdf))

    /** The text of a `minisign.key` for [identity], locked with [password] at 2^[workFactor], or unlocked when null. */
    fun exportSecretKey(identity: StoredIdentity, password: ByteArray?, workFactor: Int, kdf: Minisign.PasswordKdf): String =
        Minisign.writeSecretKey(secretKeyOf(identity), password, workFactor, kdf)

    /**
     * Whether pasted or picked text is a Minisign secret key file (5.4.0), so Import can route
     * it here: its one data line is base64 of exactly 158 bytes starting `Ed` or `SL`.
     */
    fun isSecretKeyText(text: String): Boolean = dataLine(text)?.let { line ->
        val bytes = runCatching { b64d(line) }.getOrNull()
        bytes != null && bytes.size == 158 && (line.startsWith("RW") || line.startsWith("U0"))
    } ?: false

    /**
     * A Minisign secret key typed back from a paper page (5.4.0 RC3): the comment line, then the
     * key in groups over several lines. The groups are joined into the one line minisign reads.
     * Null unless the result is a secret key file.
     */
    fun rejoinedSecretKeyText(text: String): String? {
        val lines = text.split('\n').map { it.trim() }.filter { it.isNotEmpty() }
        if (lines.isEmpty()) return null
        val comment = lines.first().takeIf { it.startsWith(Minisign.COMMENT_PREFIX) }
        val body = (if (comment != null) lines.drop(1) else lines).joinToString("").filterNot { it.isWhitespace() }
        val rejoined = (comment ?: (Minisign.COMMENT_PREFIX + "minisign secret key")) + "\n" + body + "\n"
        return rejoined.takeIf(::isSecretKeyText)
    }

    /** A Minisign public key in pasted or picked text (a `.pub` file or the bare line), or null. */
    fun publicKeyOrNull(text: String): Minisign.PublicKey? = dataLine(text)?.let { line ->
        val bytes = runCatching { b64d(line) }.getOrNull()
        if (bytes == null || bytes.size != 42) null else runCatching { Minisign.parsePublicKey(line) }.getOrNull()
    }

    /** The single line that isn't a comment or blank, or null when there are none or several. */
    private fun dataLine(text: String): String? =
        text.split('\n').map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith(Minisign.COMMENT_PREFIX) }
            .singleOrNull()

    /** The text of a `minisign.pub` for [identity]. */
    fun exportPublicKey(identity: StoredIdentity): String = publicKeyOf(identity).toFileText()

    // endregion

    // region Trusted signers

    /** A trusted-signer record for a Minisign public key of either kind. */
    fun signerOf(
        name: String,
        key: Minisign.PublicKey,
        source: StoredSignerSource,
        now: Long = System.currentTimeMillis(),
    ): StoredSigner = StoredSigner(
        id = UUID.randomUUID().toString(),
        name = name,
        keyType = when (key.algorithm) {
            Minisign.Algorithm.ED25519 -> StoredSigner.KEY_TYPE_MINISIGN_ED25519
            Minisign.Algorithm.SLH_DSA -> StoredSigner.KEY_TYPE_MINISIGN_SLH_DSA
        },
        publicKeyWireB64 = b64e(key.toBytes()),
        source = source,
        createdAt = now,
    )

    /** The Minisign public key of a signer saved by [signerOf], or null for an SSH signer or damaged bytes. */
    fun publicKeyOf(signer: StoredSigner): Minisign.PublicKey? =
        if (signer.isMinisign) runCatching { Minisign.parsePublicKey(signer.publicKeyWireB64) }.getOrNull() else null

    // endregion

    // region Signing

    /** The name a signature for [inputName] is saved under. */
    fun signatureName(inputName: String, identity: StoredIdentity): String =
        inputName + publicKeyOf(identity).algorithm.signatureSuffix

    /**
     * Sign a file with a Minisign identity and return the `.minisig` text. The file is read once
     * through a 64 KiB buffer; [open] may be called once and the stream is closed here. A blank
     * [trustedComment] becomes minisign's default (`timestamp`, `file`, `hashed`).
     */
    fun signStream(
        identity: StoredIdentity,
        fileName: String,
        trustedComment: String?,
        nowSeconds: Long = System.currentTimeMillis() / 1000,
        open: () -> InputStream,
    ): String {
        val key = secretKeyOf(identity)
        val comment = trustedComment?.takeIf { it.isNotBlank() }
            ?: Minisign.defaultTrustedComment(fileName, nowSeconds)
        // Refuse a bad comment before reading the file.
        Minisign.requireTrustedComment(comment)
        // One read of the file: BLAKE2b-512 for Ed25519, SHA-256 for SLH-DSA.
        return open().use { input ->
            Minisign.sign(key, comment, prehash = { Minisign.prehash(input) }, sha256 = { Minisign.sha256(input) })
        }.toFileText()
    }

    /** The file name a text signature's default trusted comment carries, and the CLI hint uses. */
    const val TEXT_FILE_NAME = "text.txt"

    /**
     * Sign text (5.4.0): the `.minisig` text for [text]'s UTF-8 bytes exactly as entered, the same
     * bytes Sign text covers with an SSH key ([TextSignature.bytes]). Saved to a file without
     * changing a byte, the text checks with `minisign -Vm`.
     */
    fun signText(
        identity: StoredIdentity,
        text: String,
        trustedComment: String?,
        nowSeconds: Long = System.currentTimeMillis() / 1000,
    ): String = signStream(identity, TEXT_FILE_NAME, trustedComment, nowSeconds) {
        java.io.ByteArrayInputStream(TextSignature.bytes(text))
    }

    /** Check a pasted `.minisig` over [text]. Blank lines around the signature are dropped. */
    fun verifyText(
        text: String,
        signatureText: String,
        knownIdentities: List<StoredIdentity>,
        knownSigners: List<StoredSigner>,
        pastedKey: Minisign.PublicKey? = null,
        allowLegacy: Boolean = false,
        pastedKeyAnyId: Boolean = false,
    ): Result {
        val bytes = TextSignature.bytes(text)
        return verify(
            normalizeSignatureText(signatureText), knownIdentities, knownSigners,
            pastedKey = pastedKey, allowLegacy = allowLegacy, fileSize = bytes.size.toLong(),
            pastedKeyAnyId = pastedKeyAnyId,
        ) { java.io.ByteArrayInputStream(bytes) }
    }

    /** A pasted signature with the blank lines before and after it removed. */
    fun normalizeSignatureText(pasted: String): String =
        pasted.replace("\r\n", "\n").split('\n').dropWhile { it.isBlank() }.dropLastWhile { it.isBlank() }
            .joinToString("\n") + "\n"

    // endregion

    // region Verifying

    enum class Trust {
        /** Good, and made by one of the user's own keys or a trusted signer. */
        TRUSTED,
        /** Good, from a key the vault doesn't know. */
        VALID_UNKNOWN,
        /** The file or the trusted comment doesn't match the signature, or the signature doesn't read. */
        INVALID,
        /** A signature this build can't check. None since RC3, which checks SLH-DSA too. */
        NOT_CHECKED,
    }

    enum class Failure { MALFORMED, FILE_MISMATCH, COMMENT_MISMATCH, WRONG_KEY, LEGACY }

    class Result(
        val trust: Trust,
        /** The signature's key id, as minisign prints it; null when the signature didn't read. */
        val keyIdHex: String?,
        val algorithm: Minisign.Algorithm?,
        /** The name of the identity or trusted signer whose key made it. */
        val signerName: String?,
        /** The trusted comment, to show only for a signature that verified. */
        val trustedComment: String?,
        val failure: Failure? = null,
        /** The key that verified it, so an unknown one can be saved as a signer. */
        val publicKey: Minisign.PublicKey? = null,
        /** True for a legacy (not pre-hashed) signature, which minisign itself refuses by default. */
        val legacy: Boolean = false,
        /**
         * Set on a WRONG_KEY result when a key the user picked by hand was tried and didn't make
         * the signature: that key's id, so the screen can say which one it was.
         */
        val triedKeyIdHex: String? = null,
    )

    /** A Minisign public key the vault holds, under the name of its identity or trusted signer. */
    class StoredKey(val name: String, val key: Minisign.PublicKey, val isOwn: Boolean)

    /** Every Minisign public key in the vault: the user's own identities first, then trusted signers. */
    fun storedKeys(identities: List<StoredIdentity>, signers: List<StoredSigner>): List<StoredKey> =
        identities.filter(::isMinisign).mapNotNull { identity ->
            runCatching { publicKeyOf(identity) }.getOrNull()?.let { StoredKey(identity.name, it, isOwn = true) }
        } + signers.mapNotNull { signer -> publicKeyOf(signer)?.let { StoredKey(signer.name, it, isOwn = false) } }

    /** Legacy signatures hold the whole file in memory to check, so they are capped. */
    const val LEGACY_MAX_BYTES = 64L * 1024 * 1024

    /**
     * Check a `.minisig` against a file. The key is looked for among the vault's Minisign keys
     * (the user's own identities, then the trusted signers) by the signature's key id, then
     * [pastedKey], a public key given for this one check. With no key that matches the result is
     * INVALID with [Failure.WRONG_KEY]: a Minisign signature doesn't carry its public key, so
     * there is nothing to check it against.
     *
     * [pastedKey] has to carry the signature's key id, as minisign requires, unless
     * [pastedKeyAnyId]: that is for a stored key the user picked from the list, where the key
     * id is not compared and the signature alone decides. If such a key didn't make the
     * signature the result is WRONG_KEY again, with [Result.triedKeyIdHex].
     *
     * Trust goes by the key that verified, however it was supplied: one the vault holds is
     * TRUSTED under its name, any other is VALID_UNKNOWN.
     *
     * [open] may be called once. A legacy signature is accepted only with [allowLegacy] and only
     * for a file up to [LEGACY_MAX_BYTES] ([fileSize], when known).
     */
    fun verify(
        signatureText: String,
        knownIdentities: List<StoredIdentity>,
        knownSigners: List<StoredSigner>,
        pastedKey: Minisign.PublicKey? = null,
        allowLegacy: Boolean = false,
        fileSize: Long? = null,
        pastedKeyAnyId: Boolean = false,
        open: () -> InputStream,
    ): Result {
        val signature = try {
            Minisign.parseSignature(signatureText)
        } catch (e: Minisign.MinisignException) {
            return Result(Trust.INVALID, null, null, null, null, Failure.MALFORMED)
        }
        val algorithm = signature.format.algorithm
        val legacy = signature.format == Minisign.SignatureFormat.ED25519_LEGACY

        val stored = storedKeys(knownIdentities, knownSigners)
        val byId = stored.firstOrNull { it.key.matches(signature) }?.key
        val offered = pastedKey?.takeIf {
            it.algorithm == algorithm && (pastedKeyAnyId || it.keyId.contentEquals(signature.keyId))
        }
        val key = byId ?: offered
            ?: return Result(Trust.INVALID, signature.keyIdHex, algorithm, null, null, Failure.WRONG_KEY, legacy = legacy)
        // A key picked by hand whose id isn't the signature's: only the signature decides.
        val anyId = byId == null && !key.keyId.contentEquals(signature.keyId)
        // Whose key this is, by the key itself: the same key under another id is still theirs.
        val named = stored.firstOrNull { it.key.algorithm == key.algorithm && it.key.key.contentEquals(key.key) }
            ?.let { it.name to it.key }

        if (legacy && (!allowLegacy || (fileSize != null && fileSize > LEGACY_MAX_BYTES))) {
            return Result(Trust.INVALID, signature.keyIdHex, algorithm, null, null, Failure.LEGACY, legacy = true)
        }
        val verdict = open().use { input ->
            Minisign.verify(
                key, signature,
                prehash = { Minisign.prehash(input) },
                sha256 = { Minisign.sha256(input) },
                wholeFile = { input.readBytes() },
                allowLegacy = allowLegacy,
                checkKeyId = !anyId,
            )
        }
        if (anyId && (verdict == Minisign.Verdict.BAD_SIGNATURE || verdict == Minisign.Verdict.WRONG_KEY)) {
            // The picked key didn't make this signature. Not a verdict on the file.
            return Result(
                Trust.INVALID, signature.keyIdHex, algorithm, null, null, Failure.WRONG_KEY,
                legacy = legacy, triedKeyIdHex = key.keyIdHex,
            )
        }
        return when (verdict) {
            Minisign.Verdict.VALID -> Result(
                if (named != null) Trust.TRUSTED else Trust.VALID_UNKNOWN,
                signature.keyIdHex, algorithm, named?.first, signature.trustedComment, publicKey = key, legacy = legacy,
            )
            Minisign.Verdict.BAD_COMMENT ->
                Result(Trust.INVALID, signature.keyIdHex, algorithm, null, null, Failure.COMMENT_MISMATCH, legacy = legacy)
            Minisign.Verdict.BAD_SIGNATURE ->
                Result(Trust.INVALID, signature.keyIdHex, algorithm, null, null, Failure.FILE_MISMATCH, legacy = legacy)
            Minisign.Verdict.WRONG_KEY ->
                Result(Trust.INVALID, signature.keyIdHex, algorithm, null, null, Failure.WRONG_KEY, legacy = legacy)
            Minisign.Verdict.LEGACY_REFUSED ->
                Result(Trust.INVALID, signature.keyIdHex, algorithm, null, null, Failure.LEGACY, legacy = true)
            Minisign.Verdict.UNSUPPORTED ->
                Result(Trust.NOT_CHECKED, signature.keyIdHex, algorithm, named?.first, null, publicKey = key)
        }
    }

    /** Whether a `.sig`-like file's text is a Minisign signature and not an SSH one. */
    fun looksLikeSignature(text: String): Boolean =
        text.trimStart().startsWith(Minisign.COMMENT_PREFIX) && text.contains("\n" + Minisign.TRUSTED_COMMENT_PREFIX)

    /** Whether a file name is a Minisign signature's (`.minisig`, `.minisig2`). */
    fun isSignatureName(name: String): Boolean =
        Minisign.Algorithm.entries.any { name.length > it.signatureSuffix.length && name.endsWith(it.signatureSuffix, ignoreCase = true) }

    private fun Minisign.PublicKey.matches(signature: Minisign.Signature): Boolean =
        algorithm == signature.format.algorithm && keyId.contentEquals(signature.keyId)

    // endregion
}
