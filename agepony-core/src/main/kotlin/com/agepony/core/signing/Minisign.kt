package com.agepony.core.signing

import com.agepony.core.crypto.Scrypt
import org.bouncycastle.crypto.digests.Blake2bDigest
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.params.ParametersWithContext
import org.bouncycastle.crypto.params.ParametersWithRandom
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAKeyGenerationParameters
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAKeyPairGenerator
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAParameters
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAPrivateKeyParameters
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAPublicKeyParameters
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSASigner
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

/**
 * Minisign keys and signatures (5.4.0), byte-compatible with jedisct1/minisign 2.0.
 *
 * Every file is text: an `untrusted comment: ` line, then one base64 line. A signature file adds
 * a `trusted comment: ` line and, for Ed25519, a second base64 line (the global signature, which
 * covers the signature and the trusted comment).
 *
 *     public key  (42)   alg(2) | key id(8) | key(32)
 *     secret key  (158)  alg(2) | kdf(2) | chk(2) | salt(32) | opslimit(8 LE) | memlimit(8 LE)
 *                        | key id(8) | secret key(64) | checksum(32)
 *     signature          alg(2) | key id(8) | signature(64 for Ed25519, 7856 for SLH-DSA)
 *
 * `alg` is `Ed` for an Ed25519 key and `SL` for an SLH-DSA-SHA2-128s key. A signature says `ED`
 * (Ed25519 over the BLAKE2b-512 of the file, the default), `Ed` (legacy: Ed25519 over the whole
 * file) or `SL`. With a password, the last 104 bytes of a secret key are XORed with scrypt
 * output; the checksum (BLAKE2b-256 over alg, key id and secret key) is how a wrong password
 * shows.
 *
 * Ed25519 and, from RC3, SLH-DSA-SHA2-128s (Minisign 2): pure SLH-DSA from BouncyCastle with the
 * context string `minisign`, hedged, over SHA-256 of the file followed by the trusted comment.
 * An SLH-DSA key's 64-byte secret is SK.seed, SK.prf, PK.seed, PK.root, and comes from a
 * 48-byte seed (the first three).
 */
object Minisign {
    const val COMMENT_PREFIX = "untrusted comment: "
    const val TRUSTED_COMMENT_PREFIX = "trusted comment: "

    const val KEY_ID_BYTES = 8
    const val PUBLIC_KEY_BYTES = 32
    const val SECRET_KEY_BYTES = 64
    const val ED25519_SIGNATURE_BYTES = 64
    const val SLH_DSA_SIGNATURE_BYTES = 7856

    /** minisign's own cap on a trusted comment line, less the prefix and line ending. */
    const val TRUSTED_COMMENT_MAX_BYTES = 8192 - 17 - 2

    private const val PUBLIC_KEY_FILE_BYTES = 2 + KEY_ID_BYTES + PUBLIC_KEY_BYTES
    private const val SALT_BYTES = 32
    private const val CHECKSUM_BYTES = 32
    private const val SEALED_BYTES = KEY_ID_BYTES + SECRET_KEY_BYTES + CHECKSUM_BYTES
    private const val SECRET_KEY_FILE_BYTES = 2 + 2 + 2 + SALT_BYTES + 8 + 8 + SEALED_BYTES

    private val KDF_SCRYPT = byteArrayOf('S'.code.toByte(), 'c'.code.toByte())
    private val KDF_NONE = byteArrayOf(0, 0)
    private val CHECKSUM_BLAKE2B = byteArrayOf('B'.code.toByte(), '2'.code.toByte())

    class MinisignException(val reason: Reason, message: String) : Exception(message) {
        enum class Reason {
            /** Not a Minisign file, or one that is cut short or damaged. */
            FORMAT,
            /** The password doesn't open this secret key. */
            WRONG_PASSWORD,
            /** A secret key without a password whose checksum doesn't match. */
            DAMAGED_KEY,
            /** A secret key that needs a password, and none was given. */
            PASSWORD_NEEDED,
            /** An algorithm or key derivation this app doesn't do. */
            UNSUPPORTED,
            /** A trusted comment minisign would refuse: not one line of printable text, or too long. */
            COMMENT,
        }
    }

    enum class Algorithm(val tag: String, val publicKeyFile: String, val secretKeyFile: String, val signatureSuffix: String) {
        ED25519("Ed", "minisign.pub", "minisign.key", ".minisig"),
        SLH_DSA("SL", "minisign2.pub", "minisign2.key", ".minisig2");

        internal val tagBytes: ByteArray get() = tag.toByteArray(Charsets.US_ASCII)

        companion object {
            internal fun ofKeyTag(tag: ByteArray): Algorithm = when {
                tag.contentEquals(ED25519.tagBytes) -> ED25519
                tag.contentEquals(SLH_DSA.tagBytes) -> SLH_DSA
                else -> throw MinisignException(MinisignException.Reason.UNSUPPORTED, "unsupported signature algorithm")
            }
        }
    }

    /** How a signature was made. */
    enum class SignatureFormat(val tag: String, val algorithm: Algorithm) {
        ED25519_PREHASHED("ED", Algorithm.ED25519),
        ED25519_LEGACY("Ed", Algorithm.ED25519),
        SLH_DSA("SL", Algorithm.SLH_DSA),
    }

    /** The password KDF, so the app can run it outside the Java heap. */
    fun interface PasswordKdf {
        /** scrypt with N = 2^[logN]; returns [length] bytes. */
        fun derive(password: ByteArray, salt: ByteArray, logN: Int, r: Int, p: Int, length: Int): ByteArray
    }

    /** scrypt on the Java heap (BouncyCastle). Fine for tests and for keys made at phone-sized settings. */
    val heapKdf = PasswordKdf { password, salt, logN, r, p, length ->
        Scrypt.derive(password, salt, 1 shl logN, r, p, length)
    }

    // region Public keys

    class PublicKey(val algorithm: Algorithm, keyId: ByteArray, key: ByteArray) {
        val keyId: ByteArray = keyId.copyOf()
        val key: ByteArray = key.copyOf()

        init {
            require(keyId.size == KEY_ID_BYTES) { "key id must be 8 bytes" }
            require(key.size == PUBLIC_KEY_BYTES) { "public key must be 32 bytes" }
        }

        /** The key id as minisign prints it: the little-endian number in 16 upper-case hex digits. */
        val keyIdHex: String get() = keyIdHex(keyId)

        fun toBytes(): ByteArray = algorithm.tagBytes + keyId + key

        /** The one-line form `minisign -P` takes. */
        fun toBase64(): String = b64(toBytes())

        /** The contents of a `.pub` file, with the comment minisign itself writes. */
        fun toFileText(): String {
            val family = if (algorithm == Algorithm.SLH_DSA) "minisign2" else "minisign"
            return "$COMMENT_PREFIX$family public key $keyIdHex\n${toBase64()}\n"
        }

        override fun equals(other: Any?): Boolean =
            other is PublicKey && other.algorithm == algorithm && other.keyId.contentEquals(keyId) && other.key.contentEquals(key)

        override fun hashCode(): Int = toBytes().contentHashCode()
    }

    /** A public key from a `.pub` file's text, or from the bare base64 line. */
    fun parsePublicKey(text: String): PublicKey {
        val line = payloadLines(text).firstOrNull() ?: throw malformed("no public key found")
        val bytes = unb64(line, "public key")
        if (bytes.size != PUBLIC_KEY_FILE_BYTES) throw malformed("a public key is 42 bytes, this is ${bytes.size}")
        return PublicKey(
            Algorithm.ofKeyTag(bytes.copyOfRange(0, 2)),
            bytes.copyOfRange(2, 2 + KEY_ID_BYTES),
            bytes.copyOfRange(2 + KEY_ID_BYTES, bytes.size),
        )
    }

    // endregion

    // region Secret keys

    /** An opened secret key. [secret] ends with the 32-byte public key, for both algorithms. */
    class SecretKey(val algorithm: Algorithm, keyId: ByteArray, secret: ByteArray) {
        val keyId: ByteArray = keyId.copyOf()
        val secret: ByteArray = secret.copyOf()

        init {
            require(keyId.size == KEY_ID_BYTES) { "key id must be 8 bytes" }
            require(secret.size == SECRET_KEY_BYTES) { "secret key must be 64 bytes" }
        }

        val publicKey: PublicKey
            get() = PublicKey(algorithm, keyId, secret.copyOfRange(SECRET_KEY_BYTES - PUBLIC_KEY_BYTES, SECRET_KEY_BYTES))

        internal fun checksum(): ByteArray = blake2b(CHECKSUM_BYTES, algorithm.tagBytes, keyId, secret)
    }

    /** scrypt parameters as libsodium works them out from the two limits a key file stores. */
    data class ScryptParams(val logN: Int, val r: Int, val p: Int) {
        /** The one block scrypt allocates: 128 * N * r bytes. */
        val memoryBytes: Long get() = 128L * r * (1L shl logN)
    }

    /**
     * A secret key file as read, before any password. [needsPassword] and [scryptParams] let the
     * app ask for the password and check memory before deriving anything.
     */
    class SecretKeyFile internal constructor(
        val algorithm: Algorithm,
        val needsPassword: Boolean,
        private val salt: ByteArray,
        val opsLimit: Long,
        val memLimit: Long,
        private val sealed: ByteArray,
        val comment: String?,
    ) {
        /** The scrypt setting this key was locked with, or null for a key with no password. */
        val scryptParams: ScryptParams? get() = if (needsPassword) scryptParamsFor(opsLimit, memLimit) else null

        /**
         * Open the key. [password] is needed exactly when [needsPassword]. Throws
         * [MinisignException] with WRONG_PASSWORD, DAMAGED_KEY or PASSWORD_NEEDED.
         */
        fun open(password: ByteArray?, kdf: PasswordKdf = heapKdf): SecretKey {
            val body = sealed.copyOf()
            try {
                if (needsPassword) {
                    if (password == null) throw MinisignException(MinisignException.Reason.PASSWORD_NEEDED, "this secret key needs its password")
                    val params = scryptParamsFor(opsLimit, memLimit)
                    val stream = kdf.derive(password, salt, params.logN, params.r, params.p, SEALED_BYTES)
                    try {
                        if (stream.size != SEALED_BYTES) throw IllegalStateException("KDF returned ${stream.size} bytes")
                        for (i in body.indices) body[i] = (body[i].toInt() xor stream[i].toInt()).toByte()
                    } finally {
                        stream.fill(0)
                    }
                }
                val key = SecretKey(
                    algorithm,
                    body.copyOfRange(0, KEY_ID_BYTES),
                    body.copyOfRange(KEY_ID_BYTES, KEY_ID_BYTES + SECRET_KEY_BYTES),
                )
                val stored = body.copyOfRange(KEY_ID_BYTES + SECRET_KEY_BYTES, SEALED_BYTES)
                val matches = MessageDigest.isEqual(stored, key.checksum())
                if (needsPassword && !matches) {
                    throw MinisignException(MinisignException.Reason.WRONG_PASSWORD, "wrong password for this key")
                }
                // Without a password minisign checks an SLH-DSA key's checksum and not an Ed25519
                // key's: old unencrypted Ed25519 keys were written without one.
                if (!needsPassword && algorithm == Algorithm.SLH_DSA && !matches) {
                    throw MinisignException(MinisignException.Reason.DAMAGED_KEY, "the secret key is damaged")
                }
                return key
            } finally {
                body.fill(0)
            }
        }
    }

    /** A secret key file's text (`minisign.key`, `minisign2.key`). */
    fun parseSecretKey(text: String): SecretKeyFile {
        val line = payloadLines(text).firstOrNull() ?: throw malformed("no secret key found")
        val bytes = unb64(line, "secret key")
        if (bytes.size != SECRET_KEY_FILE_BYTES) throw malformed("a secret key is 158 bytes, this is ${bytes.size}")
        val algorithm = Algorithm.ofKeyTag(bytes.copyOfRange(0, 2))
        val kdf = bytes.copyOfRange(2, 4)
        val needsPassword = when {
            kdf.contentEquals(KDF_SCRYPT) -> true
            kdf.contentEquals(KDF_NONE) -> false
            else -> throw MinisignException(MinisignException.Reason.UNSUPPORTED, "unsupported key derivation function")
        }
        if (!bytes.copyOfRange(4, 6).contentEquals(CHECKSUM_BLAKE2B)) {
            throw MinisignException(MinisignException.Reason.UNSUPPORTED, "unsupported checksum function")
        }
        val numbers = ByteBuffer.wrap(bytes, 6 + SALT_BYTES, 16).order(ByteOrder.LITTLE_ENDIAN)
        val ops = numbers.long
        val mem = numbers.long
        val file = SecretKeyFile(
            algorithm = algorithm,
            needsPassword = needsPassword,
            salt = bytes.copyOfRange(6, 6 + SALT_BYTES),
            opsLimit = ops,
            memLimit = mem,
            sealed = bytes.copyOfRange(SECRET_KEY_FILE_BYTES - SEALED_BYTES, SECRET_KEY_FILE_BYTES),
            comment = commentOf(text),
        )
        // Work the scrypt setting out now, so a file with limits nothing could honor is refused
        // here and not after the user has typed a password.
        if (needsPassword) file.scryptParams
        bytes.fill(0)
        return file
    }

    /**
     * A secret key file's text. With a [password] the key is locked with scrypt at
     * N = 2^[workFactor], written as the libsodium limits that give exactly that setting, so
     * minisign opens it. Without one it is written unencrypted, as `minisign -W` does.
     */
    fun writeSecretKey(
        key: SecretKey,
        password: ByteArray?,
        workFactor: Int,
        kdf: PasswordKdf = heapKdf,
        random: SecureRandom = SecureRandom(),
        comment: String? = null,
    ): String {
        val body = key.keyId + key.secret + key.checksum()
        val salt = ByteArray(SALT_BYTES)
        var ops = 0L
        var mem = 0L
        try {
            if (password != null) {
                require(workFactor in 10..30) { "work factor out of range" }
                random.nextBytes(salt)
                // memlimit = 128 * N * r and opslimit = memlimit / 32 come back out of
                // libsodium's (and Zig's) parameter choice as N = 2^workFactor, r = 8, p = 1.
                mem = 1024L shl workFactor
                ops = mem / 32
                check(scryptParamsFor(ops, mem) == ScryptParams(workFactor, 8, 1))
                val stream = kdf.derive(password, salt, workFactor, 8, 1, SEALED_BYTES)
                try {
                    for (i in body.indices) body[i] = (body[i].toInt() xor stream[i].toInt()).toByte()
                } finally {
                    stream.fill(0)
                }
            }
            val out = ByteBuffer.allocate(SECRET_KEY_FILE_BYTES).order(ByteOrder.LITTLE_ENDIAN)
            out.put(key.algorithm.tagBytes)
            out.put(if (password != null) KDF_SCRYPT else KDF_NONE)
            out.put(CHECKSUM_BLAKE2B)
            out.put(salt)
            out.putLong(ops)
            out.putLong(mem)
            out.put(body)
            val family = if (key.algorithm == Algorithm.SLH_DSA) "minisign2" else "minisign"
            val line = comment?.let(::oneLine) ?: "$family encrypted secret key"
            val text = "$COMMENT_PREFIX$line\n${b64(out.array())}\n"
            out.array().fill(0)
            return text
        } finally {
            body.fill(0)
        }
    }

    /**
     * libsodium's `pickparams` for `crypto_pwhash_scryptsalsa208sha256`. minisign's own setting
     * (opslimit 33554432, memlimit 1073741824) comes out as N = 2^20, r = 8, p = 1: 1 GiB.
     */
    fun scryptParamsFor(opsLimit: Long, memLimit: Long): ScryptParams {
        if (opsLimit < 0 || memLimit < 1024) throw malformed("the secret key's password settings are damaged")
        val ops = maxOf(opsLimit, 32768L)
        val r = 8
        val logN: Int
        val p: Int
        if (ops < memLimit / 32) {
            logN = firstLogNAbove(ops / (r * 4) / 2)
            p = 1
        } else {
            logN = firstLogNAbove(memLimit / (r * 128L) / 2)
            val maxRp = minOf((ops / 4) / (1L shl logN), 0x3fffffffL)
            p = (maxRp / r).toInt()
        }
        if (logN > MAX_LOG_N || p < 1 || p > MAX_P) {
            throw MinisignException(MinisignException.Reason.UNSUPPORTED, "this secret key's password settings are out of range")
        }
        return ScryptParams(logN, r, p)
    }

    /** 2^24 is 16 GiB at r = 8: far past anything minisign writes (2^20). */
    private const val MAX_LOG_N = 24
    private const val MAX_P = 64

    private fun firstLogNAbove(half: Long): Int {
        var logN = 1
        while (logN < 63 && (1L shl logN) <= half) logN++
        return logN
    }

    // endregion

    // region Key generation

    /** Bytes that make an SLH-DSA key: SK.seed, SK.prf and PK.seed, 16 each. */
    const val SLH_DSA_SEED_BYTES = 48

    private val slhDsaParameters: SLHDSAParameters = SLHDSAParameters.sha2_128s
    private val slhDsaContext: ByteArray = "minisign".toByteArray(Charsets.US_ASCII)

    /** A new SLH-DSA (Minisign 2) key with a random key id. */
    fun generateSlhDsa(random: SecureRandom = SecureRandom()): SecretKey {
        val seed = ByteArray(SLH_DSA_SEED_BYTES).also(random::nextBytes)
        val keyId = ByteArray(KEY_ID_BYTES).also(random::nextBytes)
        try {
            return slhDsaFromSeed(seed, keyId)
        } finally {
            seed.fill(0)
        }
    }

    /**
     * The SLH-DSA key for a 48-byte seed (SK.seed, SK.prf, PK.seed): its root is worked out, which
     * is most of a second. What a paper backup of a Minisign 2 key holds, with the key id.
     */
    fun slhDsaFromSeed(seed: ByteArray, keyId: ByteArray): SecretKey {
        require(seed.size == SLH_DSA_SEED_BYTES) { "an SLH-DSA seed is 48 bytes" }
        val generator = SLHDSAKeyPairGenerator()
        generator.init(SLHDSAKeyGenerationParameters(SeedRandom(seed), slhDsaParameters))
        val private = generator.generateKeyPair().private as SLHDSAPrivateKeyParameters
        val secret = private.encoded
        try {
            return SecretKey(Algorithm.SLH_DSA, keyId, secret)
        } finally {
            secret.fill(0)
        }
    }

    /** The seed a key was made from: 32 bytes for Ed25519, 48 for SLH-DSA. */
    fun seedOf(key: SecretKey): ByteArray = when (key.algorithm) {
        Algorithm.ED25519 -> key.secret.copyOfRange(0, 32)
        Algorithm.SLH_DSA -> key.secret.copyOfRange(0, SLH_DSA_SEED_BYTES)
    }

    /** The key for [seed] of either kind, by its length. */
    fun fromSeed(algorithm: Algorithm, seed: ByteArray, keyId: ByteArray): SecretKey = when (algorithm) {
        Algorithm.ED25519 -> ed25519FromSeed(seed, keyId)
        Algorithm.SLH_DSA -> slhDsaFromSeed(seed, keyId)
    }

    /** Hands the key generator the seed's three parts, in the order it asks for them. */
    private class SeedRandom(seed: ByteArray) : SecureRandom() {
        private val bytes = seed.copyOf()
        private var at = 0

        override fun nextBytes(out: ByteArray) {
            check(at + out.size <= bytes.size) { "the seed is used up" }
            System.arraycopy(bytes, at, out, 0, out.size)
            at += out.size
            if (at == bytes.size) bytes.fill(0)
        }
    }

    /** A new Ed25519 key with a random key id. */
    fun generateEd25519(random: SecureRandom = SecureRandom()): SecretKey {
        val seed = ByteArray(32).also(random::nextBytes)
        val keyId = ByteArray(KEY_ID_BYTES).also(random::nextBytes)
        try {
            return ed25519FromSeed(seed, keyId)
        } finally {
            seed.fill(0)
        }
    }

    /** The Ed25519 key for a 32-byte seed, in libsodium's 64-byte layout (seed, then public key). */
    fun ed25519FromSeed(seed: ByteArray, keyId: ByteArray): SecretKey {
        require(seed.size == 32) { "an Ed25519 seed is 32 bytes" }
        val public = Ed25519PrivateKeyParameters(seed, 0).generatePublicKey().encoded
        return SecretKey(Algorithm.ED25519, keyId, seed + public)
    }

    // endregion

    // region Signatures

    class Signature(
        val format: SignatureFormat,
        keyId: ByteArray,
        signature: ByteArray,
        val trustedComment: String,
        globalSignature: ByteArray?,
        val untrustedComment: String,
    ) {
        val keyId: ByteArray = keyId.copyOf()
        val signature: ByteArray = signature.copyOf()
        val globalSignature: ByteArray? = globalSignature?.copyOf()

        val keyIdHex: String get() = keyIdHex(keyId)

        /** The contents of a `.minisig` or `.minisig2` file. */
        fun toFileText(): String = buildString {
            append(COMMENT_PREFIX).append(oneLine(untrustedComment)).append('\n')
            append(b64(format.tag.toByteArray(Charsets.US_ASCII) + keyId + signature)).append('\n')
            append(TRUSTED_COMMENT_PREFIX).append(trustedComment).append('\n')
            globalSignature?.let { append(b64(it)).append('\n') }
        }
    }

    /** A signature file's text. */
    fun parseSignature(text: String): Signature {
        val lines = text.split('\n').map { it.removeSuffix("\r") }
        if (lines.size < 3) throw malformed("a signature file has at least three lines")
        if (!lines[0].startsWith(COMMENT_PREFIX)) throw malformed("the first line should start with \"$COMMENT_PREFIX\"")
        val bytes = unb64(lines[1], "signature")
        if (bytes.size < 2 + KEY_ID_BYTES + ED25519_SIGNATURE_BYTES) throw malformed("the signature is cut short or damaged")
        val tag = String(bytes, 0, 2, Charsets.ISO_8859_1)
        val sigFormat = SignatureFormat.entries.firstOrNull { it.tag == tag }
            ?: throw MinisignException(MinisignException.Reason.UNSUPPORTED, "unsupported signature algorithm")
        val expected = 2 + KEY_ID_BYTES +
            if (sigFormat == SignatureFormat.SLH_DSA) SLH_DSA_SIGNATURE_BYTES else ED25519_SIGNATURE_BYTES
        if (bytes.size != expected) throw malformed("the signature is cut short or damaged")
        if (!lines[2].startsWith(TRUSTED_COMMENT_PREFIX)) {
            throw malformed("the third line should start with \"$TRUSTED_COMMENT_PREFIX\"")
        }
        val trusted = lines[2].substring(TRUSTED_COMMENT_PREFIX.length)
        requireTrustedComment(trusted)
        val global = if (sigFormat == SignatureFormat.SLH_DSA) {
            null // The signature covers the trusted comment itself.
        } else {
            val line = lines.getOrNull(3)?.takeIf { it.isNotEmpty() } ?: throw malformed("the comment signature is missing")
            unb64(line, "comment signature").also {
                if (it.size != ED25519_SIGNATURE_BYTES) throw malformed("the comment signature is cut short or damaged")
            }
        }
        return Signature(
            format = sigFormat,
            keyId = bytes.copyOfRange(2, 2 + KEY_ID_BYTES),
            signature = bytes.copyOfRange(2 + KEY_ID_BYTES, bytes.size),
            trustedComment = trusted,
            globalSignature = global,
            untrustedComment = lines[0].substring(COMMENT_PREFIX.length),
        )
    }

    /** BLAKE2b-512 of a whole stream: what a pre-hashed Ed25519 signature signs. */
    fun prehash(input: InputStream): ByteArray {
        val digest = Blake2bDigest(512)
        val buffer = ByteArray(64 * 1024)
        while (true) {
            val n = input.read(buffer)
            if (n < 0) break
            digest.update(buffer, 0, n)
        }
        return ByteArray(64).also { digest.doFinal(it, 0) }
    }

    /** SHA-256 of a whole stream: what an SLH-DSA signature covers, before its trusted comment. */
    fun sha256(input: InputStream): ByteArray {
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(64 * 1024)
        while (true) {
            val n = input.read(buffer)
            if (n < 0) break
            digest.update(buffer, 0, n)
        }
        return digest.digest()
    }

    /** The trusted comment minisign writes by default: tab-separated, with `hashed` unless legacy. */
    fun defaultTrustedComment(fileName: String, unixSeconds: Long, legacy: Boolean = false): String {
        val name = fileName.filter { it != '\t' && it != '\n' && it != '\r' }
        return "timestamp:$unixSeconds\tfile:$name" + if (legacy) "" else "\thashed"
    }

    /**
     * Sign with an Ed25519 key, pre-hashed: [prehash] is [prehash] of the file. Returns the
     * signature with its global signature over the trusted comment.
     */
    fun signEd25519(
        key: SecretKey,
        prehash: ByteArray,
        trustedComment: String,
        untrustedComment: String = "signature from minisign secret key",
    ): Signature {
        require(key.algorithm == Algorithm.ED25519) { "not an Ed25519 key" }
        require(prehash.size == 64) { "the pre-hash is BLAKE2b-512, 64 bytes" }
        requireTrustedComment(trustedComment)
        val seed = key.secret.copyOfRange(0, 32)
        try {
            val private = Ed25519PrivateKeyParameters(seed, 0)
            val signature = ed25519Sign(private, prehash)
            val global = ed25519Sign(private, signature + trustedComment.toByteArray(Charsets.UTF_8))
            return Signature(SignatureFormat.ED25519_PREHASHED, key.keyId, signature, trustedComment, global, untrustedComment)
        } finally {
            seed.fill(0)
        }
    }

    /**
     * Sign with an SLH-DSA key (Minisign 2): [fileSha256] is [sha256] of the file. The signature
     * covers it and the trusted comment together, so there is no global signature. Hedged: each
     * signature takes 16 bytes from [random], and two signatures of one file differ.
     */
    fun signSlhDsa(
        key: SecretKey,
        fileSha256: ByteArray,
        trustedComment: String,
        untrustedComment: String = "signature from minisign2 secret key",
        random: SecureRandom = SecureRandom(),
    ): Signature {
        require(key.algorithm == Algorithm.SLH_DSA) { "not an SLH-DSA key" }
        require(fileSha256.size == 32) { "the file hash is SHA-256, 32 bytes" }
        requireTrustedComment(trustedComment)
        val private = SLHDSAPrivateKeyParameters(slhDsaParameters, key.secret)
        val signer = SLHDSASigner()
        signer.init(true, ParametersWithContext(ParametersWithRandom(private, random), slhDsaContext))
        val signature = signer.generateSignature(fileSha256 + trustedComment.toByteArray(Charsets.UTF_8))
        return Signature(SignatureFormat.SLH_DSA, key.keyId, signature, trustedComment, null, untrustedComment)
    }

    /** Sign with a key of either kind, given both digests' makers; only the one needed is called. */
    fun sign(
        key: SecretKey,
        trustedComment: String,
        prehash: () -> ByteArray,
        sha256: () -> ByteArray,
    ): Signature = when (key.algorithm) {
        Algorithm.ED25519 -> signEd25519(key, prehash(), trustedComment)
        Algorithm.SLH_DSA -> signSlhDsa(key, sha256(), trustedComment)
    }

    private fun slhDsaVerify(publicKey: PublicKey, signature: Signature, fileSha256: ByteArray): Boolean {
        if (fileSha256.size != 32) return false
        return try {
            val verifier = SLHDSASigner()
            verifier.init(false, ParametersWithContext(SLHDSAPublicKeyParameters(slhDsaParameters, publicKey.key), slhDsaContext))
            verifier.verifySignature(fileSha256 + signature.trustedComment.toByteArray(Charsets.UTF_8), signature.signature)
        } catch (e: RuntimeException) {
            false
        }
    }

    enum class Verdict {
        /** The signature and its trusted comment are both good for this key. */
        VALID,
        /** The signature names another key id, or the other kind of key. */
        WRONG_KEY,
        /** The file isn't the one that was signed, or the signature is forged. */
        BAD_SIGNATURE,
        /** The file matches but the trusted comment was changed. */
        BAD_COMMENT,
        /** A legacy signature, with [verify] told not to accept those. */
        LEGACY_REFUSED,
        /** A signature this build can't check. None since RC3; kept so callers stay total. */
        UNSUPPORTED,
    }

    /**
     * Check [signature] against [publicKey]. [prehash] gives BLAKE2b-512 of the file and is
     * called for a pre-hashed signature; [wholeFile] gives the file's bytes and is called only
     * for a legacy one, which minisign itself refuses unless asked ([allowLegacy]); [sha256] gives
     * SHA-256 of the file and is called for an SLH-DSA one.
     *
     * An SLH-DSA signature covers the file and the trusted comment together, so a changed
     * comment can't be told from a changed file: both give [Verdict.BAD_SIGNATURE].
     *
     * The key id is a label, not part of what is signed. minisign refuses a key whose id differs
     * from the signature's, and so does this by default; with [checkKeyId] false the id is not
     * compared, for a key the user picked by hand, and only the signature decides.
     */
    fun verify(
        publicKey: PublicKey,
        signature: Signature,
        prehash: () -> ByteArray,
        wholeFile: () -> ByteArray,
        allowLegacy: Boolean = false,
        checkKeyId: Boolean = true,
        sha256: () -> ByteArray = { throw IllegalStateException("an SLH-DSA signature needs the file's SHA-256") },
    ): Verdict {
        if (signature.format == SignatureFormat.ED25519_LEGACY && !allowLegacy) return Verdict.LEGACY_REFUSED
        if (signature.format.algorithm != publicKey.algorithm) return Verdict.WRONG_KEY
        if (checkKeyId && !signature.keyId.contentEquals(publicKey.keyId)) return Verdict.WRONG_KEY
        if (signature.format == SignatureFormat.SLH_DSA) {
            return if (slhDsaVerify(publicKey, signature, sha256())) Verdict.VALID else Verdict.BAD_SIGNATURE
        }
        val public = try {
            Ed25519PublicKeyParameters(publicKey.key, 0)
        } catch (e: IllegalArgumentException) {
            return Verdict.BAD_SIGNATURE
        }
        val message = if (signature.format == SignatureFormat.ED25519_PREHASHED) prehash() else wholeFile()
        if (!ed25519Verify(public, message, signature.signature)) return Verdict.BAD_SIGNATURE
        val global = signature.globalSignature ?: return Verdict.BAD_COMMENT
        val covered = signature.signature + signature.trustedComment.toByteArray(Charsets.UTF_8)
        return if (ed25519Verify(public, covered, global)) Verdict.VALID else Verdict.BAD_COMMENT
    }

    /** Throws [MinisignException] (COMMENT) unless [comment] is one a signature can carry. */
    fun requireTrustedComment(comment: String) {
        val bytes = comment.toByteArray(Charsets.UTF_8)
        if (bytes.size > TRUSTED_COMMENT_MAX_BYTES) {
            throw MinisignException(MinisignException.Reason.COMMENT, "the trusted comment is too long")
        }
        if (!isPrintable(comment)) {
            throw MinisignException(MinisignException.Reason.COMMENT, "the trusted comment must be one line of printable text")
        }
    }

    /** One line of text: tabs and printable characters, no other control characters. */
    fun isPrintable(text: String): Boolean {
        val encoder = Charsets.UTF_8.newEncoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
        try {
            encoder.encode(java.nio.CharBuffer.wrap(text))
        } catch (e: CharacterCodingException) {
            return false // A lone surrogate: not text.
        }
        var i = 0
        while (i < text.length) {
            val c = text.codePointAt(i)
            i += Character.charCount(c)
            if (c == '\t'.code) continue
            if (c < 0x20 || c == 0x7f) return false
            if (c in 0x80..0x9f) return false
            if (c == 0x2028 || c == 0x2029) return false
        }
        return true
    }

    // endregion

    // region Helpers

    private fun ed25519Sign(key: Ed25519PrivateKeyParameters, message: ByteArray): ByteArray {
        val signer = Ed25519Signer()
        signer.init(true, key)
        signer.update(message, 0, message.size)
        return signer.generateSignature()
    }

    private fun ed25519Verify(key: Ed25519PublicKeyParameters, message: ByteArray, signature: ByteArray): Boolean {
        val verifier = Ed25519Signer()
        verifier.init(false, key)
        verifier.update(message, 0, message.size)
        return try {
            verifier.verifySignature(signature)
        } catch (e: RuntimeException) {
            false
        }
    }

    private fun blake2b(length: Int, vararg parts: ByteArray): ByteArray {
        val digest = Blake2bDigest(length * 8)
        for (part in parts) digest.update(part, 0, part.size)
        return ByteArray(length).also { digest.doFinal(it, 0) }
    }

    private fun keyIdHex(keyId: ByteArray): String =
        "%016X".format(ByteBuffer.wrap(keyId).order(ByteOrder.LITTLE_ENDIAN).long)

    /** The lines that aren't comments or blank: a pasted bare key has just the one. */
    private fun payloadLines(text: String): List<String> =
        text.split('\n').map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith(COMMENT_PREFIX) }

    private fun commentOf(text: String): String? =
        text.split('\n').map { it.removeSuffix("\r") }.firstOrNull { it.startsWith(COMMENT_PREFIX) }
            ?.substring(COMMENT_PREFIX.length)

    private fun oneLine(comment: String): String = comment.filter { it != '\n' && it != '\r' }

    private fun b64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)

    private fun unb64(line: String, what: String): ByteArray = try {
        Base64.getDecoder().decode(line.trim())
    } catch (e: IllegalArgumentException) {
        throw malformed("the $what isn't valid base64")
    }

    private fun malformed(message: String) = MinisignException(MinisignException.Reason.FORMAT, message)

    // endregion
}
