package com.agepony.core.crypto

import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator
import org.bouncycastle.crypto.generators.SCrypt
import org.bouncycastle.crypto.params.KeyParameter

/**
 * scrypt KDF wrapper.
 *
 * age uses scrypt for the passphrase recipient ("scrypt stanza") with:
 *   - r = 8, p = 1
 *   - N = 2^workfactor (workfactor stored in the stanza args; default 18 → N=262144)
 *   - salt = "age-encryption.org/v1/scrypt" || random_16B
 *   - dkLen = 32
 */
object Scrypt {
    /**
     * Bytes scrypt allocates for these parameters, in one block: 128 * N * r.
     *
     * At age's default work factor 18 with r=8 that is 256 MiB, whatever the size of the file
     * being encrypted. This is why a passphrase encrypt can fail on a device where a recipient
     * encrypt of the very same file succeeds.
     */
    fun memoryBytes(n: Int, r: Int): Long = 128L * n * r

    fun derive(passphrase: ByteArray, salt: ByteArray, n: Int, r: Int, p: Int, length: Int): ByteArray {
        require(n > 0 && (n and (n - 1)) == 0) { "N must be a positive power of 2" }
        return SCrypt.generate(passphrase, salt, n, r, p, length)
    }

    /**
     * The memory-hard middle of scrypt (ROMix), for [deriveWith]: mixes the `p` blocks of
     * `128 * r` bytes in [block] in place with N = 2^logN. Throws when it can't get the memory.
     */
    fun interface Mixer {
        fun mix(block: ByteArray, logN: Int, r: Int, p: Int)
    }

    /**
     * scrypt with the memory-hard part done by [mixer] (5.4.0), so the app can run that part in
     * native memory outside the Java heap: a secret key written by minisign needs a 1 GiB block.
     * The password only goes through PBKDF2-HMAC-SHA256, here, on either side of the mixing.
     * Same output as [derive] for the same parameters.
     */
    fun deriveWith(passphrase: ByteArray, salt: ByteArray, logN: Int, r: Int, p: Int, length: Int, mixer: Mixer): ByteArray {
        require(logN in 1..30) { "N out of range" }
        require(r in 1..64 && p in 1..1024) { "r or p out of range" }
        val block = pbkdf2(passphrase, salt, 128 * r * p)
        try {
            mixer.mix(block, logN, r, p)
            return pbkdf2(passphrase, block, length)
        } finally {
            block.fill(0)
        }
    }

    /** PBKDF2-HMAC-SHA256 with one iteration, as scrypt uses it. */
    private fun pbkdf2(passphrase: ByteArray, salt: ByteArray, length: Int): ByteArray {
        val generator = PKCS5S2ParametersGenerator(SHA256Digest())
        generator.init(passphrase, salt, 1)
        return (generator.generateDerivedMacParameters(length * 8) as KeyParameter).key
    }
}
