package com.agepony.core.ssh

import com.agepony.core.crypto.AESCTR
import com.agepony.core.crypto.BcryptPBKDF
import com.agepony.core.signing.MlDsa44Ed25519
import java.io.ByteArrayOutputStream
import java.security.SecureRandom
import java.util.Base64

/**
 * Writes OpenSSH private key files (`openssh-key-v1`), for keys AgePony makes and lets leave the
 * app (5.4.0 RC3: `ssh-mldsa44-ed25519`). With a passphrase the private section is encrypted the
 * way `ssh-keygen` does it: bcrypt_pbkdf (16-byte salt, [DEFAULT_ROUNDS]) gives an AES-256-CTR key
 * and IV, and the section is padded to the cipher's 16-byte block. Without one the section is in
 * the clear and padded to 8. [OpenSSHPrivateKey.parse] reads what this writes, as does ssh.
 */
object OpenSSHKeyWriter {
    /** ssh-keygen's own default. */
    const val DEFAULT_ROUNDS = 16

    private val MAGIC = "openssh-key-v1\u0000".toByteArray(Charsets.US_ASCII)
    private const val LINE_LENGTH = 70

    /** An `ssh-mldsa44-ed25519` key file: [publicKey] is the 1344-byte composite key, [privateKey] the 64 bytes of seeds. */
    fun mlDsa44Ed25519(
        publicKey: ByteArray,
        privateKey: ByteArray,
        comment: String?,
        passphrase: String?,
        rounds: Int = DEFAULT_ROUNDS,
        random: SecureRandom = SecureRandom(),
    ): String {
        require(publicKey.size == MlDsa44Ed25519.PUBLIC_KEY_BYTES) { "the public key is 1344 bytes" }
        require(privateKey.size == MlDsa44Ed25519.PRIVATE_KEY_BYTES) { "the private key is 64 bytes" }
        val type = MlDsa44Ed25519.KEY_TYPE.toByteArray(Charsets.US_ASCII)
        val body = ByteArrayOutputStream()
        SSHWire.writeString(body, type)
        SSHWire.writeString(body, publicKey)
        SSHWire.writeString(body, privateKey)
        SSHWire.writeString(body, (comment ?: "").toByteArray(Charsets.UTF_8))
        return write(MlDsa44Ed25519.publicWire(publicKey), body.toByteArray(), passphrase, rounds, random)
    }

    private fun write(publicBlob: ByteArray, keyBody: ByteArray, passphrase: String?, rounds: Int, random: SecureRandom): String {
        val encrypted = !passphrase.isNullOrEmpty()
        val block = if (encrypted) 16 else 8
        val check = ByteArray(4).also(random::nextBytes)
        val section = ByteArrayOutputStream()
        section.write(check)
        section.write(check)
        section.write(keyBody)
        var pad = 1
        while (section.size() % block != 0) section.write(pad++)
        var private = section.toByteArray()

        val kdfOptions = ByteArrayOutputStream()
        if (encrypted) {
            val salt = ByteArray(16).also(random::nextBytes)
            SSHWire.writeString(kdfOptions, salt)
            kdfOptions.write(byteArrayOf((rounds ushr 24).toByte(), (rounds ushr 16).toByte(), (rounds ushr 8).toByte(), rounds.toByte()))
            val derived = BcryptPBKDF.derive(passphrase!!.toByteArray(Charsets.UTF_8), salt, rounds, 48)
            try {
                val plain = private
                private = AESCTR.encrypt(derived.copyOfRange(0, 32), derived.copyOfRange(32, 48), plain)
                plain.fill(0)
            } finally {
                derived.fill(0)
            }
        }

        val out = ByteArrayOutputStream()
        out.write(MAGIC)
        SSHWire.writeString(out, (if (encrypted) OpenSSHPrivateKey.CIPHER_AES256_CTR else OpenSSHPrivateKey.CIPHER_NONE).toByteArray(Charsets.US_ASCII))
        SSHWire.writeString(out, (if (encrypted) OpenSSHPrivateKey.KDF_BCRYPT else OpenSSHPrivateKey.KDF_NONE).toByteArray(Charsets.US_ASCII))
        SSHWire.writeString(out, kdfOptions.toByteArray())
        out.write(byteArrayOf(0, 0, 0, 1))
        SSHWire.writeString(out, publicBlob)
        SSHWire.writeString(out, private)
        val text = Base64.getEncoder().encodeToString(out.toByteArray()).chunked(LINE_LENGTH).joinToString("\n")
        return "${OpenSSHPrivateKey.BEGIN_MARKER}\n$text\n${OpenSSHPrivateKey.END_MARKER}\n"
    }

    /** The `.pub` line: `ssh-mldsa44-ed25519 BASE64 comment`. */
    fun mlDsa44Ed25519PublicLine(publicKey: ByteArray, comment: String?): String {
        val line = MlDsa44Ed25519.KEY_TYPE + " " + Base64.getEncoder().encodeToString(MlDsa44Ed25519.publicWire(publicKey))
        val c = comment?.trim().orEmpty()
        return if (c.isEmpty()) line else "$line $c"
    }
}
