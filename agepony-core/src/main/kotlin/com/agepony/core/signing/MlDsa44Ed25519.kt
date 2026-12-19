package com.agepony.core.signing

import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.params.ParametersWithContext
import org.bouncycastle.crypto.params.ParametersWithRandom
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPrivateKeyParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPublicKeyParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSASigner
import com.agepony.core.ssh.SSHWire
import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * OpenSSH's `ssh-mldsa44-ed25519` keys (5.4.0 RC3, AgePonyAndroid #23): ML-DSA-44 and Ed25519 as
 * one composite signature, as OpenSSH 10.6 makes them (draft-ietf-sshm-composite-sigs-00,
 * checked against keys and SSHSIG files from `ssh-keygen` 10.6p2 in `src/test/resources/sshmldsa`).
 *
 *     public key   ML-DSA-44 public key (1312) || Ed25519 public key (32)      1344 bytes
 *     private key  ML-DSA-44 seed (32, FIPS 204 KeyGen_internal) || Ed25519 seed (32)
 *     signature    ML-DSA-44 signature (2420) || Ed25519 signature (64)        2484 bytes
 *
 * Both halves sign M' = "CompositeAlgorithmSignatures2025" || "COMPSIG-MLDSA44-Ed25519-SHA512"
 * || 0x00 (empty context) || SHA-512(M), where M is what SSH signs (for SSHSIG, the signed-data
 * blob). ML-DSA signs M' with the label as its context; Ed25519 signs M' as it is. A signature is
 * good only when both halves are. Signing only: age has no recipient for this key type.
 */
object MlDsa44Ed25519 {
    const val KEY_TYPE = "ssh-mldsa44-ed25519"
    const val PUBLIC_KEY_BYTES = 1344
    const val PRIVATE_KEY_BYTES = 64
    const val SIGNATURE_BYTES = 2484
    private const val MLDSA_PUBLIC_BYTES = 1312
    private const val MLDSA_SIGNATURE_BYTES = 2420

    private val parameters: MLDSAParameters = MLDSAParameters.ml_dsa_44
    private val prefix = "CompositeAlgorithmSignatures2025".toByteArray(Charsets.US_ASCII)
    private val label = "COMPSIG-MLDSA44-Ed25519-SHA512".toByteArray(Charsets.US_ASCII)

    /** A new private key: the two 32-byte seeds. */
    fun generate(random: SecureRandom = SecureRandom()): ByteArray = ByteArray(PRIVATE_KEY_BYTES).also(random::nextBytes)

    /** The 1344-byte composite public key the 64 bytes of seeds give. */
    fun publicKey(privateKey: ByteArray): ByteArray {
        require(privateKey.size == PRIVATE_KEY_BYTES) { "an ssh-mldsa44-ed25519 private key is 64 bytes" }
        val mlDsa = MLDSAPrivateKeyParameters(parameters, privateKey.copyOfRange(0, 32)).publicKey
        val ed = Ed25519PrivateKeyParameters(privateKey, 32).generatePublicKey().encoded
        return mlDsa + ed
    }

    /** M' for [message]: what both halves sign. */
    internal fun representative(message: ByteArray): ByteArray =
        prefix + label + byteArrayOf(0) + MessageDigest.getInstance("SHA-512").digest(message)

    /** The composite signature of [message]. The ML-DSA half is hedged with [random]. */
    fun sign(privateKey: ByteArray, message: ByteArray, random: SecureRandom = SecureRandom()): ByteArray {
        require(privateKey.size == PRIVATE_KEY_BYTES) { "an ssh-mldsa44-ed25519 private key is 64 bytes" }
        val m = representative(message)
        val mlSigner = MLDSASigner()
        val mlKey = MLDSAPrivateKeyParameters(parameters, privateKey.copyOfRange(0, 32))
        mlSigner.init(true, ParametersWithContext(ParametersWithRandom(mlKey, random), label))
        mlSigner.update(m, 0, m.size)
        val mlSignature = mlSigner.generateSignature()
        val edSigner = Ed25519Signer()
        edSigner.init(true, Ed25519PrivateKeyParameters(privateKey, 32))
        edSigner.update(m, 0, m.size)
        return mlSignature + edSigner.generateSignature()
    }

    /** Whether [signature] is good for [message] under the 1344-byte [publicKey]: both halves. */
    fun verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean {
        if (publicKey.size != PUBLIC_KEY_BYTES || signature.size != SIGNATURE_BYTES) return false
        val m = representative(message)
        return try {
            val mlVerifier = MLDSASigner()
            mlVerifier.init(
                false,
                ParametersWithContext(MLDSAPublicKeyParameters(parameters, publicKey.copyOfRange(0, MLDSA_PUBLIC_BYTES)), label),
            )
            mlVerifier.update(m, 0, m.size)
            val mlOk = mlVerifier.verifySignature(signature.copyOfRange(0, MLDSA_SIGNATURE_BYTES))
            val edVerifier = Ed25519Signer()
            edVerifier.init(false, Ed25519PublicKeyParameters(publicKey, MLDSA_PUBLIC_BYTES))
            edVerifier.update(m, 0, m.size)
            val edOk = edVerifier.verifySignature(signature.copyOfRange(MLDSA_SIGNATURE_BYTES, SIGNATURE_BYTES))
            mlOk && edOk
        } catch (e: RuntimeException) {
            false
        }
    }

    /** `string "ssh-mldsa44-ed25519" || string composite public key`: the SSH public key blob. */
    fun publicWire(publicKey: ByteArray): ByteArray {
        require(publicKey.size == PUBLIC_KEY_BYTES) { "an ssh-mldsa44-ed25519 public key is 1344 bytes" }
        return wire(publicKey)
    }

    /** `string "ssh-mldsa44-ed25519" || string composite signature`. */
    fun signatureWire(signature: ByteArray): ByteArray {
        require(signature.size == SIGNATURE_BYTES) { "an ssh-mldsa44-ed25519 signature is 2484 bytes" }
        return wire(signature)
    }

    private fun wire(body: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        SSHWire.writeString(out, KEY_TYPE.toByteArray(Charsets.US_ASCII))
        SSHWire.writeString(out, body)
        return out.toByteArray()
    }
}
