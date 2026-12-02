package com.agepony.core.signing

import com.agepony.core.crypto.SHA256
import org.bouncycastle.asn1.ASN1Encodable
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.crypto.params.ECPrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.ParametersWithRandom
import org.bouncycastle.crypto.signers.ECDSASigner
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.SecureRandom

/**
 * 5.2.0: a security key signs from the message hash (SecurityKeyService.signSSHSIGHashed), so
 * the encrypt flows can hash first and take the tap before writing. These pin that the hashed
 * path asks the key to sign the same challenge, and packages the same signature, as the
 * whole-message path does for the same input. The authenticator is simulated in software, as in
 * [SSHSigSkTest].
 */
class SSHSigSkHashedTest {
    private val rng = SecureRandom()
    private val app = SSHSig.SK_APPLICATION_DEFAULT
    private val message = "Meet at noon.\nBring the keys.\n".toByteArray()

    @Test
    fun clientDataHashFromHashMatchesWholeMessage() {
        // What SecurityKeyService sent before 5.2.0: SHA-256 of signed-data built from the message.
        val whole = SHA256.digest(
            SSHSig.signedData(SSHSig.NAMESPACE_AGEPONY, SSHSig.HASH_SHA512, SSHSig.hashMessage(message, SSHSig.HASH_SHA512))
        )
        val hashed = SSHSigner.skClientDataHash(SSHSig.hashMessage(message, SSHSig.HASH_SHA512))
        assertArrayEquals(whole, hashed)

        // A streamed hash gives the same challenge.
        val streamed = SSHSigner.skClientDataHash(SSHSig.hashStream(message.inputStream()))
        assertArrayEquals(whole, streamed)
    }

    @Test
    fun clientDataHashDependsOnNamespace() {
        val h = SSHSig.hashMessage(message, SSHSig.HASH_SHA512)
        assertFalse(
            SSHSigner.skClientDataHash(h, SSHSig.NAMESPACE_AGEPONY)
                .contentEquals(SSHSigner.skClientDataHash(h, SignatureStanza.NAMESPACE_V2))
        )
    }

    @Test
    fun skEd25519HashedAssemblyEqualsWholeMessage() {
        val priv = Ed25519PrivateKeyParameters(ByteArray(32).also { rng.nextBytes(it) }, 0)
        val pub32 = priv.generatePublicKey().encoded
        val hash = SSHSig.hashMessage(message, SSHSig.HASH_SHA512)
        val raw = ed25519Authenticator(priv, SSHSigner.skClientDataHash(hash), flags = 0x01, counter = 7)

        val whole = SSHSigner.assembleSkEd25519(pub32, raw, 0x01, 7, message, app)
        val hashed = SSHSigner.assembleSkEd25519Hashed(pub32, raw, 0x01, 7, hash, app)
        assertEquals(whole, hashed)
        assertTrue(SSHSigVerifier.isValid(hashed.toByteArray(), message))
        assertFalse(SSHSigVerifier.isValid(hashed.toByteArray(), "Meet at noon.\r\nBring the keys.\r\n".toByteArray()))
    }

    @Test
    fun skEcdsaHashedAssemblyEqualsWholeMessage() {
        val d = randomScalar()
        val q = SSHSigner.publicPointFromScalar(d)
        val hash = SSHSig.hashMessage(message, SSHSig.HASH_SHA512)
        val der = ecdsaAuthenticator(d, SSHSigner.skClientDataHash(hash), flags = 0x05, counter = 42)

        val whole = SSHSigner.assembleSkEcdsaP256(q, der, 0x05, 42, message, app)
        val hashed = SSHSigner.assembleSkEcdsaP256Hashed(q, der, 0x05, 42, hash, app)
        assertEquals(whole, hashed)
        assertTrue(SSHSigVerifier.isValid(hashed.toByteArray(), message))
    }

    @Test
    fun hashedAssemblyUnderTheStanzaNamespaceVerifiesHashed() {
        // The encrypt flows sign a v2 message hash under agepony.com/sig v2's namespace.
        val priv = Ed25519PrivateKeyParameters(ByteArray(32).also { rng.nextBytes(it) }, 0)
        val pub32 = priv.generatePublicKey().encoded
        val hash = SSHSig.hashMessage("v2 message".toByteArray(), SSHSig.HASH_SHA512)
        val ns = SignatureStanza.NAMESPACE_V2
        val raw = ed25519Authenticator(priv, SSHSigner.skClientDataHash(hash, ns), 0x01, 1)
        val armored = SSHSigner.assembleSkEd25519Hashed(pub32, raw, 0x01, 1, hash, app, ns)
        val result = SSHSigVerifier.verifyHashed(armored.toByteArray(), ns) { hash }
        assertTrue(result.valid)
        assertEquals(true, result.userPresent)
    }

    @Test
    fun hashedAssemblyRefusesASignatureOverAnotherHash() {
        val priv = Ed25519PrivateKeyParameters(ByteArray(32).also { rng.nextBytes(it) }, 0)
        val pub32 = priv.generatePublicKey().encoded
        val signedHash = SSHSig.hashMessage("one".toByteArray(), SSHSig.HASH_SHA512)
        val otherHash = SSHSig.hashMessage("two".toByteArray(), SSHSig.HASH_SHA512)
        val raw = ed25519Authenticator(priv, SSHSigner.skClientDataHash(signedHash), 0x01, 1)
        assertThrows(SSHSigner.SSHSignerException::class.java) {
            SSHSigner.assembleSkEd25519Hashed(pub32, raw, 0x01, 1, otherHash, app)
        }
    }

    // --- authenticator simulation ---

    /** FIDO message: SHA-256(app) || flags || counter || clientDataHash. */
    private fun authenticatorMessage(clientDataHash: ByteArray, flags: Int, counter: Int): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(SHA256.digest(app.toByteArray(Charsets.UTF_8)))
        out.write(flags and 0xff)
        SSHSig.writeUInt32(out, counter)
        out.write(clientDataHash)
        return out.toByteArray()
    }

    private fun ed25519Authenticator(
        priv: Ed25519PrivateKeyParameters,
        clientDataHash: ByteArray,
        flags: Int,
        counter: Int,
    ): ByteArray {
        val msg = authenticatorMessage(clientDataHash, flags, counter)
        val signer = Ed25519Signer()
        signer.init(true, priv)
        signer.update(msg, 0, msg.size)
        return signer.generateSignature()
    }

    private fun ecdsaAuthenticator(d: BigInteger, clientDataHash: ByteArray, flags: Int, counter: Int): ByteArray {
        val digest = SHA256.digest(authenticatorMessage(clientDataHash, flags, counter))
        val signer = ECDSASigner()
        signer.init(true, ParametersWithRandom(ECPrivateKeyParameters(d, SSHSigner.p256Domain()), rng))
        val sig = signer.generateSignature(digest)
        return DERSequence(arrayOf<ASN1Encodable>(ASN1Integer(sig[0]), ASN1Integer(sig[1]))).getEncoded("DER")
    }

    private fun randomScalar(): BigInteger {
        val n = SSHSigner.p256Domain().n
        while (true) {
            val d = BigInteger(n.bitLength(), rng)
            if (d.signum() > 0 && d < n) return d
        }
    }
}
