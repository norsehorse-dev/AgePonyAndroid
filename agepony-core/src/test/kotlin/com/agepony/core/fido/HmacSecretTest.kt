package com.agepony.core.fido

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.math.BigInteger
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * The hmac-secret extension (5.3.0). The platform key, the authenticator's keyAgreement key
 * and the shared secret are the python-fido2 PinProtocolV1 vectors [PinProtocolV1Test] uses;
 * the authenticator's half is played here.
 */
class HmacSecretTest {
    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }
    private fun unhex(s: String) = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

    private val platformPrivate = BigInteger("2222222222222222222222222222222222222222222222222222222222222222", 16)
    private val sharedSecret = unhex("98f5bf15dbc72627acd9a8ab61ce21349ea3496d79136adf08ad381cc9c0fa25")
    private val salt = ByteArray(32) { (it + 1).toByte() }
    private val credRandom = ByteArray(32) { 0x5a }

    private fun encapsulation() = PinProtocolV1.Encapsulation(PinProtocolV1.platformCose(platformPrivate), sharedSecret)

    private fun hmac(key: ByteArray, data: ByteArray): ByteArray =
        Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(key, "HmacSHA256")) }.doFinal(data)

    /** Authenticator data for an assertion: header, then extension outputs when given. */
    private fun authData(extensions: Map<Any, Any?>?, attested: Boolean = false): ByteArray {
        var flags = AuthenticatorData.FLAG_UP
        if (extensions != null) flags = flags or AuthenticatorData.FLAG_ED
        var out = ByteArray(32) { 9 } + byteArrayOf(flags.toByte()) + byteArrayOf(0, 0, 0, 7)
        if (attested) {
            out[32] = (flags or AuthenticatorData.FLAG_AT).toByte()
            val cose = CoseKey.encodePlatformEc2(ByteArray(32) { 1 }, ByteArray(32) { 2 }, alg = -7L)
            out = out + ByteArray(16) + byteArrayOf(0, 4) + byteArrayOf(1, 2, 3, 4) + cose
        }
        if (extensions != null) out += Cbor.encode(extensions)
        return out
    }

    @Test
    fun wrapsTheSaltForTheKey() {
        val request = HmacSecret.request(encapsulation(), salt)
        assertEquals(32, request.saltEnc.size)
        assertEquals(16, request.saltAuth.size)
        assertArrayEquals(salt, PinProtocolV1.decrypt(sharedSecret, request.saltEnc))
        assertArrayEquals(hmac(sharedSecret, request.saltEnc).copyOf(16), request.saltAuth)
        val cbor = request.toCbor()
        assertEquals(listOf<Any>(1L, 2L, 3L), cbor.keys.toList())
        assertThrows<IllegalArgumentException> { HmacSecret.request(encapsulation(), ByteArray(31)) }
    }

    @Test
    fun getAssertionCarriesTheExtension() {
        val request = HmacSecret.request(encapsulation(), salt)
        val bytes = Ctap2.buildGetAssertion("age-encryption.org", ByteArray(32), listOf(byteArrayOf(1, 2, 3)), hmacSecret = request)
        assertEquals(0x02, bytes[0].toInt())
        val map = Cbor.asMap(Cbor.decode(bytes.copyOfRange(1, bytes.size)))
        val ext = map[4L] as Map<*, *>
        val inner = Cbor.asMap(ext["hmac-secret"])
        assertArrayEquals(request.saltEnc, Cbor.asBytes(inner[2L]))
        assertArrayEquals(request.saltAuth, Cbor.asBytes(inner[3L]))
        val cose = Cbor.asMap(inner[1L])
        assertEquals(CoseKey.KTY_EC2, Cbor.asLong(cose[CoseKey.KTY]))
        // Without the extension the request is what it was before.
        val plain = Cbor.asMap(Cbor.decode(Ctap2.buildGetAssertion("age-encryption.org", ByteArray(32), listOf(byteArrayOf(1, 2, 3))).let { it.copyOfRange(1, it.size) }))
        assertNull(plain[4L])
    }

    @Test
    fun makeCredentialAsksForTheExtension() {
        val bytes = Ctap2.buildMakeCredential(
            ByteArray(32), "age-encryption.org", ByteArray(32) { 3 }, "user", listOf(-7L), residentKey = false, hmacSecret = true,
        )
        val map = Cbor.asMap(Cbor.decode(bytes.copyOfRange(1, bytes.size)))
        assertEquals(true, (map[6L] as Map<*, *>)["hmac-secret"])
        val plain = Ctap2.buildMakeCredential(ByteArray(32), "age-encryption.org", ByteArray(32) { 3 }, "user", listOf(-7L), residentKey = false)
        assertNull(Cbor.asMap(Cbor.decode(plain.copyOfRange(1, plain.size)))[6L])
    }

    @Test
    fun readsTheOutputTheKeySendsBack() {
        val request = HmacSecret.request(encapsulation(), salt)
        // The authenticator: decrypt the salt, HMAC it with CredRandom, encrypt the result.
        val output = hmac(credRandom, PinProtocolV1.decrypt(sharedSecret, request.saltEnc))
        val parsed = AuthenticatorData.parse(authData(mapOf("hmac-secret" to PinProtocolV1.encrypt(sharedSecret, output))))
        assertArrayEquals(output, HmacSecret.output(parsed, sharedSecret))
        assertEquals(hex(hmac(credRandom, salt)), hex(HmacSecret.output(parsed, sharedSecret)))
    }

    @Test
    fun aKeyWithoutTheExtensionIsAnError() {
        assertThrows<Cbor.CborException> { HmacSecret.output(AuthenticatorData.parse(authData(null)), sharedSecret) }
        assertThrows<Cbor.CborException> {
            HmacSecret.output(AuthenticatorData.parse(authData(mapOf("hmac-secret" to ByteArray(16)))), sharedSecret)
        }
        assertThrows<Cbor.CborException> {
            HmacSecret.output(AuthenticatorData.parse(authData(mapOf("credProtect" to 1L))), sharedSecret)
        }
    }

    @Test
    fun makeCredentialExtensionOutputFollowsTheKey() {
        val made = AuthenticatorData.parse(authData(mapOf("hmac-secret" to true), attested = true))
        assertTrue(made.hasAttestedCredential)
        assertArrayEquals(byteArrayOf(1, 2, 3, 4), made.credentialId)
        assertTrue(HmacSecret.enabled(made))
        assertFalse(HmacSecret.enabled(AuthenticatorData.parse(authData(null, attested = true))))
        assertFalse(HmacSecret.enabled(AuthenticatorData.parse(authData(mapOf("hmac-secret" to false), attested = true))))
    }

    @Test
    fun anEdFlagWithNothingAfterItIsRejected() {
        val bad = authData(null).also { it[32] = (AuthenticatorData.FLAG_UP or AuthenticatorData.FLAG_ED).toByte() }
        assertThrows<Cbor.CborException> { AuthenticatorData.parse(bad) }
    }
}
