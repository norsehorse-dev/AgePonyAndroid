package com.agepony.core.fido

/**
 * The CTAP2 `hmac-secret` extension (5.3.0), which age-plugin-fido2-hmac builds on: the
 * authenticator returns HMAC-SHA-256(CredRandom, salt) for a credential made with the
 * extension enabled. CredRandom is a per-credential secret that never leaves the key, and it
 * is a different one when the assertion is made with user verification (a PIN), so "with PIN"
 * and "without PIN" give unrelated outputs for the same credential and salt.
 *
 * The salt and the output travel encrypted under the PIN protocol's shared secret, whether or
 * not a PIN is used. With protocol one:
 *
 *     saltEnc  = AES-256-CBC(sharedSecret, IV = 0, salt)        32 bytes for one salt
 *     saltAuth = HMAC-SHA-256(sharedSecret, saltEnc)[:16]
 *     output   = AES-256-CBC-decrypt(sharedSecret, IV = 0, extension output)
 *
 * The request is `{1: platform keyAgreement key, 2: saltEnc, 3: saltAuth}` under the name
 * "hmac-secret" in getAssertion's extensions; the answer is a byte string under the same name
 * in the authenticator data's extension outputs.
 */
object HmacSecret {
    const val EXTENSION = "hmac-secret"
    const val SALT_SIZE = 32
    const val OUTPUT_SIZE = 32

    /** What goes into getAssertion's extensions for one salt. */
    class Request(val platformKeyAgreement: Map<Any, Any?>, val saltEnc: ByteArray, val saltAuth: ByteArray) {
        fun toCbor(): LinkedHashMap<Any, Any?> {
            val map = LinkedHashMap<Any, Any?>()
            map[1L] = platformKeyAgreement
            map[2L] = saltEnc
            map[3L] = saltAuth
            return map
        }
    }

    /** Wrap [salt] (32 bytes) for the authenticator that [encapsulation] was made against. */
    fun request(encapsulation: PinProtocolV1.Encapsulation, salt: ByteArray): Request {
        require(salt.size == SALT_SIZE) { "hmac-secret salt must be $SALT_SIZE bytes" }
        val saltEnc = PinProtocolV1.encrypt(encapsulation.sharedSecret, salt)
        return Request(encapsulation.platformCose, saltEnc, PinProtocolV1.authenticate(encapsulation.sharedSecret, saltEnc))
    }

    /**
     * The 32-byte output in an assertion's authenticator data, decrypted with [sharedSecret].
     * Throws [Cbor.CborException] when the authenticator returned none: the credential was
     * not made with the extension, or the key doesn't have it.
     */
    fun output(authData: AuthenticatorData.Parsed, sharedSecret: ByteArray): ByteArray {
        val enc = authData.extensions?.get(EXTENSION) as? ByteArray
            ?: throw Cbor.CborException("the security key returned no hmac-secret output")
        if (enc.size != OUTPUT_SIZE) throw Cbor.CborException("unexpected hmac-secret output size ${enc.size}")
        return PinProtocolV1.decrypt(sharedSecret, enc)
    }

    /** True when a makeCredential answer says the new credential has the extension. */
    fun enabled(authData: AuthenticatorData.Parsed): Boolean = authData.extensions?.get(EXTENSION) == true
}
