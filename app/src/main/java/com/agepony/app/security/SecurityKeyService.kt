package com.agepony.app.security

import androidx.fragment.app.FragmentActivity
import com.agepony.app.security.nfc.SecurityKeyTransport
import com.agepony.app.vault.StoredIdentity
import com.agepony.app.vault.StoredIdentityType
import com.agepony.app.vault.b64d
import com.agepony.app.vault.b64e
import com.agepony.core.fido.Cbor
import com.agepony.core.fido.CoseKey
import com.agepony.core.fido.Ctap2
import com.agepony.core.fido.HmacSecret
import com.agepony.core.fido.PinProtocolV1
import com.agepony.core.recipients.Fido2Hmac
import com.agepony.core.signing.SSHSig
import com.agepony.core.signing.SSHSigner
import java.security.SecureRandom
import java.util.UUID

/**
 * FIDO security-key signing identities, over NFC or with the key plugged into USB-C (5.2.0;
 * [SecurityKeyLink] takes whichever turns up first). [enroll] runs makeCredential to create a
 * resident sk credential and turns the returned public key into an sk SSHSIG identity;
 * [signSSHSIG] runs getAssertion and packages the assertion into an armored SSHSIG via the
 * P1 assemble paths (which self-verify). [signSSHSIGHashed] does the same from a message hash
 * (5.2.0), which is all an SSHSIG covers.
 *
 * Touch / user-presence is the default. If the authenticator demands a PIN it returns CTAP
 * 0x36; when a [pinProvider] is supplied, the clientPin handshake (getKeyAgreement, ECDH,
 * getPinToken) runs inside the same tap and the command is retried with a pinUvAuthParam.
 * A wrong PIN (0x31) re-prompts. With no provider, 0x36 surfaces as [PinRequiredException].
 */
class SecurityKeyService(
    private val activity: FragmentActivity,
    private val pinProvider: PinProvider? = null,
) {
    /**
     * The security key exchange failed. [reason] and [ctapCode] are what the app shows; the
     * message is internal (5.1.0, UI plan U5).
     */
    class SecurityKeyException(
        message: String,
        cause: Throwable? = null,
        val reason: SecurityKeyException.Reason = SecurityKeyException.Reason.BAD_ANSWER,
        val ctapCode: Int? = null,
    ) : Exception(message, cause) {
        enum class Reason { BAD_ANSWER, NO_PIN_SET, KEY_ERROR, NO_HMAC_SECRET }
    }
    class PinRequiredException(message: String = "security key requires a PIN") : Exception(message)
    class WrongPinException(message: String = "Incorrect PIN.") : Exception(message)

    /** Supplies a PIN on demand. [wrongPreviousAttempt] is true when re-prompting after 0x31. */
    fun interface PinProvider {
        suspend fun providePin(wrongPreviousAttempt: Boolean): String?
    }

    private val rng = SecureRandom()

    private companion object {
        const val TRACE_TAG = "AgePonyFido"
    }

    enum class Algorithm(val cose: Long, val type: StoredIdentityType) {
        ED25519(Ctap2.ALG_EDDSA, StoredIdentityType.SK_ED25519),
        ECDSA_P256(Ctap2.ALG_ES256, StoredIdentityType.SK_ECDSA_P256),
    }

    /**
     * Enroll a resident sk credential and return a vault identity. The credentialId is
     * stored as the private material and the sk SSHSIG wire as the public material.
     */
    suspend fun enroll(
        name: String,
        algorithm: Algorithm,
        application: String = Ctap2.APPLICATION_DEFAULT,
        pin: String? = null,
    ): StoredIdentity {
        val clientDataHash = ByteArray(32).also { rng.nextBytes(it) }
        val userId = ByteArray(32).also { rng.nextBytes(it) }

        val result = SecurityKeyLink(activity).withSecurityKey { session ->
            val response = runCommand(session, clientDataHash, pin) { pinUvAuthParam ->
                Ctap2.buildMakeCredential(
                    clientDataHash = clientDataHash,
                    rpId = application,
                    userId = userId,
                    userName = name.ifBlank { "agepony" },
                    algorithms = listOf(algorithm.cose),
                    // Non-resident (key-handle) credential, matching ssh-keygen's default for
                    // sk keys. A resident credential forces user verification on CTAP2.1 keys
                    // (YubiKey 5.7), which returned 0x36 before the PIN could even be requested.
                    // The credentialId is stored as the key handle and replayed via
                    // allowCredentialIds at sign time, so discoverability was never needed.
                    residentKey = false,
                    pinUvAuthParam = pinUvAuthParam,
                    pinUvAuthProtocol = pinUvAuthParam?.let { PinProtocolV1.VERSION },
                )
            }
            Ctap2.parseMakeCredential(response)
        }

        val authData = result.authData
        val credentialId = authData.credentialId
            ?: throw SecurityKeyException("authenticator returned no credentialId")
        val pub = authData.credentialPublicKey
            ?: throw SecurityKeyException("authenticator returned no public key")

        val publicWire = when (pub) {
            is CoseKey.Decoded.Ed25519 -> {
                if (algorithm != Algorithm.ED25519)
                    throw SecurityKeyException("authenticator returned ed25519 for a non-ed25519 request")
                SSHSig.skEd25519PublicWire(pub.raw32, application)
            }
            is CoseKey.Decoded.P256 -> {
                if (algorithm != Algorithm.ECDSA_P256)
                    throw SecurityKeyException("authenticator returned p256 for a non-p256 request")
                SSHSig.skEcdsaP256PublicWire(pub.x963, application)
            }
        }

        return StoredIdentity(
            id = UUID.randomUUID().toString(),
            name = name,
            type = algorithm.type,
            publicKeyB64 = b64e(publicWire),
            privateKeyB64 = b64e(credentialId),
            sshComment = application,
            createdAt = System.currentTimeMillis(),
        )
    }

    /** Sign [message] with an sk identity, returning an armored SSHSIG. */
    suspend fun signSSHSIG(
        identity: StoredIdentity,
        message: ByteArray,
        namespace: String = SSHSig.NAMESPACE_AGEPONY,
        pin: String? = null,
    ): String = signSSHSIGHashed(identity, SSHSig.hashMessage(message, SSHSig.HASH_SHA512), namespace, pin)

    /**
     * Sign an already-computed SHA-512 [messageHash] with an sk identity (5.2.0). SSHSIG covers
     * only the hash, so the getAssertion challenge (SHA-256 of the signed-data blob) is built from
     * it and the result is the same signature [signSSHSIG] makes over the whole message. This is
     * what lets the encrypt flows hash first, take the tap, then write the output.
     */
    suspend fun signSSHSIGHashed(
        identity: StoredIdentity,
        messageHash: ByteArray,
        namespace: String = SSHSig.NAMESPACE_AGEPONY,
        pin: String? = null,
    ): String {
        require(identity.type == StoredIdentityType.SK_ED25519 ||
            identity.type == StoredIdentityType.SK_ECDSA_P256) {
            "not a security-key identity: ${identity.type}"
        }
        val publicWire = b64d(identity.publicKeyB64)
        val credentialId = b64d(identity.privateKeyB64)
        val application = identity.sshComment ?: Ctap2.APPLICATION_DEFAULT

        val clientDataHash = SSHSigner.skClientDataHash(messageHash, namespace, SSHSig.HASH_SHA512)

        val assertion = SecurityKeyLink(activity).withSecurityKey { session ->
            val response = runCommand(session, clientDataHash, pin) { pinUvAuthParam ->
                Ctap2.buildGetAssertion(
                    rpId = application,
                    clientDataHash = clientDataHash,
                    allowCredentialIds = listOf(credentialId),
                    up = true,
                    pinUvAuthParam = pinUvAuthParam,
                    pinUvAuthProtocol = pinUvAuthParam?.let { PinProtocolV1.VERSION },
                )
            }
            Ctap2.parseGetAssertion(response)
        }

        val flags = assertion.authData.flags
        val counter = assertion.authData.signCount.toInt()
        return when (identity.type) {
            StoredIdentityType.SK_ED25519 -> {
                val (pub32, app) = parseSkEd25519(publicWire)
                SSHSigner.assembleSkEd25519Hashed(
                    pub32, assertion.signature, flags, counter, messageHash, app, namespace
                )
            }
            StoredIdentityType.SK_ECDSA_P256 -> {
                val (q65, app) = parseSkEcdsa(publicWire)
                SSHSigner.assembleSkEcdsaP256Hashed(
                    q65, assertion.signature, flags, counter, messageHash, app, namespace
                )
            }
            else -> throw SecurityKeyException("unreachable")
        }
    }

    /**
     * Debug builds only: log each CTAP command's number and status for the fido2-hmac flows
     * (`adb logcat -s AgePonyFido`), to see which step a key refuses. Never the payloads: a
     * request can hold an encrypted PIN hash, an answer a PIN token or a wrapped secret.
     */
    private fun traced(session: CtapSession, label: String): CtapSession {
        val debuggable = activity.applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE != 0
        if (!debuggable) return session
        android.util.Log.d(TRACE_TAG, "$label: ${session.javaClass.simpleName}")
        return object : CtapSession {
            override fun ctap(frame: ByteArray): ByteArray {
                val command = frame.firstOrNull()?.toInt()?.and(0xff) ?: -1
                // clientPin (0x06) says which subcommand in key 2: 2 getKeyAgreement, 5 getPinToken.
                val sub = if (command == 0x06) {
                    runCatching { Cbor.asLong(Cbor.asMap(Cbor.decode(frame.copyOfRange(1, frame.size)))[2L]) }.getOrNull()
                } else {
                    null
                }
                val name = "cmd 0x%02x%s, %d bytes".format(command, sub?.let { " sub $it" } ?: "", frame.size)
                try {
                    val answer = session.ctap(frame)
                    android.util.Log.d(TRACE_TAG, "$label: $name -> ok, ${answer.size} bytes")
                    return answer
                } catch (e: Ctap2.CtapError) {
                    android.util.Log.d(TRACE_TAG, "$label: $name -> CTAP 0x%02x".format(e.code))
                    throw e
                } catch (e: Exception) {
                    android.util.Log.d(TRACE_TAG, "$label: $name -> ${e.javaClass.simpleName}")
                    throw e
                }
            }
        }
    }

    /** A new age-plugin-fido2-hmac credential (5.3.0): what the identity stores, and the secret it gives. */
    class Fido2HmacCreated(val challenge: Fido2Hmac.Challenge, val secret: ByteArray)

    /**
     * The hmac-secret output for [challenge] (5.3.0): one getAssertion for its credential with
     * its salt. The PIN is sent only for a challenge made to need it, because an assertion with
     * user verification answers from a different secret than one without.
     */
    suspend fun hmacSecret(challenge: Fido2Hmac.Challenge, pin: String?): ByteArray {
        if (challenge.requirePin && pin == null) throw PinRequiredException()
        return SecurityKeyLink(activity).withSecurityKey { session ->
            hmacSecretIn(traced(session, "hmac-secret"), challenge, if (challenge.requirePin) pin else null)
        }
    }

    /**
     * Make a credential for age-plugin-fido2-hmac and read its secret once (5.3.0):
     * makeCredential with the hmac-secret extension, non-resident, under the plugin's relying
     * party, then a getAssertion with a fresh salt. [pin] is sent to makeCredential when the key
     * asks for it ([PinRequiredException] says so), and to the assertion only with [requirePin].
     *
     * The two run in separate sessions. Both need user presence, and over NFC a tap counts as
     * presence once: a YubiKey answers a second request in the same tap with 0x34, "power
     * cycle needed", the code it also uses for too many wrong PINs. So after makeCredential over
     * NFC this waits for the key to be lifted ([onLiftKey] true while it waits, for the screen
     * to say so) and the assertion takes a second tap. Over USB it is a touch for each.
     */
    suspend fun createFido2Hmac(requirePin: Boolean, pin: String?, onLiftKey: (Boolean) -> Unit = {}): Fido2HmacCreated {
        if (requirePin && pin == null) throw PinRequiredException()
        val link = SecurityKeyLink(activity)
        val challenge = link.withSecurityKey { session ->
            val made = makeFido2HmacCredential(traced(session, "create, session 1 (makeCredential)"), requirePin, pin)
            if (session is SecurityKeyTransport.Session) {
                onLiftKey(true)
                try {
                    session.awaitRemoval()
                } finally {
                    onLiftKey(false)
                }
            }
            made
        }
        val secret = link.withSecurityKey { session ->
            hmacSecretIn(traced(session, "create, session 2 (getAssertion)"), challenge, if (requirePin) pin else null)
        }
        return Fido2HmacCreated(challenge, secret)
    }

    /** makeCredential for [createFido2Hmac], with a fresh salt for the new credential. */
    private suspend fun makeFido2HmacCredential(session: CtapSession, requirePin: Boolean, pin: String?): Fido2Hmac.Challenge {
        val clientDataHash = ByteArray(32).also { rng.nextBytes(it) }
        val userId = ByteArray(32).also { rng.nextBytes(it) }
        // A random user name, as the plugin writes: nothing on the key says what it is for.
        val userName = b64e(ByteArray(6).also { rng.nextBytes(it) })
        val response = runCommand(session, clientDataHash, pin) { pinUvAuthParam ->
            Ctap2.buildMakeCredential(
                clientDataHash = clientDataHash,
                rpId = Fido2Hmac.RELYING_PARTY,
                userId = userId,
                userName = userName,
                algorithms = listOf(Ctap2.ALG_ES256, Ctap2.ALG_EDDSA),
                residentKey = false,
                pinUvAuthParam = pinUvAuthParam,
                pinUvAuthProtocol = pinUvAuthParam?.let { PinProtocolV1.VERSION },
                hmacSecret = true,
            )
        }
        val credentialId = Ctap2.parseMakeCredential(response).authData.credentialId
            ?: throw SecurityKeyException("authenticator returned no credentialId")
        val salt = ByteArray(Fido2Hmac.SALT_SIZE).also { rng.nextBytes(it) }
        return try {
            Fido2Hmac.Challenge(credentialId, salt, requirePin)
        } catch (e: Fido2Hmac.FormatException) {
            throw SecurityKeyException("unusable credentialId", e)
        }
    }

    /**
     * getAssertion with the hmac-secret extension, in a live session. The key agreement that
     * wraps the salt is the one the PIN handshake uses, so there is one getKeyAgreement either
     * way. A key that sends no output back has no hmac-secret, or the credential was made
     * without it.
     */
    private fun hmacSecretIn(session: CtapSession, challenge: Fido2Hmac.Challenge, pin: String?): ByteArray {
        val clientDataHash = ByteArray(32).also { rng.nextBytes(it) }
        val (enc, response) = try {
            val agreed = PinProtocolV1.encapsulate(Ctap2.parseGetKeyAgreement(session.ctap(Ctap2.buildGetKeyAgreement())))
            val pinUvAuthParam = pin?.let { pinUvAuthParam(session, agreed, it, clientDataHash) }
            agreed to session.ctap(
                Ctap2.buildGetAssertion(
                    rpId = Fido2Hmac.RELYING_PARTY,
                    clientDataHash = clientDataHash,
                    allowCredentialIds = listOf(challenge.credentialId),
                    up = true,
                    pinUvAuthParam = pinUvAuthParam,
                    pinUvAuthProtocol = pinUvAuthParam?.let { PinProtocolV1.VERSION },
                    hmacSecret = HmacSecret.request(agreed, challenge.salt),
                )
            )
        } catch (e: Ctap2.CtapError) {
            throw if (e.code == Ctap2.ERR_PIN_INVALID) WrongPinException() else mapCtapError(e)
        }
        return try {
            HmacSecret.output(Ctap2.parseGetAssertion(response).authData, enc.sharedSecret)
        } catch (e: Cbor.CborException) {
            throw SecurityKeyException("no hmac-secret output", e, SecurityKeyException.Reason.NO_HMAC_SECRET)
        }
    }

    /**
     * Run a CTAP command, handling clientPin. [build] produces the request given an
     * optional pinUvAuthParam. On the first attempt no PIN is sent; if the authenticator
     * returns 0x36 and a [pinProvider] exists, the PIN token is obtained in this same
     * session and [build] is retried with a pinUvAuthParam over [clientDataHash]. A wrong
     * PIN (0x31) re-prompts.
     */
    private suspend fun runCommand(
        session: CtapSession,
        clientDataHash: ByteArray,
        pin: String?,
        build: (pinUvAuthParam: ByteArray?) -> ByteArray,
    ): ByteArray {
        // Over NFC the clientPin handshake and the command it authorizes must run in one
        // uninterrupted tap: the PIN token is bound to that tap's power cycle, and a tap
        // cannot survive the user moving the key to type a PIN. So the PIN is collected up
        // front (see the enroll/sign screens). With a PIN we run the handshake proactively;
        // without one we try touch-only and raise PinRequiredException so the UI can ask for
        // the PIN and retry in a fresh single tap.
        if (pin != null) {
            val pinUvAuthParam = try {
                obtainPinUvAuthParam(session, pin, clientDataHash)
            } catch (e: Ctap2.CtapError) {
                throw if (e.code == Ctap2.ERR_PIN_INVALID) WrongPinException() else mapCtapError(e)
            }
            return try {
                session.ctap(build(pinUvAuthParam))
            } catch (e: Ctap2.CtapError) {
                throw mapCtapError(e)
            }
        }
        return try {
            session.ctap(build(null))
        } catch (e: Ctap2.CtapError) {
            if (e.code == Ctap2.ERR_PIN_REQUIRED) throw PinRequiredException()
            throw mapCtapError(e)
        }
    }

    /**
     * clientPin handshake in the live session: getKeyAgreement, derive the shared secret,
     * getPinToken with the encrypted PIN hash, decrypt the token, and return the
     * pinUvAuthParam (HMAC of [clientDataHash] under the PIN token) for the main command.
     */
    private fun obtainPinUvAuthParam(
        session: CtapSession,
        pin: String,
        clientDataHash: ByteArray,
    ): ByteArray {
        val authKeyAgreement = Ctap2.parseGetKeyAgreement(session.ctap(Ctap2.buildGetKeyAgreement()))
        return pinUvAuthParam(session, PinProtocolV1.encapsulate(authKeyAgreement), pin, clientDataHash)
    }

    /** The rest of the handshake, for a key agreement already made ([enc]). */
    private fun pinUvAuthParam(
        session: CtapSession,
        enc: PinProtocolV1.Encapsulation,
        pin: String,
        clientDataHash: ByteArray,
    ): ByteArray {
        val pinHashEnc = PinProtocolV1.pinHashEnc(enc.sharedSecret, pin)
        val tokenEnc = Ctap2.parseGetPinToken(
            session.ctap(Ctap2.buildGetPinToken(enc.platformCose, pinHashEnc))
        )
        val pinToken = PinProtocolV1.decrypt(enc.sharedSecret, tokenEnc)
        return PinProtocolV1.authenticate(pinToken, clientDataHash)
    }

    private fun mapCtapError(e: Ctap2.CtapError): Exception = when (e.code) {
        Ctap2.ERR_PIN_REQUIRED -> PinRequiredException()
        // 0x35 = CTAP2_ERR_PIN_NOT_SET: the key demands user verification but has no PIN
        // enrolled, so there is nothing to verify against. The user has to set a PIN on the
        // key itself first (e.g. in the browser's security-key settings).
        0x35 -> SecurityKeyException("no PIN set", e, SecurityKeyException.Reason.NO_PIN_SET, e.code)
        else -> SecurityKeyException("security key error: 0x%02x".format(e.code), e, SecurityKeyException.Reason.KEY_ERROR, e.code)
    }

    private fun parseSkEd25519(wire: ByteArray): Pair<ByteArray, String> {
        val buf = SSHSig.reader(wire)
        SSHSig.readString(buf, "type")
        val pub = SSHSig.readString(buf, "sk-ed25519 pubkey")
        val app = String(SSHSig.readString(buf, "application"), Charsets.UTF_8)
        return pub to app
    }

    private fun parseSkEcdsa(wire: ByteArray): Pair<ByteArray, String> {
        val buf = SSHSig.reader(wire)
        SSHSig.readString(buf, "type")
        SSHSig.readString(buf, "curve")
        val q = SSHSig.readString(buf, "sk-ecdsa point")
        val app = String(SSHSig.readString(buf, "application"), Charsets.UTF_8)
        return q to app
    }
}
