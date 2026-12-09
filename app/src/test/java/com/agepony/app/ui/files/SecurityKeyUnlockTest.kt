package com.agepony.app.ui.files

import com.agepony.app.security.SecurityKeyService
import com.agepony.app.security.piv.YubiKeyBroker
import com.agepony.app.vault.StoredIdentity
import com.agepony.app.vault.StoredIdentityType
import com.agepony.app.vault.b64e
import com.agepony.core.Age
import com.agepony.core.Stanza
import com.agepony.core.recipients.Fido2Hmac
import com.agepony.core.recipients.Fido2HmacRecipient
import com.agepony.core.recipients.ScryptRecipient
import com.agepony.core.recipients.X25519Identity
import com.agepony.core.recipients.X25519Recipient
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 5.3.0 item 6: what the decrypt screen offers to try with a FIDO2 security key, and the tap
 * that follows. The security key is a function here; no Android APIs.
 */
class SecurityKeyUnlockTest {
    private val secret = ByteArray(32) { (it * 7 + 3).toByte() }
    private val credential = ByteArray(64) { it.toByte() }
    private val challenge = Fido2Hmac.Challenge(credential, ByteArray(32) { 9 }, false)
    private val other = Fido2Hmac.Challenge(ByteArray(48) { 5 }, ByteArray(32) { 1 }, true)

    private fun publicKey(): ByteArray = Fido2Hmac.publicKey(secret.copyOf(), postQuantum = false)

    private fun vaultIdentity(c: Fido2Hmac.Challenge = challenge) = StoredIdentity(
        id = "k",
        name = "Token",
        type = StoredIdentityType.FIDO2_HMAC,
        publicKeyB64 = b64e(publicKey()),
        privateKeyB64 = b64e(Fido2Hmac.identityBytes(c)),
        createdAt = 0L,
    )

    private fun softwareIdentity(): StoredIdentity {
        val id = X25519Identity.generate()
        return StoredIdentity("s", "Laptop", StoredIdentityType.X25519, b64e(id.publicKey), b64e(id.privateKey), createdAt = 0L)
    }

    private fun stanzas(file: ByteArray): List<Stanza> = Age.parseHeaderStream(file.inputStream()).stanzas

    /** A file for the key's native recipient: nothing in it names a security key. */
    private fun nativeFile(): ByteArray = Age.encrypt("native".toByteArray(), listOf(X25519Recipient(publicKey())))

    /** A file for the key's age1fido2-hmac recipient: the stanza carries the credential and salt. */
    private fun pluginFile(c: Fido2Hmac.Challenge = challenge): ByteArray =
        Age.encrypt("plugin".toByteArray(), listOf(Fido2HmacRecipient(publicKey(), c)))

    private fun opens(file: ByteArray): (com.agepony.core.recipients.Fido2HmacUnlocked) -> Boolean =
        { Age.canDecryptStream(file.inputStream(), listOf(it)) }

    private fun ownChallenges(offer: SecurityKeyOffer) = offer.own.map { it.challenge }

    @Test
    fun aPluginStanzaIsOfferedWithNoIdentityInTheVault() {
        val offer = securityKeyOffer(stanzas(pluginFile(other)), emptyList())
        assertEquals(listOf(other), offer.named)
        assertTrue(offer.own.isEmpty())
        assertFalse(offer.isEmpty)
        assertFalse(offer.oldFormat)
    }

    @Test
    fun aNativeStanzaIsOfferedOnlyWhenTheVaultHoldsASecurityKey() {
        val file = stanzas(nativeFile())
        val offer = securityKeyOffer(file, listOf(softwareIdentity(), vaultIdentity()))
        assertTrue(offer.named.isEmpty())
        assertEquals(listOf(challenge), ownChallenges(offer))
        assertEquals("Token", offer.own[0].name)
        assertTrue(securityKeyOffer(file, listOf(softwareIdentity())).isEmpty)
        assertTrue(securityKeyOffer(file, emptyList()).isEmpty)
    }

    @Test
    fun everySecurityKeyInTheVaultIsOfferedWithTheStanzasKindFirst() {
        // Six identities, more than were ever tried in turn: none is dropped, and the one
        // whose stored key is post-quantum goes last for an X25519 file.
        val quantumSafe = vaultIdentity(other).copy(
            id = "pq", name = "PQ", publicKeyB64 = b64e(Fido2Hmac.publicKey(secret.copyOf(), postQuantum = true)),
        )
        val classics = (1..5).map { n ->
            vaultIdentity(Fido2Hmac.Challenge(ByteArray(40) { n.toByte() }, ByteArray(32), false)).copy(id = "c$n", name = "Key $n")
        }
        val offer = securityKeyOffer(stanzas(nativeFile()), listOf(quantumSafe) + classics)
        assertEquals(6, offer.own.size)
        assertEquals(listOf("Key 1", "Key 2", "Key 3", "Key 4", "Key 5", "PQ"), offer.own.map { it.name })
    }

    @Test
    fun aPassphraseFileOffersNothing() {
        val file = Age.encrypt("p".toByteArray(), listOf(ScryptRecipient("correct horse", 10)))
        val offer = securityKeyOffer(stanzas(file), listOf(vaultIdentity()))
        assertTrue(offer.isEmpty)
        assertFalse(offer.oldFormat)
    }

    @Test
    fun onlyVersionOneStanzasAreNamedAsTheOldFormat() {
        val v1 = Stanza("fido2-hmac", listOf(Stanza.base64NoPad(ByteArray(32) { 2 }), Stanza.base64NoPad(ByteArray(12))), ByteArray(32))
        val offer = securityKeyOffer(listOf(v1), listOf(vaultIdentity()))
        assertTrue(offer.isEmpty)
        assertTrue(offer.oldFormat)
    }

    @Test
    fun aDamagedVaultRecordIsLeftOut() {
        val damaged = vaultIdentity().copy(privateKeyB64 = b64e(byteArrayOf(0, 2)))
        assertTrue(securityKeyOffer(stanzas(nativeFile()), listOf(damaged)).isEmpty)
    }

    @Test
    fun theSameCredentialIsOfferedOnceAndNamedOnesAreCapped() {
        val twice = stanzas(pluginFile()) + stanzas(pluginFile())
        assertEquals(1, securityKeyOffer(twice, emptyList()).named.size)
        assertEquals(1, securityKeyOffer(stanzas(nativeFile()), listOf(vaultIdentity(), vaultIdentity().copy(id = "again"))).own.size)
        val many = (1..6).flatMap { n -> stanzas(pluginFile(Fido2Hmac.Challenge(ByteArray(40) { n.toByte() }, ByteArray(32), false))) }
        assertEquals(MAX_SECURITY_KEY_TRIES, securityKeyOffer(many, emptyList()).named.size)
    }

    @Test
    fun oneTapOpensANativeFile() {
        val file = nativeFile()
        var taps = 0
        val unlocked = unlockWithSecurityKey(listOf(challenge), readSecret = { taps++; secret.copyOf() }, opens = opens(file))
        assertNotNull(unlocked)
        assertEquals(1, taps)
        assertEquals("native", String(Age.decrypt(file, listOf(unlocked!!))))
    }

    @Test
    fun oneTapOpensAPluginFile() {
        val file = pluginFile()
        val unlocked = unlockWithSecurityKey(listOf(challenge), readSecret = { secret.copyOf() }, opens = opens(file))
        assertEquals("plugin", String(Age.decrypt(file, listOf(unlocked!!))))
    }

    @Test
    fun aKeyThatGivesAnotherSecretOpensNothing() {
        val unlocked = unlockWithSecurityKey(listOf(challenge), readSecret = { ByteArray(32) { 4 } }, opens = opens(nativeFile()))
        assertNull(unlocked)
    }

    @Test
    fun aKeyWithoutTheCredentialMovesOnToTheNext() {
        val file = nativeFile()
        val asked = mutableListOf<Fido2Hmac.Challenge>()
        val unlocked = unlockWithSecurityKey(
            listOf(other, challenge),
            readSecret = { c ->
                asked += c
                if (c == other) {
                    throw SecurityKeyService.SecurityKeyException("no credential", null, SecurityKeyService.SecurityKeyException.Reason.KEY_ERROR, 0x2E)
                }
                secret.copyOf()
            },
            opens = opens(file),
        )
        assertEquals(listOf(other, challenge), asked)
        assertEquals(challenge, unlocked!!.challenge)
    }

    @Test
    fun theLastKeyWithoutTheCredentialSaysSo() {
        val e = assertThrows(SecurityKeyService.SecurityKeyException::class.java) {
            unlockWithSecurityKey(
                listOf(challenge),
                readSecret = {
                    throw SecurityKeyService.SecurityKeyException("no credential", null, SecurityKeyService.SecurityKeyException.Reason.KEY_ERROR, 0x2E)
                },
                opens = { true },
            )
        }
        assertEquals(0x2E, e.ctapCode)
    }

    @Test
    fun aCancelledPromptEndsIt() {
        var taps = 0
        assertThrows(YubiKeyBroker.YubiKeyCancelled::class.java) {
            unlockWithSecurityKey(
                listOf(other, challenge),
                readSecret = { taps++; throw YubiKeyBroker.YubiKeyCancelled() },
                opens = { true },
            )
        }
        assertEquals(1, taps)
    }
}
