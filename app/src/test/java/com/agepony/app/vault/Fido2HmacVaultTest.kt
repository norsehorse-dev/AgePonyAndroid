package com.agepony.app.vault

import com.agepony.app.security.SecurityKeyService
import com.agepony.core.Age
import com.agepony.core.bech32.Bech32
import com.agepony.core.recipients.Fido2Hmac
import com.agepony.core.recipients.Fido2HmacIdentity
import com.agepony.core.recipients.Fido2HmacRecipient
import com.agepony.core.recipients.Fido2HmacUnlocked
import com.agepony.core.recipients.HybridRecipient
import com.agepony.core.recipients.X25519Recipient
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 5.3.0 item 6: age-plugin-fido2-hmac identities and recipients in the vault. The security
 * key is a function that gives a fixed secret; no Android APIs.
 */
class Fido2HmacVaultTest {
    private val secret = ByteArray(32) { (it * 7 + 3).toByte() }
    private val credential = ByteArray(64) { it.toByte() }
    private val challenge = Fido2Hmac.Challenge(credential, ByteArray(32) { 9 }, false)
    private val pinChallenge = Fido2Hmac.Challenge(credential, ByteArray(32) { 9 }, true)

    private fun publicKey(postQuantum: Boolean, of: ByteArray = secret): ByteArray = Fido2Hmac.publicKey(of.copyOf(), postQuantum)
    private fun classic(of: ByteArray = secret): String = Fido2Hmac.nativeRecipientString(publicKey(false, of))
    private fun quantumSafe(): String = Fido2Hmac.nativeRecipientString(publicKey(true))
    private fun line(c: Fido2Hmac.Challenge = challenge): String = Fido2Hmac.encodeIdentity(c)

    private val key: (Fido2Hmac.Challenge) -> ByteArray = { secret.copyOf() }

    private fun imported(text: String, name: String = "Token"): StoredIdentity =
        IdentityImport.fromFido2Hmac(text, name, TestKeyNames, key)

    private fun kindOf(block: () -> Unit): IdentityImportException.Kind =
        assertThrows(IdentityImportException::class.java) { block() }.kind

    @Test
    fun aBareIdentityLineImportsAsX25519() {
        val id = imported(line())
        assertEquals(StoredIdentityType.FIDO2_HMAC, id.type)
        assertEquals("Token", id.name)
        assertEquals(b64e(publicKey(false)), id.publicKeyB64)
        assertEquals(b64e(Fido2Hmac.identityBytes(challenge)), id.privateKeyB64)
        assertEquals(classic(), id.publicDisplayString())
        assertTrue(id.toAgeRecipient() is X25519Recipient)
        assertTrue(id.isPrivateKeyExportable())
        assertFalse(id.type.isSigningOnly)
        assertFalse(id.type.isDeviceBound)
    }

    @Test
    fun thePluginsPostQuantumFileImportsAsPostQuantum() {
        val id = imported("# created: 2026-12-08T10:00:00Z\n# public key (pq safe): ${quantumSafe()}\n${line()}\n")
        assertEquals(1216, b64d(id.publicKeyB64).size)
        assertEquals(quantumSafe(), id.publicDisplayString())
        assertTrue(id.toAgeRecipient() is HybridRecipient)
    }

    @Test
    fun aFileThatStatesBothKeysImportsAsX25519() {
        val id = imported("# public key: ${classic()}\n# public key (pq safe): ${quantumSafe()}\n${line()}\n")
        assertEquals(classic(), id.publicDisplayString())
    }

    @Test
    fun theIdentityKeepsItsPinFlag() {
        val id = imported(line(pinChallenge))
        assertTrue(Fido2Hmac.identityFromBytes(b64d(id.privateKeyB64)).requirePin)
    }

    @Test
    fun aStatedKeyTheSecurityKeyDoesNotGiveIsRefused() {
        val someoneElses = classic(ByteArray(32) { 1 })
        assertEquals(IdentityImportException.Kind.KEY_MISMATCH, kindOf { imported("# public key: $someoneElses\n${line()}\n") })
    }

    @Test
    fun versionOneIsNamedBeforeAnyTap() {
        val v1 = Bech32.encode(Fido2Hmac.IDENTITY_HRP, byteArrayOf(0, 1, 0) + credential).uppercase()
        var taps = 0
        val kind = kindOf { IdentityImport.fromFido2Hmac(v1, "", TestKeyNames) { taps++; secret.copyOf() } }
        assertEquals(IdentityImportException.Kind.OLD_FIDO2_FORMAT, kind)
        assertEquals(0, taps)
    }

    @Test
    fun aNewerVersionAndDamageAreToldApart() {
        val v9 = Bech32.encode(Fido2Hmac.IDENTITY_HRP, byteArrayOf(0, 9, 0) + ByteArray(32) + credential).uppercase()
        assertEquals(IdentityImportException.Kind.UNSUPPORTED, kindOf { imported(v9) })
        assertEquals(IdentityImportException.Kind.MALFORMED, kindOf { imported(line().dropLast(4)) })
        assertEquals(IdentityImportException.Kind.MALFORMED, kindOf { imported("AGE-SECRET-KEY-1QQQ") })
    }

    @Test
    fun aBlankNameGetsTheDefault() {
        assertEquals("unnamed FIDO2_HMAC", imported(line(), name = "  ").name)
    }

    @Test
    fun theTapsOwnErrorReachesTheCaller() {
        assertThrows(SecurityKeyService.WrongPinException::class.java) {
            IdentityImport.fromFido2Hmac(line(), "", TestKeyNames) { throw SecurityKeyService.WrongPinException() }
        }
    }

    @Test
    fun knowsAnIdentityFileFromOtherText() {
        assertTrue(IdentityImport.isFido2HmacIdentity(line()))
        assertTrue(IdentityImport.isFido2HmacIdentity("# public key: ${classic()}\n  ${line().lowercase()}  \n"))
        assertFalse(IdentityImport.isFido2HmacIdentity("# ${line()}\n"))
        assertFalse(IdentityImport.isFido2HmacIdentity("AGE-SECRET-KEY-1QQQ"))
        assertFalse(IdentityImport.isYubiKeyIdentity(line()))
    }

    @Test
    fun encryptingToTheIdentityUsesItsNativeKey() {
        val id = imported(line())
        val file = Age.encrypt("to self".toByteArray(), listOf(id.toAgeRecipient()))
        assertEquals(listOf("X25519"), Age.parseHeaderStream(file.inputStream()).stanzas.map { it.type })
        assertEquals("to self", String(Age.decrypt(file, listOf(Fido2HmacUnlocked(challenge, secret)))))
    }

    @Test
    fun theVaultIdentityAnswersOnlyForItsOwnPluginStanzas() {
        val id = imported(line()).toAgeIdentity() as Fido2HmacIdentity
        assertEquals(challenge, id.own)
        val native = Age.encrypt("n".toByteArray(), listOf(X25519Recipient(publicKey(false))))
        assertFalse(Age.canDecryptStream(native.inputStream(), listOf(id)))
        val mine = Age.encrypt("m".toByteArray(), listOf(Fido2HmacRecipient(publicKey(false), challenge)))
        assertTrue(Age.canDecryptStream(mine.inputStream(), listOf(id)))
        val anothers = Age.encrypt("a".toByteArray(), listOf(Fido2HmacRecipient(publicKey(false), pinChallenge)))
        assertFalse(Age.canDecryptStream(anothers.inputStream(), listOf(id)))
    }

    @Test
    fun aSecurityKeyRecipientIsRecognisedAndEncryptedTo() {
        val text = Fido2HmacRecipient(publicKey(false), pinChallenge).toBech32()
        val candidate = RecipientImport.parsePastedText("  $text\n", TestKeyNames)
        assertEquals(StoredRecipientType.FIDO2_HMAC, candidate.type)
        assertEquals(text, candidate.publicDisplayString())
        val stored = StoredRecipient(
            id = "r",
            name = "Their token",
            type = candidate.type,
            publicKeyB64 = candidate.publicKeyB64,
            source = candidate.source,
            createdAt = 0L,
        )
        assertEquals(text, stored.publicDisplayString())
        val file = Age.encrypt("for a key".toByteArray(), listOf(stored.toAgeRecipient()))
        assertEquals(listOf("fido2-hmac"), Age.parseHeaderStream(file.inputStream()).stanzas.map { it.type })
        var asked: Fido2Hmac.Challenge? = null
        val opened = Age.decrypt(file, listOf(Fido2HmacIdentity(null) { c -> asked = c; secret.copyOf() }))
        assertEquals("for a key", String(opened))
        assertEquals(pinChallenge, asked)
    }

    @Test
    fun aPostQuantumSecurityKeyRecipientKeepsItsKind() {
        val text = Fido2HmacRecipient(publicKey(true), challenge).toBech32()
        val candidate = RecipientImport.parsePastedText(text, TestKeyNames)
        assertEquals(text, candidate.publicDisplayString())
        assertEquals(3, b64d(candidate.publicKeyB64)[1].toInt())
    }

    @Test
    fun anOldOrBrokenRecipientIsNamed() {
        val v1 = Bech32.encode(Fido2Hmac.RECIPIENT_HRP, byteArrayOf(0, 1, 0) + credential)
        val old = assertThrows(RecipientImportException::class.java) { RecipientImport.parsePastedText(v1, TestKeyNames) }
        assertEquals(RecipientImportException.Reason.OLD_FIDO2_FORMAT, old.reason)
        val good = Fido2HmacRecipient(publicKey(false), challenge).toBech32()
        val cut = assertThrows(RecipientImportException::class.java) { RecipientImport.parsePastedText(good.dropLast(5), TestKeyNames) }
        assertEquals(RecipientImportException.Reason.BAD_FIDO2, cut.reason)
    }

    @Test
    fun theIdentityTravelsInATransfer() {
        val id = imported(line())
        assertTrue(KeyPortability.isTransferable(id))
        assertTrue(KeyPortability.isConsistent(id))
        assertFalse(KeyPortability.isConsistent(id.copy(privateKeyB64 = b64e(byteArrayOf(0, 1, 0) + credential))))
        assertFalse(KeyPortability.isConsistent(id.copy(publicKeyB64 = b64e(ByteArray(31)))))
        assertNotNull(KeyPortability.identityLine(id))
        assertFalse(KeyPortability.isPaperBackable(id))
    }

    @Test
    fun theVaultRecordsUseTheSharedWireNames() {
        val json = Json { encodeDefaults = true }
        assertTrue(json.encodeToString(StoredIdentity.serializer(), imported(line())).contains("\"type\":\"fido2Hmac\""))
        val recipient = StoredRecipient("r", "n", StoredRecipientType.FIDO2_HMAC, "AA==", source = StoredRecipientSource.PASTE_AGE, createdAt = 0L)
        assertTrue(json.encodeToString(StoredRecipient.serializer(), recipient).contains("\"type\":\"fido2Hmac\""))
    }
}
