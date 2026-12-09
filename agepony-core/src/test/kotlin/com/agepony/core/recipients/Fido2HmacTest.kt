package com.agepony.core.recipients

import com.agepony.core.Age
import com.agepony.core.AgeHeader
import com.agepony.core.Stanza
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows

/**
 * age-plugin-fido2-hmac formats (5.3.0). The strings and the stanza were made outside this
 * code, by a short Python script that follows the plugin's 0.6.0 layouts, with the secret
 * standing in for a security key's hmac-secret output; the native file is from the age CLI.
 */
class Fido2HmacTest {
    private fun unhex(s: String) = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }

    private val secret = unhex("0f10644844d309cd9ee2c94992912f3848ee345569f80db3c69122027f543e72")
    private val salt = unhex("6f8115672671610f7d707e0ed24a8c495dfac769746686fb02599548138d95cd")
    private val cred = unhex(
        "764aaa37fe72209b954effc4bd2171d16c123d4c6446b10b9024b0198adfb96296572f78b11f99cb1f3cefbb4a094ddc1b45222f12283643b3a385cff493af70",
    )
    private val pub = unhex("c631ac70bb3e71679eb946d96b0b21a004c1e159e1ba56963f64cb23e9cc2805")
    private val nativeRecipient = "age1ccc6cu9m8eck084egmvkkzep5qzvrc2euxa9d93lvn9j86wv9qzs2jsjyq"
    private val share = "+tTMHZUZuElgWDTLd57PC/Tkf6TXgOmG62vbccJ83BA"
    private val body = "Co7NeniIQYQ1yusO6L9oEgG+xPP9GkYyE9i6C0x9DE0"
    private val fileKey = "3181d60c0f3644a63ecd7d04a97e2020"

    private val identityNoPin =
        "AGE-PLUGIN-FIDO2-HMAC-1QQPQQMUPZ4NJVUTPPA7HQLSW6F9GCJ2ALTRKJARXSMASYKV4FQFCM9WDWE925DL7WGSFH92WLLZT6GT369KPY02VV3RTZZUSYJCPNZKLH93FV4E00ZC3LXWTRU7WLW62P9XACX69YGH3Y2PKGWE68PW07JF67UQC3R6ZJ"
    private val identityPin =
        "AGE-PLUGIN-FIDO2-HMAC-1QQPQZMUPZ4NJVUTPPA7HQLSW6F9GCJ2ALTRKJARXSMASYKV4FQFCM9WDWE925DL7WGSFH92WLLZT6GT369KPY02VV3RTZZUSYJCPNZKLH93FV4E00ZC3LXWTRU7WLW62P9XACX69YGH3Y2PKGWE68PW07JF67UQXPNHVC"
    private val recipientNoPin =
        "age1fido2-hmac1qqpvvvdvwzanuut8n6u5dkttpvs6qpxpu9v7rwjkjclkfjera8xzspgqd7q32eexw9ss7lts0c8dyj5vf9wl43mfw3ngd7cztx25syudjhxhvj42xll8ygymj480l39ay9cazmqj84xxg343pwgzfvqe3t0mjc5k2uhh3vgln8937080hd9qjnwurdzjytcj9qmy8varsh8lfya0wqcscj4h"
    private val recipientPin =
        "age1fido2-hmac1qqpvvvdvwzanuut8n6u5dkttpvs6qpxpu9v7rwjkjclkfjera8xzspgpd7q32eexw9ss7lts0c8dyj5vf9wl43mfw3ngd7cztx25syudjhxhvj42xll8ygymj480l39ay9cazmqj84xxg343pwgzfvqe3t0mjc5k2uhh3vgln8937080hd9qjnwurdzjytcj9qmy8varsh8lfya0wqhcsqjj"
    private val v1Identity =
        "AGE-PLUGIN-FIDO2-HMAC-1QQQSQAJ24GMLUU3QNW25AL7YH5SHR5TVZG75CEZXKY9EQF9SRX9DLWTZJETJ7793R7VUK8EUA7A55Z2DMSD52G30ZG5RVSAN5WZULAYN4ACQH3H7D2"
    private val v1Recipient =
        "age1fido2-hmac1qqqsqaj24gmluu3qnw25al7yh5shr5tvzg75cezxky9eqf9srx9dlwtzjetj7793r7vuk8eua7a55z2dmsd52g30zg5rvsan5wzulayn4acqj2pl53"
    private val v9Identity =
        "AGE-PLUGIN-FIDO2-HMAC-1QQYSQMUPZ4NJVUTPPA7HQLSW6F9GCJ2ALTRKJARXSMASYKV4FQFCM9WDWE925DL7WGSFH92WLLZT6GT369KPY02VV3RTZZUSYJCPNZKLH93FV4E00ZC3LXWTRU7WLW62P9XACX69YGH3Y2PKGWE68PW07JF67UQW48UFE"

    /** The age CLI's output for "hello from a security key\n" to [nativeRecipient]. */
    private val nativeFile = unhex(
        "6167652d656e6372797074696f6e2e6f72672f76310a2d3e20583235353139202b74544d485a555a75456c675744544c64353750432f546b66365458674f6d473632766263634a383342410a436f374e656e6949515951317975734f364c396f4567472b78505039476b597945396936433078394445300a2d2d2d204b526b4e4f462f34326f58525368452f6d436566585a6e78334c516e4e4949574336736c45444a356c4e450ad38dcad9e96fdb2c34c22dfd79c8d465b0cd2897efc7485dcafc5122159692d2d586d613d86b65b2841ad73a9218fd093794bfa5d29f6b2c87f5",
    )

    private fun pluginStanza(pin: Int = 1, version: ByteArray = byteArrayOf(0, 2)) = Stanza(
        "fido2-hmac",
        listOf(
            Stanza.base64NoPad(version),
            share,
            Stanza.base64NoPad(byteArrayOf(pin.toByte())),
            Stanza.base64NoPad(salt),
            Stanza.base64NoPad(cred),
        ),
        Stanza.base64Decode(body),
    )

    /** Stands in for the security key, counting taps. */
    private class FakeKey(private val answers: Map<Fido2Hmac.Challenge, ByteArray>) : Fido2HmacKey {
        var taps = 0
        override fun secret(challenge: Fido2Hmac.Challenge): ByteArray {
            taps++
            return (answers[challenge] ?: ByteArray(32) { 7 }).copyOf()
        }
    }

    private fun key(pin: Boolean = true) = FakeKey(mapOf(Fido2Hmac.Challenge(cred, salt, pin) to secret))

    @Test
    fun readsAnIdentity() {
        val c = Fido2Hmac.parseIdentity(identityNoPin)
        assertArrayEquals(cred, c.credentialId)
        assertArrayEquals(salt, c.salt)
        assertFalse(c.requirePin)
        assertTrue(Fido2Hmac.parseIdentity(identityPin).requirePin)
        assertTrue(Fido2Hmac.parseIdentity("  " + identityPin.lowercase() + "\n").requirePin)
    }

    @Test
    fun writesTheSameIdentityStrings() {
        assertEquals(identityNoPin, Fido2Hmac.encodeIdentity(Fido2Hmac.Challenge(cred, salt, false)))
        assertEquals(identityPin, Fido2Hmac.encodeIdentity(Fido2Hmac.Challenge(cred, salt, true)))
    }

    @Test
    fun readsAndWritesARecipient() {
        val r = Fido2HmacRecipient(recipientPin)
        assertArrayEquals(pub, r.publicKey)
        assertArrayEquals(cred, r.challenge.credentialId)
        assertArrayEquals(salt, r.challenge.salt)
        assertTrue(r.challenge.requirePin)
        assertFalse(r.postQuantum)
        assertEquals(recipientPin, r.toBech32())
        assertEquals(recipientNoPin, Fido2HmacRecipient(pub, Fido2Hmac.Challenge(cred, salt, false)).toBech32())
        assertEquals(nativeRecipient, Fido2Hmac.nativeRecipientString(r.publicKey))
    }

    @Test
    fun theSecretGivesTheNativePublicKey() {
        assertArrayEquals(pub, Fido2Hmac.publicKey(secret, postQuantum = false))
        assertEquals(1216, Fido2Hmac.publicKey(secret, postQuantum = true).size)
    }

    @Test
    fun versionOneIsNamedAsTheOldFormat() {
        val id = assertThrows<Fido2Hmac.FormatException> { Fido2Hmac.parseIdentity(v1Identity) }
        assertEquals(Fido2Hmac.FormatException.Reason.LEGACY_VERSION, id.reason)
        val rec = assertThrows<Fido2Hmac.FormatException> { Fido2HmacRecipient(v1Recipient) }
        assertEquals(Fido2Hmac.FormatException.Reason.LEGACY_VERSION, rec.reason)
    }

    @Test
    fun aNewerVersionAndDamageAreToldApart() {
        val newer = assertThrows<Fido2Hmac.FormatException> { Fido2Hmac.parseIdentity(v9Identity) }
        assertEquals(Fido2Hmac.FormatException.Reason.UNSUPPORTED_VERSION, newer.reason)
        val cut = assertThrows<Fido2Hmac.FormatException> { Fido2Hmac.parseIdentity(identityPin.dropLast(3)) }
        assertEquals(Fido2Hmac.FormatException.Reason.MALFORMED, cut.reason)
        val wrongKind = assertThrows<Fido2Hmac.FormatException> { Fido2Hmac.parseIdentity(recipientPin) }
        assertEquals(Fido2Hmac.FormatException.Reason.MALFORMED, wrongKind.reason)
        val short = assertThrows<Fido2Hmac.FormatException> { Fido2Hmac.identityFromBytes(byteArrayOf(0, 2, 0) + ByteArray(32)) }
        assertEquals(Fido2Hmac.FormatException.Reason.MALFORMED, short.reason)
        val flag = assertThrows<Fido2Hmac.FormatException> { Fido2Hmac.identityFromBytes(byteArrayOf(0, 2, 5) + ByteArray(40)) }
        assertEquals(Fido2Hmac.FormatException.Reason.MALFORMED, flag.reason)
    }

    @Test
    fun knowsItsStrings() {
        assertTrue(Fido2Hmac.isIdentity(identityPin))
        assertTrue(Fido2Hmac.isIdentity(identityPin.lowercase()))
        assertFalse(Fido2Hmac.isIdentity("AGE-PLUGIN-YUBIKEY-1QQQQ"))
        assertTrue(Fido2Hmac.isRecipient(recipientPin))
        assertFalse(Fido2Hmac.isRecipient(nativeRecipient))
        assertTrue(Fido2Hmac.isDatalessIdentity("AGE-PLUGIN-FIDO2-HMAC-1VE5KGMEJ945X6CTRM2TF76"))
        assertTrue(Fido2Hmac.isDatalessIdentity("age-plugin-fido2-hmac-188vdva"))
        assertFalse(Fido2Hmac.isDatalessIdentity(identityPin))
    }

    @Test
    fun opensAPluginStanzaWithNoIdentity() {
        val k = key()
        val id = Fido2HmacIdentity(null, k)
        assertTrue(id.matches(pluginStanza()))
        assertEquals(fileKey, hex(id.unwrap(pluginStanza())!!))
        assertEquals(1, k.taps)
    }

    @Test
    fun aVaultIdentityOpensOnlyItsOwnPluginStanzas() {
        val mine = Fido2HmacIdentity(Fido2Hmac.Challenge(cred, salt, true), key())
        assertEquals(fileKey, hex(mine.unwrap(pluginStanza())!!))
        val otherSalt = Fido2HmacIdentity(Fido2Hmac.Challenge(cred, ByteArray(32), true), key())
        assertFalse(otherSalt.matches(pluginStanza()))
        assertNull(otherSalt.unwrap(pluginStanza()))
        // The PIN flag is part of which secret the key gives, so it is part of the match.
        val otherPin = Fido2HmacIdentity(Fido2Hmac.Challenge(cred, salt, false), key())
        assertFalse(otherPin.matches(pluginStanza()))
    }

    @Test
    fun theKeyIsAskedOncePerChallenge() {
        val k = key()
        val id = Fido2HmacIdentity(null, k)
        id.unwrap(pluginStanza())
        id.unwrap(pluginStanza())
        assertEquals(1, k.taps)
        id.close()
        id.unwrap(pluginStanza())
        assertEquals(2, k.taps)
    }

    @Test
    fun theWrongKeyGivesNoFileKey() {
        val k = FakeKey(emptyMap())
        assertNull(Fido2HmacIdentity(null, k).unwrap(pluginStanza()))
        assertEquals(1, k.taps)
    }

    @Test
    fun aCancelledTapReachesTheCaller() {
        val id = Fido2HmacIdentity(null, Fido2HmacKey { throw IllegalStateException("cancelled") })
        assertThrows<IllegalStateException> { id.unwrap(pluginStanza()) }
    }

    @Test
    fun otherStanzasAndVersionsAreLeftAlone() {
        val k = key()
        val id = Fido2HmacIdentity(null, k)
        // Version 1: salt first, 32 bytes.
        val v1 = Stanza("fido2-hmac", listOf(Stanza.base64NoPad(salt), Stanza.base64NoPad(ByteArray(12))), ByteArray(32))
        assertFalse(id.matches(v1))
        assertFalse(id.matches(pluginStanza(version = byteArrayOf(0, 3))))
        assertFalse(id.matches(pluginStanza(pin = 2)))
        assertFalse(id.matches(Stanza("X25519", listOf(share), Stanza.base64Decode(body))))
        assertNull(id.unwrap(Stanza("X25519", listOf(share), Stanza.base64Decode(body))))
        assertEquals(0, k.taps)
    }

    @Test
    fun aVaultIdentityNeverTapsForANativeStanza() {
        val own = Fido2Hmac.Challenge(cred, salt, false)
        val k = FakeKey(mapOf(own to secret))
        assertThrows<Age.NoMatchingIdentityException> { Age.decrypt(nativeFile, listOf(Fido2HmacIdentity(own, k))) }
        assertEquals(0, k.taps)
    }

    @Test
    fun anUnlockedKeyDecryptsAFileFromTheAgeCli() {
        val unlocked = Fido2HmacUnlocked(Fido2Hmac.Challenge(cred, salt, false), secret)
        assertEquals("hello from a security key\n", String(Age.decrypt(nativeFile, listOf(unlocked))))
        assertArrayEquals(pub, unlocked.publicKey(postQuantum = false))
        assertTrue(Age.canDecryptStream(nativeFile.inputStream(), listOf(unlocked)))
    }

    @Test
    fun anUnlockedKeyOpensItsOwnPluginStanzasOnly() {
        val unlocked = Fido2HmacUnlocked(Fido2Hmac.Challenge(cred, salt, true), secret)
        assertEquals(fileKey, hex(unlocked.unwrap(pluginStanza())!!))
        assertNull(Fido2HmacUnlocked(Fido2Hmac.Challenge(cred, ByteArray(32), true), secret).unwrap(pluginStanza()))
        assertNull(unlocked.unwrap(Stanza("scrypt", listOf("x", "10"), ByteArray(32))))
    }

    @Test
    fun theWrongSecretOpensNothing() {
        val wrong = Fido2HmacUnlocked(Fido2Hmac.Challenge(cred, salt, false), ByteArray(32) { 7 })
        assertThrows<Age.NoMatchingIdentityException> { Age.decrypt(nativeFile, listOf(wrong)) }
        assertFalse(Age.canDecryptStream(nativeFile.inputStream(), listOf(wrong)))
    }

    @Test
    fun aClosedKeyOpensNothing() {
        val unlocked = Fido2HmacUnlocked(Fido2Hmac.Challenge(cred, salt, false), secret)
        unlocked.close()
        assertThrows<Age.NoMatchingIdentityException> { Age.decrypt(nativeFile, listOf(unlocked)) }
        assertThrows<IllegalArgumentException> { Fido2HmacUnlocked(Fido2Hmac.Challenge(cred, salt, false), ByteArray(31)) }
    }

    @Test
    fun encryptsToARecipientAndBack() {
        val recipient = Fido2HmacRecipient(recipientPin)
        val file = Age.encrypt("round trip".toByteArray(), listOf(recipient))
        val stanzas = AgeHeader.parse(file).stanzas
        assertEquals(1, stanzas.size)
        assertEquals("fido2-hmac", stanzas[0].type)
        assertEquals(5, stanzas[0].args.size)
        assertEquals("AAI", stanzas[0].args[0])
        assertEquals(43, stanzas[0].args[1].length)
        assertEquals("AQ", stanzas[0].args[2])
        assertEquals(listOf(Fido2Hmac.Challenge(cred, salt, true)), Fido2Hmac.challenges(stanzas))
        val k = key()
        assertEquals("round trip", String(Age.decrypt(file, listOf(Fido2HmacIdentity(null, k)))))
        assertEquals(1, k.taps)
    }

    @Test
    fun aFileToBothAKeyAndAPassphraselessKeyOpensWithEither() {
        val software = X25519Identity.generate()
        val file = Age.encrypt("two".toByteArray(), listOf(X25519Recipient(software.publicKey), Fido2HmacRecipient(recipientNoPin)))
        val k = key(pin = false)
        // The software key goes first and the security key is never asked.
        assertEquals("two", String(Age.decrypt(file, listOf(Fido2HmacIdentity(null, k), software))))
        assertEquals(0, k.taps)
        assertEquals("two", String(Age.decrypt(file, listOf(Fido2HmacIdentity(null, k)))))
        assertEquals(1, k.taps)
    }

    @Test
    fun postQuantumRecipientsRoundTrip() {
        val pq = Fido2Hmac.publicKey(secret, postQuantum = true)
        val recipient = Fido2HmacRecipient(pq, Fido2Hmac.Challenge(cred, salt, false))
        assertTrue(recipient.postQuantum)
        assertEquals(setOf(POSTQUANTUM_LABEL), recipient.labels())
        val again = Fido2HmacRecipient(recipient.toBech32())
        assertArrayEquals(pq, again.publicKey)
        assertEquals(3, again.toBytes()[1].toInt())
        val file = Age.encrypt("pq".toByteArray(), listOf(again))
        val stanza = AgeHeader.parse(file).stanzas.single()
        assertTrue(stanza.args[1].length != 43)
        assertEquals("pq", String(Age.decrypt(file, listOf(Fido2HmacIdentity(null, key(pin = false))))))
        assertTrue(Fido2Hmac.nativeRecipientString(pq).startsWith("age1pq1"))
    }

    @Test
    fun aPostQuantumRecipientDoesNotMixWithAClassicOne() {
        val pq = Fido2HmacRecipient(Fido2Hmac.publicKey(secret, postQuantum = true), Fido2Hmac.Challenge(cred, salt, false))
        assertThrows<Exception> { Age.encrypt("x".toByteArray(), listOf(pq, Fido2HmacRecipient(recipientNoPin))) }
    }

    @Test
    fun challengesAreListedOnce() {
        val stanzas = listOf(pluginStanza(), pluginStanza(), Stanza("X25519", listOf(share), Stanza.base64Decode(body)))
        assertEquals(1, Fido2Hmac.challenges(stanzas).size)
        assertTrue(Fido2Hmac.hasNativeStanza(stanzas))
        assertFalse(Fido2Hmac.hasNativeStanza(listOf(pluginStanza())))
    }
}
