package com.agepony.core.piv

import com.agepony.core.Age
import com.agepony.core.crypto.MLKEM768
import com.agepony.core.crypto.P256Curve
import com.agepony.core.crypto.P256SoftwareKey
import com.agepony.core.recipients.AgeRecipient
import com.agepony.core.recipients.TagRecipient
import com.agepony.core.recipients.TagStanzaVersion
import com.agepony.core.recipients.X25519Identity
import com.agepony.core.recipients.X25519Recipient
import com.agepony.core.recipients.YubiKeyHybridAgreement
import com.agepony.core.recipients.YubiKeyHybridIdentity
import com.agepony.core.recipients.YubiKeyHybridSecrets
import com.agepony.core.recipients.YubiKeyHybridSeedMismatch
import com.agepony.core.recipients.YubiKeyStub
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.math.BigInteger
import java.security.MessageDigest
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * A PIV card with data objects: one P-256 key in [slot], PIN 123456, and whatever [objects]
 * holds, keyed by object id in hex. Ids in [behindPin] answer 6982 until the PIN is verified.
 */
class FakeObjectCard(
    private val key: BigInteger,
    private val slot: Int,
    val objects: MutableMap<String, ByteArray> = HashMap(),
    private val behindPin: Set<String> = setOf("5fc121"),
    private val serial: Long = 12345678,
) : Piv.Card {
    var pinVerified = false
    var ecdhCalls = 0
    val log = ArrayList<String>()
    private var pending = ByteArray(0)

    override fun transmit(apdu: ByteArray): ByteArray {
        val ins = apdu[1].toInt() and 0xff
        return when (ins) {
            0xA4 -> sw(0x9000)
            0xF8 -> byteArrayOf((serial shr 24).toByte(), (serial shr 16).toByte(), (serial shr 8).toByte(), serial.toByte()) + sw(0x9000)
            0x20 -> {
                log.add("verify")
                val pin = String(apdu.copyOfRange(5, 13), Charsets.ISO_8859_1).filter { it.isDigit() }
                if (pin == "123456") { pinVerified = true; sw(0x9000) } else sw(0x63C2)
            }
            0xCB -> {
                val id = hex(apdu.copyOfRange(7, 10))
                log.add("get $id")
                val contents = objects[id]
                when {
                    id in behindPin && !pinVerified -> sw(0x6982)
                    contents == null -> sw(0x6A82)
                    else -> { pending = Tlv.encode(0x53, contents); chunk() }
                }
            }
            0xC0 -> chunk()
            0x87 -> {
                if ((apdu[3].toInt() and 0xff) != slot) return sw(0x6A80)
                if (!pinVerified) return sw(0x6982)
                log.add("ecdh")
                ecdhCalls++
                val body = if ((apdu[4].toInt() and 0xff) == 0x81) apdu.copyOfRange(6, apdu.size) else apdu.copyOfRange(5, 5 + (apdu[4].toInt() and 0xff))
                val peer = Tlv.find(Tlv.find(body, 0x7C)!!, 0x85)!!
                Tlv.encode(0x7C, Tlv.encode(0x82, P256SoftwareKey(key).sharedX(peer))) + sw(0x9000)
            }
            else -> sw(0x6D00)
        }
    }

    private fun chunk(): ByteArray {
        val n = minOf(200, pending.size)
        val out = pending.copyOfRange(0, n)
        pending = pending.copyOfRange(n, pending.size)
        return out + if (pending.isEmpty()) sw(0x9000) else sw(0x6100 or minOf(pending.size, 255))
    }

    private fun sw(v: Int) = byteArrayOf((v shr 8).toByte(), v.toByte())

    companion object {
        fun hex(b: ByteArray): String = b.joinToString("") { "%02x".format(it) }
    }
}

/**
 * Hybrid YubiKey identities (5.3.0, age-plugin-yubikey 0.6.0): the three stub layouts, the slot
 * certificate with its ML-KEM key, the piv-data object and its sealed seed, and a decrypt that
 * takes one ECDH and one seed read.
 *
 * The fixed byte strings below were made outside this code, with Python's `cryptography`,
 * following the C2SP piv-data and piv-hybrid layouts as the plugin writes them.
 */
class YubiKeyHybridTest {
    private val d = BigInteger("60cda4181bd5744a6c0b3ecadc89f7ca528c4dea68c8643549c163e93fd2f587", 16)
    private val point = P256Curve.uncompressed(P256Curve.publicPoint(d))
    private val compressed = P256Curve.compressed(P256Curve.publicPoint(d))
    private val slot = 0x83

    private fun unhex(s: String) = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
    private fun b64(s: String) = Base64.getDecoder().decode(s)
    private fun sha256(b: ByteArray) = MessageDigest.getInstance("SHA-256").digest(b)

    // ---- fixtures made with Python ----

    private val fixtureBinding = unhex("d7c39ec860352527f1410efe557df3f8676c07d13129b2158344b71462a2ef53")
    private val fixtureSeed = ByteArray(64) { it.toByte() }
    private val fixtureSealingKey = ByteArray(32) { (100 + it).toByte() }
    /** piv-data for slot 83: an entry of another kind, then the hybrid key sealed (type 1). */
    private val fixtureSealed = b64("YzJzcC5vcmcvcGl2LWRhdGHXw57IYDUlJ/FBDv5VffP4Z2wH0TEpshWDRLcUYqLvUxFleGFtcGxlLmNvbS9vdGhlcgcAAwECAxNjMnNwLm9yZy9waXYtaHlicmlkAQByyMnKy8zNzs/Q0dLTXBaYhF9mbnSs2dDuBJshboRKIOAp826ZhRv9F2pFosaJKyeXuPKR+zlQU/wSfko7x7xUMg1tiTLtsiksddzhsjIW63P4dJOv9BoLmev/LjnCgrGsHPap9MNqlMZDsiRx61KaZZtT")
    /** The same key stored in the clear (type 0), as for a slot with PIN policy "never". */
    private val fixturePlain = b64("YzJzcC5vcmcvcGl2LWRhdGHXw57IYDUlJ/FBDv5VffP4Z2wH0TEpshWDRLcUYqLvUxNjMnNwLm9yZy9waXYtaHlicmlkAABWMFQCAQAwCwYJYIZIAWUDBAQCBEKAQAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=")
    /** Printed Information: E1 { a reserved field with a two-byte tag, C1 = the sealing key }. */
    private val fixtureIris = unhex("e1279f7f02aabbc1206465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f80818283")
    /** A slot certificate with the critical piv-hybrid extension; its ML-KEM key is 1152 zero bytes, then 32 of 0x11. */
    private val fixtureCert = b64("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")
    private val fixtureCertNotCritical = b64("MIIGMzCCBdigAwIBAgICEjQwCgYIKoZIzj0EAwIwOTEaMBgGA1UEAwwRYWdlIGlkZW50aXR5IFRFU1QxGzAZBgNVBAoMEmFnZS1wbHVnaW4teXViaWtleTAeFw0yNjEyMDEwMDAwMDBaFw0zNjEyMDEwMDAwMDBaMDkxGjAYBgNVBAMMEWFnZSBpZGVudGl0eSBURVNUMRswGQYDVQQKDBJhZ2UtcGx1Z2luLXl1YmlrZXkwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQJPmrO6hFIw1SMqKOwZlg5+E2FNTBK7AdpaiUCpv3Gv/NLuvgMa+jCYTESnvtcUb7UfX1TCr6+HJlZzEgqvP1bo4IEzjCCBMowggTGBgorBgEEAYP6PQMBBIIEtjCCBLIwCwYJYIZIAWUDBAQCA4IEoQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAARERERERERERERERERERERERERERERERERERERERERETAKBggqhkjOPQQDAgNJADBGAiEA9qSZgpvu0hXDQJTk/raEaWjbThnqy5oRY/uT789R9sgCIQDb1qVMXSIiTEvvH4ZrWwdFT67qHLaEmKbk2ZR+R3Jg5A==")
    /** The classic slot certificate YubiKeyPivTest uses: same P-256 key, no extension of ours. */
    private val classicCert = b64("MIIBxzCCAW2gAwIBAgIUDyEblkoM2MCTYtnPpEzaivk20yIwCgYIKoZIzj0EAwIwOTEaMBgGA1UEAwwRYWdlIGlkZW50aXR5IFRFU1QxGzAZBgNVBAoMEmFnZS1wbHVnaW4teXViaWtleTAeFw0yNjA5MjMwMzAzMDFaFw0zNjA5MjAwMzAzMDFaMDkxGjAYBgNVBAMMEWFnZSBpZGVudGl0eSBURVNUMRswGQYDVQQKDBJhZ2UtcGx1Z2luLXl1YmlrZXkwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQJPmrO6hFIw1SMqKOwZlg5+E2FNTBK7AdpaiUCpv3Gv/NLuvgMa+jCYTESnvtcUb7UfX1TCr6+HJlZzEgqvP1bo1MwUTAdBgNVHQ4EFgQUMGDL+y60S+eoXlwcltyFx5GlD5gwHwYDVR0jBBgwFoAUMGDL+y60S+eoXlwcltyFx5GlD5gwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNIADBFAiBDJsrW5Difydm8s6SQEvpqskTc/u4aIWV6wEL/uwwYAwIhAKOAQ13PEjt/kV5Mc2knLK6aTLyE1L4IsEH0kiZswp2E")

    // ---- stubs ----

    @Test
    fun legacyStubIsNineBytesAndUnchanged() {
        val stub = YubiKeyStub(12345678, 0x82, YubiKeyStub.staticTag(compressed))
        assertEquals(9, stub.toBytes().size)
        assertTrue(stub.isLegacy)
        assertFalse(stub.hybrid)
        assertEquals(stub, YubiKeyStub.fromBytes(stub.toBytes()))
        assertTrue(stub.matchesKey(compressed))
        assertTrue(stub.matchesKey(point))
        // Four bytes are a legacy tag whatever they start with.
        val odd = YubiKeyStub.fromBytes(unhex("4e61bc00" + "82" + "01aabbcc"))
        assertTrue(odd.isLegacy)
        assertArrayEquals(unhex("01aabbcc"), odd.tag)
    }

    @Test
    fun typedClassicStubCarriesTheWholeDigest() {
        val stub = YubiKeyStub.forKey(12345678, 0x82, compressed)
        val expected = unhex("4e61bc00" + "82" + "01") + sha256(compressed)
        assertArrayEquals(expected, stub.toBytes())
        val parsed = YubiKeyStub.parse(stub.encode())
        assertEquals(stub, parsed)
        assertFalse(parsed.isLegacy)
        assertFalse(parsed.hybrid)
        assertEquals(12345678L, parsed.serial)
        assertEquals(0x82, parsed.slot)
        // Its tag is the legacy tag, which is what a piv-p256 stanza carries.
        assertArrayEquals(YubiKeyStub.staticTag(compressed), parsed.tag)
        assertTrue(parsed.matchesKey(compressed))
        assertFalse(parsed.matchesKey(P256Curve.compressed(P256Curve.publicPoint(BigInteger.TEN))))
    }

    @Test
    fun typedHybridStubBindsBothKeys() {
        val publicKey = MLKEM768.keyPairFromSeed(fixtureSeed).encapsulationKey + point
        val stub = YubiKeyStub.forHybridKey(12345678, slot, publicKey)
        val expected = unhex("4e61bc00" + "83" + "02") + sha256(publicKey) + sha256(point).copyOf(4)
        assertArrayEquals(expected, stub.toBytes())
        val parsed = YubiKeyStub.parse(stub.encode())
        assertEquals(stub, parsed)
        assertTrue(parsed.hybrid)
        assertTrue(parsed.matchesKey(publicKey))
        // The P-256 key alone is not this identity, and neither is another ML-KEM key beside it.
        assertFalse(parsed.matchesKey(compressed))
        val other = MLKEM768.keyPairFromSeed(ByteArray(64) { 9 }).encapsulationKey + point
        assertFalse(parsed.matchesKey(other))
    }

    @Test
    fun unknownStubLayoutsAreRefused() {
        val head = unhex("4e61bc00" + "82")
        assertThrows<IllegalArgumentException> { YubiKeyStub.fromBytes(head + byteArrayOf(3) + ByteArray(32)) }
        assertThrows<IllegalArgumentException> { YubiKeyStub.fromBytes(head + byteArrayOf(2) + ByteArray(32)) }
        assertThrows<IllegalArgumentException> { YubiKeyStub.fromBytes(head + byteArrayOf(1) + ByteArray(36)) }
        assertThrows<IllegalArgumentException> { YubiKeyStub.fromBytes(head + ByteArray(5)) }
        assertThrows<IllegalArgumentException> { YubiKeyStub.fromBytes(head) }
    }

    // ---- the slot certificate ----

    @Test
    fun hybridCertificateGivesBothPublicKeys() {
        val cert = SlotCertificate.parse(fixtureCert)
        assertArrayEquals(point, cert.p256PublicKey)
        assertArrayEquals(ByteArray(1152) + ByteArray(32) { 0x11 }, cert.mlkemPublicKey)
        assertEquals(1249, cert.hybridPublicKey!!.size)
    }

    @Test
    fun classicCertificateHasNoMlKemKey() {
        val cert = SlotCertificate.parse(classicCert)
        assertArrayEquals(point, cert.p256PublicKey)
        assertNull(cert.mlkemPublicKey)
        assertNull(cert.hybridPublicKey)
    }

    @Test
    fun aHybridExtensionThatIsNotCriticalIsRefused() {
        assertThrows<Piv.PivException> { SlotCertificate.parse(fixtureCertNotCritical) }
    }

    @Test
    fun damagedCertificatesAreRefusedNotCrashedOn() {
        for (cut in listOf(0, 1, 2, 10, 100, fixtureCert.size - 1)) {
            assertThrows<Piv.PivException> { SlotCertificate.parse(fixtureCert.copyOf(cut)) }
        }
        val longLength = fixtureCert.copyOf().also { it[1] = 0x84.toByte() }
        assertThrows<Piv.PivException> { SlotCertificate.parse(longLength) }
    }

    @Test
    fun readsTheCertificateFromTheCard() {
        val wrapped = Tlv.encode(0x70, fixtureCert) + Tlv.encode(0x71, byteArrayOf(0)) + Tlv.encode(0xFE, ByteArray(0))
        val card = FakeObjectCard(d, slot, hashMapOf("5fc10e" to wrapped))
        Piv.select(card)
        assertArrayEquals(point, Piv.readSlotCertificate(card, slot).p256PublicKey)
        val e = assertThrows<Piv.PivException> { Piv.readSlotCertificate(card, 0x84) }
        assertEquals(Piv.PivException.Reason.NO_KEY_IN_SLOT, e.reason)
    }

    // ---- piv-data ----

    @Test
    fun bindingIsTheHashOfTheP256Spki() {
        assertArrayEquals(fixtureBinding, PivData.binding(point))
        assertArrayEquals(fixtureBinding, PivData.binding(compressed))
        assertArrayEquals(unhex("5fa183"), PivData.slotObjectId(0x83))
    }

    @Test
    fun sealedSeedOpensWithTheSealingKey() {
        val entries = PivData.entries(fixtureSealed, fixtureBinding)!!
        assertEquals(listOf("example.com/other", PivData.HYBRID_ENTRY), entries.map { it.name })
        assertArrayEquals(fixtureSealingKey, PivData.sealingKey(fixtureIris))
        val seed = PivData.hybridSeed(slot, point, fixtureSealed) { PivData.sealingKey(fixtureIris) }
        assertArrayEquals(fixtureSeed, seed)
    }

    @Test
    fun plainSeedNeverAsksForTheSealingKey() {
        val seed = PivData.hybridSeed(slot, point, fixturePlain) { throw AssertionError("asked for the sealing key") }
        assertArrayEquals(fixtureSeed, seed)
    }

    private fun reason(block: () -> Unit) = assertThrows<PivData.HybridKeyException> { block() }.reason

    @Test
    fun missingSeedsAreToldApartFromDamagedOnes() {
        val key = { PivData.sealingKey(fixtureIris) }
        val missing = PivData.HybridKeyException.Reason.MISSING
        val damaged = PivData.HybridKeyException.Reason.DAMAGED
        // No object, an object that isn't piv-data, one left by another key, one with no hybrid entry.
        assertEquals(missing, reason { PivData.hybridSeed(slot, point, null, key) })
        assertEquals(missing, reason { PivData.hybridSeed(slot, point, "something else".toByteArray(), key) })
        val otherKey = P256Curve.uncompressed(P256Curve.publicPoint(BigInteger.TEN))
        assertEquals(missing, reason { PivData.hybridSeed(slot, otherKey, fixtureSealed, key) })
        val onlyOther = fixtureSealed.copyOf(17 + 32 + 1 + 17 + 3 + 3)
        assertEquals(missing, reason { PivData.hybridSeed(slot, point, onlyOther, key) })
        // No sealing key on the YubiKey.
        assertEquals(PivData.HybridKeyException.Reason.NO_SEALING_KEY, reason { PivData.hybridSeed(slot, point, fixtureSealed) { null } })
        // Sealed for slot 83: read as another slot's, with the wrong key, or changed, it doesn't open.
        assertEquals(damaged, reason { PivData.hybridSeed(0x84, point, fixtureSealed, key) })
        assertEquals(damaged, reason { PivData.hybridSeed(slot, point, fixtureSealed) { ByteArray(32) } })
        val flipped = fixtureSealed.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() }
        assertEquals(damaged, reason { PivData.hybridSeed(slot, point, flipped, key) })
        assertEquals(damaged, reason { PivData.hybridSeed(slot, point, fixtureSealed.copyOf(fixtureSealed.size - 5), key) })
        // A plain entry that isn't a seed-only ML-KEM-768 key.
        val shortKey = fixturePlain.copyOf(fixturePlain.size - 1).also { it[17 + 32 + 1 + 19 + 2] = 85 }
        assertEquals(damaged, reason { PivData.hybridSeed(slot, point, shortKey, key) })
    }

    @Test
    fun printedInformationThatIsNotOursGivesNoKey() {
        assertNull(PivData.sealingKey(ByteArray(0)))
        assertNull(PivData.sealingKey(unhex("88021234")))
        assertNull(PivData.sealingKey(unhex("e1039f7f00")))
        assertNull(PivData.sealingKey(fixtureIris.copyOf(fixtureIris.size - 1)))
        assertNull(PivData.sealingKey(fixtureIris + byteArrayOf(0)))
        // A key of the wrong length, and two keys.
        assertNull(PivData.sealingKey(unhex("e103c10142")))
        val twice = unhex("e144") + (unhex("c120") + fixtureSealingKey) + (unhex("c120") + fixtureSealingKey)
        assertNull(PivData.sealingKey(twice))
    }

    // ---- a decrypt ----

    private fun seal(seed: ByteArray, sealingKey: ByteArray, slot: Int, p256: ByteArray): ByteArray {
        val name = PivData.HYBRID_ENTRY.toByteArray()
        val nonce = ByteArray(12) { (it + 1).toByte() }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(sealingKey, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(PivData.slotObjectId(slot) + PivData.binding(p256) + name)
        val value = nonce + cipher.doFinal(unhex("3054020100300b060960864801650304040204428040") + seed)
        return "c2sp.org/piv-data".toByteArray() + PivData.binding(p256) + byteArrayOf(name.size.toByte()) + name +
            byteArrayOf(1, (value.size shr 8).toByte(), value.size.toByte()) + value
    }

    private class Key(val card: FakeObjectCard, val publicKey: ByteArray, val stub: YubiKeyStub, val identity: YubiKeyHybridIdentity)

    /** A hybrid key in slot 83, its seed sealed, opened the way the app's tap does it. */
    private fun hybridKey(seed: ByteArray = ByteArray(64) { (it * 3).toByte() }, storedSeed: ByteArray = seed, pin: String? = "123456"): Key {
        val publicKey = MLKEM768.keyPairFromSeed(seed).encapsulationKey + point
        val stub = YubiKeyStub.forHybridKey(12345678, slot, publicKey)
        val card = FakeObjectCard(
            d, slot,
            hashMapOf("5fa183" to seal(storedSeed, fixtureSealingKey, slot, point), "5fc121" to fixtureIris),
        )
        val tap = YubiKeyHybridAgreement { peer ->
            Piv.select(card)
            pin?.let { Piv.verifyPin(card, it) }
            val shared = Piv.ecdh(card, slot, peer)
            YubiKeyHybridSecrets(shared, Piv.readHybridSeed(card, slot, point))
        }
        return Key(card, publicKey, stub, YubiKeyHybridIdentity(stub, publicKey, tap))
    }

    @Test
    fun decryptsBothHybridStanzaVersionsWithOneTapEach() {
        val key = hybridKey()
        val pt = "for the hybrid yubikey".toByteArray()
        for (version in TagStanzaVersion.values()) {
            key.card.log.clear()
            val recipient = AgeRecipient { TagRecipient(key.publicKey).wrap(it, null, version) }
            val ct = Age.encrypt(pt, listOf(recipient))
            assertArrayEquals(pt, Age.decrypt(ct, listOf(key.identity)))
            // The PIN, the ECDH, and only then the two objects: the seed is behind the PIN, and a
            // PIN-always slot spends its PIN check on the next private-key operation.
            assertEquals(listOf("verify", "ecdh", "get 5fa183", "get 5fc121"), key.card.log)
        }
        assertEquals(2, key.card.ecdhCalls)
    }

    @Test
    fun aFileForAnotherKeyNeverReachesTheCard() {
        val key = hybridKey()
        val classic = Age.encrypt("x".toByteArray(), listOf(TagRecipient(compressed)))
        assertThrows<Exception> { Age.decrypt(classic, listOf(key.identity)) }
        val otherHybrid = MLKEM768.keyPairFromSeed(ByteArray(64) { 7 }).encapsulationKey + point
        assertThrows<Exception> { Age.decrypt(Age.encrypt("x".toByteArray(), listOf(TagRecipient(otherHybrid))), listOf(key.identity)) }
        val x = X25519Identity.generate()
        val both = Age.encrypt("x".toByteArray(), listOf(X25519Recipient(x.publicKey)))
        Age.decrypt(both, listOf(key.identity, x))
        assertEquals(0, key.card.ecdhCalls)
        assertTrue(key.card.log.isEmpty())
    }

    @Test
    fun aSealedSeedNeedsThePin() {
        val key = hybridKey()
        Piv.select(key.card)
        assertThrows<Piv.PinRequiredException> { Piv.readHybridSeed(key.card, slot, point) }
        Piv.verifyPin(key.card, "123456")
        assertEquals(64, Piv.readHybridSeed(key.card, slot, point).size)
    }

    @Test
    fun aSlotWithNoSeedSaysSo() {
        val key = hybridKey()
        key.card.objects.remove("5fa183")
        val ct = Age.encrypt("x".toByteArray(), listOf(TagRecipient(key.publicKey)))
        val e = assertThrows<PivData.HybridKeyException> { Age.decrypt(ct, listOf(key.identity)) }
        assertEquals(PivData.HybridKeyException.Reason.MISSING, e.reason)
    }

    @Test
    fun aSeedForAnotherKeyIsRefused() {
        val key = hybridKey(storedSeed = ByteArray(64) { 5 })
        val ct = Age.encrypt("x".toByteArray(), listOf(TagRecipient(key.publicKey)))
        assertThrows<YubiKeyHybridSeedMismatch> { Age.decrypt(ct, listOf(key.identity)) }
    }

    @Test
    fun anIdentityNeedsItsOwnStubAndAHybridKey() {
        val key = hybridKey()
        val tap = YubiKeyHybridAgreement { throw AssertionError("not reached") }
        assertThrows<IllegalArgumentException> { YubiKeyHybridIdentity(YubiKeyStub.forKey(1, slot, compressed), key.publicKey, tap) }
        assertThrows<IllegalArgumentException> { YubiKeyHybridIdentity(key.stub, compressed, tap) }
        val other = MLKEM768.keyPairFromSeed(ByteArray(64) { 7 }).encapsulationKey + point
        assertThrows<IllegalArgumentException> { YubiKeyHybridIdentity(key.stub, other, tap) }
    }

    // ---- identity files ----

    @Test
    fun identityFileFromZeroSixZeroHybrid() {
        val key = hybridKey()
        val text = """
            #       Serial: 12345678, Slot: 2
            #         Name: age identity TEST
            #      Created: Thu, 03 Dec 2026 10:00:00 +0000
            #   PIN policy: Once   (A PIN is required once per session, if set)
            # Touch policy: Always (A physical touch is required for every decryption)
            #    Recipient: ${TagRecipient(key.publicKey).toBech32()}
            ${key.stub.encode()}
        """.trimIndent()
        assertTrue(YubiKeyIdentityFile.contains(text))
        val file = YubiKeyIdentityFile.parse(text)
        assertEquals(key.stub, file.stub)
        assertTrue(file.stub.hybrid)
        assertArrayEquals(key.publicKey, file.publicKey)
        assertEquals(YubiKeyPinPolicy.REQUIRED, file.pinPolicy)
    }

    @Test
    fun identityFileFromZeroSixZeroClassic() {
        val stub = YubiKeyStub.forKey(12345678, 0x82, compressed)
        val text = """
            #   PIN policy: Never  (A PIN is NOT required to decrypt)
            # Legacy recipient: ${com.agepony.core.recipients.P256Recipient(compressed).toBech32()}
            #    Recipient: ${TagRecipient(compressed).toBech32()}
            ${stub.encode()}
        """.trimIndent()
        val file = YubiKeyIdentityFile.parse(text)
        assertEquals(stub, file.stub)
        assertArrayEquals(compressed, file.publicKey)
        assertEquals(YubiKeyPinPolicy.NOT_REQUIRED, file.pinPolicy)
        // With only the new recipient line it reads the same.
        val bare = "# Recipient: ${TagRecipient(compressed).toBech32()}\n${stub.encode()}"
        assertArrayEquals(compressed, YubiKeyIdentityFile.parse(bare).publicKey)
    }

    @Test
    fun aRecipientThatIsNotTheStubsIsIgnored() {
        val key = hybridKey()
        val classicLine = "# Recipient: ${TagRecipient(compressed).toBech32()}\n${key.stub.encode()}"
        assertNull(YubiKeyIdentityFile.parse(classicLine).publicKey)
        val hybridLine = "# Recipient: ${TagRecipient(key.publicKey).toBech32()}\n${YubiKeyStub.forKey(1, 0x82, compressed).encode()}"
        assertNull(YubiKeyIdentityFile.parse(hybridLine).publicKey)
    }
}
