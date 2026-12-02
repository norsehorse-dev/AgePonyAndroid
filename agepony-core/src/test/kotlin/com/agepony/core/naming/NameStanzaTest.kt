package com.agepony.core.naming

import com.agepony.core.Age
import com.agepony.core.AgeHeader
import com.agepony.core.GoAge
import com.agepony.core.Stanza
import com.agepony.core.crypto.ChaChaPoly
import com.agepony.core.recipients.ScryptRecipient
import com.agepony.core.recipients.X25519Identity
import com.agepony.core.recipients.X25519Recipient
import com.agepony.core.signing.SSHSig
import com.agepony.core.signing.SSHSigner
import com.agepony.core.signing.SignatureStanza
import com.agepony.core.signing.SignedEncryption
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.security.SecureRandom

/**
 * `agepony.com/name v1` (5.2.0, AgePonyiOS #4). Mirrors iOS NameStanzaTests. The vector body is
 * the iOS test vector, which was also computed independently (Python `cryptography`: HKDF-SHA256
 * and ChaCha20-Poly1305) from the layout, so a pass means Android writes the same bytes as iOS.
 */
class NameStanzaTest {

    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it.toInt() and 0xff) }
    private fun unhex(s: String) = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

    private val vectorKey = ByteArray(16) { it.toByte() }
    private val vectorNonce = unhex("a0a1a2a3a4a5a6a7a8a9aaab")

    private fun recipient(id: X25519Identity) = X25519Recipient(id.publicKey)

    // --- Vector ---

    @Test
    fun vectorKeyDerivation() {
        assertEquals(VECTOR_KEY, hex(NameStanza.key(vectorKey)))
    }

    @Test
    fun vectorBodyMatchesIos() {
        val stanza = NameStanza.build(vectorKey, "tax-return-2025.pdf", vectorNonce)
        assertEquals("agepony.com/name", stanza.type)
        assertEquals(listOf("v1"), stanza.args)
        assertEquals(NameStanza.BODY_LENGTH, stanza.body.size)
        assertEquals(284, stanza.body.size)
        assertEquals(TEST_VECTOR_BODY, hex(stanza.body))
    }

    @Test
    fun vectorOpens() {
        val stanza = Stanza("agepony.com/name", listOf("v1"), unhex(TEST_VECTOR_BODY))
        assertEquals(NameStanza.Opening.Opened("tax-return-2025.pdf"), NameStanza.openHeader(vectorKey, listOf(stanza)))
    }

    @Test
    fun bodyLengthDoesNotDependOnName() {
        val short = NameStanza.build(vectorKey, "a")
        val long = NameStanza.build(vectorKey, "b".repeat(200) + ".txt")
        assertEquals(short.body.size, long.body.size)
    }

    // --- Round trips ---

    @Test
    fun roundTripBuffered() {
        val id = X25519Identity.generate()
        val plaintext = "hello".toByteArray()
        val file = Age.encrypt(plaintext, listOf(recipient(id)), hidingName = "holiday photo.jpg")
        val r = Age.decryptAndRecoverSignature(file, listOf(id))
        assertArrayEquals(plaintext, r.plaintext)
        assertEquals(NameStanza.Opening.Opened("holiday photo.jpg"), r.name)
        assertEquals("holiday photo.jpg", r.name.name)
        assertSame(SignatureStanza.Opening.Absent, r.signature)
    }

    @Test
    fun roundTripStreaming() {
        val id = X25519Identity.generate()
        val plaintext = ByteArray(200_000) { (it * 13).toByte() }
        val sink = ByteArrayOutputStream()
        Age.encryptStream(ByteArrayInputStream(plaintext), listOf(recipient(id)), sink, hidingName = "video.mov")
        val out = ByteArrayOutputStream()
        val extras = Age.decryptStreamReadingHeader(ByteArrayInputStream(sink.toByteArray()), listOf(id), out)
        assertArrayEquals(plaintext, out.toByteArray())
        assertEquals(NameStanza.Opening.Opened("video.mov"), extras.name)
        assertSame(SignatureStanza.Opening.Absent, extras.signature)
    }

    @Test
    fun plainDecryptIgnoresStanza() {
        val id = X25519Identity.generate()
        val file = Age.encrypt("x".toByteArray(), listOf(recipient(id)), hidingName = "secret.txt")
        assertArrayEquals("x".toByteArray(), Age.decrypt(file, listOf(id)))
        val out = ByteArrayOutputStream()
        Age.decryptStream(ByteArrayInputStream(file), listOf(id), out)
        assertArrayEquals("x".toByteArray(), out.toByteArray())
    }

    /** Go age skips the unknown stanza and returns the bare file. */
    @Test
    fun plainAgeReturnsTheBareFile() {
        val id = X25519Identity.generate()
        val file = Age.encrypt("bare".toByteArray(), listOf(recipient(id)), hidingName = "secret.txt")
        assumeTrue(GoAge.bin != null, "Go age not installed")
        assertArrayEquals("bare".toByteArray(), GoAge.decrypt(file, id.toBech32()))
    }

    @Test
    fun noNameMeansAbsent() {
        val id = X25519Identity.generate()
        val file = Age.encrypt("x".toByteArray(), listOf(recipient(id)))
        val header = AgeHeader.parse(file)
        assertNull(NameStanza.find(header.stanzas))
        assertEquals(listOf("X25519"), header.stanzas.map { it.type })
        assertSame(NameStanza.Opening.Absent, Age.decryptAndRecoverSignature(file, listOf(id)).name)
        assertNull(NameStanza.Opening.Absent.name)
    }

    @Test
    fun passphraseRefused() {
        val pw = listOf(ScryptRecipient("pw", 10))
        assertThrows<NameStanza.PassphraseRecipientException> {
            Age.encrypt("x".toByteArray(), pw, hidingName = "a.txt")
        }
        assertThrows<NameStanza.PassphraseRecipientException> {
            Age.encryptStream(ByteArrayInputStream("x".toByteArray()), pw, ByteArrayOutputStream(), hidingName = "a.txt")
        }
    }

    @Test
    fun otherRecipientCantReadName() {
        val id = X25519Identity.generate()
        val file = Age.encrypt("x".toByteArray(), listOf(recipient(id)), hidingName = "secret.txt")
        val header = AgeHeader.parse(file)
        val stanza = NameStanza.find(header.stanzas)
        assertNotNull(stanza)
        assertFalse(String(stanza!!.body, Charsets.ISO_8859_1).contains("secret"))
        val opening = NameStanza.openHeader(ByteArray(16) { 9 }, header.stanzas)
        assertTrue(opening is NameStanza.Opening.Unreadable, "a wrong key must not open the name")
    }

    /** Swapping the name stanza under the original header MAC fails the MAC. */
    @Test
    fun tamperedNameStanzaFailsMAC() {
        val id = X25519Identity.generate()
        val file = Age.encrypt("x".toByteArray(), listOf(recipient(id)), hidingName = "a.txt")
        val header = AgeHeader.parse(file)
        val key = header.stanzas.firstNotNullOf { id.unwrap(it) }
        val swapped = NameStanza.build(key, "b.txt")
        val stanzas = header.stanzas.map { if (it.type == NameStanza.TYPE) swapped else it }

        val original = String(file.copyOfRange(0, header.payloadStart), Charsets.US_ASCII)
        val macLine = original.split("\n").first { it.startsWith("---") }
        val rebuilt = String(AgeHeader.serialize(stanzas, key), Charsets.US_ASCII).split("\n").toMutableList()
        rebuilt[rebuilt.indexOfFirst { it.startsWith("---") }] = macLine
        val forged = rebuilt.joinToString("\n").toByteArray(Charsets.US_ASCII) +
            file.copyOfRange(header.payloadStart, file.size)
        assertThrows<Exception> { Age.decrypt(forged, listOf(id)) }
    }

    // --- Signing ---

    private val rng = SecureRandom()
    private val seed = ByteArray(32).also { rng.nextBytes(it) }
    private val pub = Ed25519PrivateKeyParameters(seed, 0).generatePublicKey().encoded

    private fun signedHidden(id: X25519Identity, plaintext: ByteArray, name: String): ByteArray {
        val enc = SignedEncryption.prepare(listOf(recipient(id)), hidingName = name)
        assertEquals(NameStanza.TYPE, enc.recipientStanzas.last().type)
        val hash = enc.messageHash(SSHSig.hashMessage(plaintext, SSHSig.HASH_SHA512))
        val sig = SSHSigner.signEd25519Hashed(seed, pub, hash, SignatureStanza.NAMESPACE_V2)
        return enc.encrypt(plaintext, sig)
    }

    @Test
    fun signedHiddenNameIsCoveredBySignature() {
        val id = X25519Identity.generate()
        val plaintext = "signed and named".toByteArray()
        val file = signedHidden(id, plaintext, "contract.pdf")

        val r = Age.decryptAndRecoverSignature(file, listOf(id))
        assertEquals(NameStanza.Opening.Opened("contract.pdf"), r.name)
        val opened = r.signature as SignatureStanza.Opening.Opened
        assertEquals(2, opened.version)
        assertTrue(opened.verify(r.plaintext, allowNoTouch = true).valid)

        // Header order: recipients, name, signature.
        assertEquals(listOf("X25519", NameStanza.TYPE, SignatureStanza.TYPE), AgeHeader.parse(file).stanzas.map { it.type })
    }

    /** Someone holding the file key can re-MAC a new name, but the v2 signature then fails. */
    @Test
    fun swappedNameWithFreshMacBreaksTheSignature() {
        val id = X25519Identity.generate()
        val plaintext = "signed and named".toByteArray()
        val file = signedHidden(id, plaintext, "contract.pdf")
        val header = AgeHeader.parse(file)
        val key = header.stanzas.firstNotNullOf { id.unwrap(it) }
        val stanzas = header.stanzas.map { if (it.type == NameStanza.TYPE) NameStanza.build(key, "invoice.pdf") else it }
        val forged = AgeHeader.serialize(stanzas, key) + file.copyOfRange(header.payloadStart, file.size)

        val r = Age.decryptAndRecoverSignature(forged, listOf(id))
        assertEquals(NameStanza.Opening.Opened("invoice.pdf"), r.name)
        val opened = r.signature as SignatureStanza.Opening.Opened
        assertFalse(opened.verify(r.plaintext, allowNoTouch = true).valid)
    }

    @Test
    fun signedHiddenNameStreaming() {
        val id = X25519Identity.generate()
        val plaintext = ByteArray(150_000) { (it * 7).toByte() }
        val sha = SSHSig.hashMessage(plaintext, SSHSig.HASH_SHA512)
        val enc = SignedEncryption.prepare(listOf(recipient(id)), hidingName = "big.bin")
        val sig = SSHSigner.signEd25519Hashed(seed, pub, enc.messageHash(sha), SignatureStanza.NAMESPACE_V2)
        val sink = ByteArrayOutputStream()
        enc.encryptStream(ByteArrayInputStream(plaintext), sha, sig, sink)

        val out = ByteArrayOutputStream()
        val extras = Age.decryptStreamReadingHeader(ByteArrayInputStream(sink.toByteArray()), listOf(id), out)
        assertArrayEquals(plaintext, out.toByteArray())
        assertEquals(NameStanza.Opening.Opened("big.bin"), extras.name)
        val opened = extras.signature as SignatureStanza.Opening.Opened
        assertTrue(opened.verify(out.toByteArray(), allowNoTouch = true).valid)
    }

    @Test
    fun signedPassphraseStillRefused() {
        assertThrows<IllegalArgumentException> {
            SignedEncryption.prepare(listOf(ScryptRecipient("pw", 10)), hidingName = "a.txt")
        }
    }

    // --- Reading rules ---

    private fun sealRaw(p: ByteArray, key: ByteArray = vectorKey): Stanza {
        val nonce = ByteArray(NameStanza.NONCE_LEN).also { rng.nextBytes(it) }
        return Stanza(NameStanza.TYPE, listOf("v1"), nonce + ChaChaPoly.encrypt(NameStanza.key(key), nonce, p))
    }

    private fun assertUnreadable(stanzas: List<Stanza>, message: String) {
        assertTrue(NameStanza.openHeader(vectorKey, stanzas) is NameStanza.Opening.Unreadable, message)
    }

    @Test
    fun rejectsNonZeroPadding() {
        val p = NameStanza.padded("a.txt")
        p[p.size - 1] = 1
        assertUnreadable(listOf(sealRaw(p)), "padding must be zero")
    }

    @Test
    fun rejectsLengthOutOfRange() {
        val p = NameStanza.padded("a.txt")
        p[0] = 0x01; p[1] = 0x00 // 256
        assertUnreadable(listOf(sealRaw(p)), "length over 254 must be refused")
    }

    @Test
    fun rejectsInvalidUtf8AndNul() {
        val bad = NameStanza.padded("ab")
        bad[2] = 0xff.toByte()
        assertUnreadable(listOf(sealRaw(bad)), "invalid UTF-8 must be refused")
        val nul = NameStanza.padded("ab")
        nul[2] = 0
        assertUnreadable(listOf(sealRaw(nul)), "a NUL in the name must be refused")
    }

    @Test
    fun rejectsWrongVersionAndArgs() {
        val good = NameStanza.build(vectorKey, "a")
        for (args in listOf(listOf("v2"), emptyList(), listOf("v1", "x"))) {
            assertUnreadable(listOf(Stanza(NameStanza.TYPE, args, good.body)), "args $args must be refused")
        }
    }

    @Test
    fun rejectsWrongBodyLength() {
        val good = NameStanza.build(vectorKey, "a")
        assertUnreadable(listOf(Stanza(NameStanza.TYPE, listOf("v1"), good.body.copyOf(good.body.size - 1))), "short body")
        assertUnreadable(listOf(Stanza(NameStanza.TYPE, listOf("v1"), good.body + byteArrayOf(0))), "long body")
    }

    @Test
    fun rejectsTwoNameStanzas() {
        val a = NameStanza.build(vectorKey, "a")
        assertUnreadable(listOf(a, a), "two name stanzas must be refused")
    }

    // --- Name rules ---

    @Test
    fun normalize() {
        assertEquals("report.pdf", HiddenName.normalize("dir/sub/report.pdf"))
        assertEquals("a_b_.txt", HiddenName.normalize("  a\nb\r.txt "))
        assertEquals("nul.txt", HiddenName.normalize("nul\u0000.txt"))
        assertEquals("file", HiddenName.normalize("   "))
        assertEquals("file", HiddenName.normalize("/"))
    }

    @Test
    fun longNameKeepsExtension() {
        val long = "é".repeat(200) + ".jpeg" // 405 bytes
        val fitted = HiddenName.normalize(long)
        assertTrue(HiddenName.utf8Length(fitted) <= HiddenName.MAX_NAME_BYTES)
        assertTrue(fitted.endsWith(".jpeg"))
        assertTrue(fitted.startsWith("é"))
    }

    @Test
    fun longExtensionIsCutWhole() {
        val fitted = HiddenName.normalize("a." + "x".repeat(300))
        assertEquals(HiddenName.MAX_NAME_BYTES, HiddenName.utf8Length(fitted))
        assertTrue(fitted.startsWith("a.x"))
    }

    /** Cuts land between whole characters: no split combining mark or surrogate pair. */
    @Test
    fun fitCutsOnCharacterBoundaries() {
        val combining = HiddenName.fit("é".repeat(100) + ".txt", HiddenName.MAX_NAME_BYTES)
        assertEquals("é".repeat(83) + ".txt", combining)
        val emoji = HiddenName.fit("😀".repeat(70), 10) // 4 bytes each
        assertEquals("😀".repeat(2), emoji)
    }

    @Test
    fun customOuterName() {
        assertEquals("box.age", HiddenName.outerName("box"))
        assertEquals("box.age", HiddenName.outerName(" box.AGE "))
        assertEquals("b_c.age", HiddenName.outerName("a/b\nc"))
        assertEquals("box-3.age", HiddenName.outerName("box", index = 3))
        assertEquals("2027 q1.age", HiddenName.outerName("2027 q1"))
        val long = HiddenName.outerName("z".repeat(400), index = 12)
        assertTrue(long.endsWith("-12.age"))
        assertTrue(HiddenName.utf8Length(long) <= 200)
    }

    @Test
    fun blankCustomNameIsRandom() {
        for (blank in listOf(null, "", "   ", ".age", "/")) {
            val name = HiddenName.outerName(blank, index = 1)
            assertEquals(HiddenName.OUTER_NAME_HEX_LENGTH + 4, name.length, "for $blank")
        }
    }

    @Test
    fun randomOuterName() {
        val a = HiddenName.randomOuterName()
        val b = HiddenName.randomOuterName()
        assertNotEquals(a, b)
        assertTrue(a.endsWith(".age"))
        val stem = a.dropLast(4)
        assertEquals(12, stem.length)
        assertTrue(stem.all { it in '0'..'9' || it in 'a'..'f' })
    }

    companion object {
        /** iOS NameStanzaTests.testVectorBody, verbatim. */
        const val TEST_VECTOR_BODY =
            "a0a1a2a3a4a5a6a7a8a9aaabd0a74ba356302b3b6774ef6621760e4b16603c2f56f18bb1958361b8f60f9958" +
                "4c510349ec0a9ce6b86316595c04bd671a2e63a326b973b09abd18ca1d8b3b78034d2cc5051d67b50cf5b7db" +
                "48b58d9b97a2d59997942b6a2e9c7112f1075050be051f0ddc7c7c989f0c675e07d3f57811664ce3d635b3d7" +
                "3a3e509ad840f5c3bdac40375ad1ae3e4bc09f380ab8fc4b47ab2f84307b6fe244ad5ad0f6ab57d14192da44" +
                "c206fbbd1f2ffa6483a138d09a8fa99eede77e0172031ed8f90cda54b3a20f2437a1fc6891db675b2a221133" +
                "89944c60159acbc66ed2af7922c5f2bd5c16dd58a5bb43b46b03ffeeba340ec1ed4377b42c3a354e958d5a2c" +
                "b2b58ed4db345e1e1123b27daa586f5e4ab85589"

        /** HKDF-SHA256(file key 00..0f, salt empty, info "agepony.com/name-v1", 32), from Python. */
        const val VECTOR_KEY = "7b6230c9721c0d38ddf278cffc3e74f018a6758cfb60e05f4f98797876d24cc4"
    }
}
