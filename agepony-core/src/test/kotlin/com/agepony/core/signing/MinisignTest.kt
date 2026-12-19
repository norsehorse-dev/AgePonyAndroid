package com.agepony.core.signing

import com.agepony.core.signing.Minisign.MinisignException
import com.agepony.core.signing.Minisign.Verdict
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.ByteArrayInputStream

/**
 * Minisign formats and Ed25519 signing (5.4.0), against files made by minisign 2.0.1 on a Mac
 * (`src/test/resources/minisign`). The two password keys there are locked at minisign's own
 * setting, 1 GiB of scrypt, which a unit test doesn't run: their KDF output is kept next to them
 * in `*.kdf-stream.hex` and handed in through [Minisign.PasswordKdf].
 */
class MinisignTest {
    private fun bytes(name: String): ByteArray =
        checkNotNull(javaClass.getResourceAsStream("/minisign/$name")) { "missing vector $name" }.use { it.readBytes() }

    private fun text(name: String): String = String(bytes(name), Charsets.UTF_8)

    private fun verify(pub: String, sig: String, file: String, allowLegacy: Boolean = false): Verdict {
        val data = bytes(file)
        return Minisign.verify(
            Minisign.parsePublicKey(text(pub)),
            Minisign.parseSignature(text(sig)),
            prehash = { Minisign.prehash(ByteArrayInputStream(data)) },
            wholeFile = { data },
            allowLegacy = allowLegacy,
            sha256 = { Minisign.sha256(ByteArrayInputStream(data)) },
        )
    }

    private fun hex(s: String): ByteArray = s.trim().chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    /** Stands in for the 1 GiB derivation, and checks it was asked for minisign's setting. */
    private fun recordedKdf(name: String) = Minisign.PasswordKdf { password, _, logN, r, p, length ->
        assertEquals(20, logN)
        assertEquals(8, r)
        assertEquals(1, p)
        assertEquals(104, length)
        if (String(password, Charsets.UTF_8) == PASSWORD) hex(text("$name.kdf-stream.hex")) else ByteArray(length) { 0x5a }
    }

    @Test
    fun readsPublicKeysOfBothKinds() {
        val ed = Minisign.parsePublicKey(text("ed-nopw.pub"))
        assertEquals(Minisign.Algorithm.ED25519, ed.algorithm)
        assertTrue(text("ed-nopw.pub").startsWith("untrusted comment: minisign public key ${ed.keyIdHex}\n"))
        assertEquals(text("ed-nopw.pub"), ed.toFileText())

        val slh = Minisign.parsePublicKey(text("slh-nopw.pub"))
        assertEquals(Minisign.Algorithm.SLH_DSA, slh.algorithm)
        assertEquals(text("slh-nopw.pub"), slh.toFileText())
    }

    @Test
    fun readsABarePublicKeyLine() {
        val file = Minisign.parsePublicKey(text("ed-nopw.pub"))
        assertEquals(file, Minisign.parsePublicKey(file.toBase64()))
        assertEquals(file, Minisign.parsePublicKey("  " + file.toBase64() + "\r\n"))
    }

    @Test
    fun refusesThingsThatAreNotPublicKeys() {
        for (bad in listOf("", "not a key", "untrusted comment: only a comment\n", "AAAA")) {
            assertThrows(MinisignException::class.java) { Minisign.parsePublicKey(bad) }
        }
        // A secret key pasted where a public key belongs.
        assertThrows(MinisignException::class.java) { Minisign.parsePublicKey(text("ed-nopw.key")) }
    }

    @Test
    fun opensKeysWithoutAPassword() {
        for (name in listOf("ed-nopw", "slh-nopw")) {
            val file = Minisign.parseSecretKey(text("$name.key"))
            assertFalse(file.needsPassword)
            assertNull(file.scryptParams)
            val key = file.open(null)
            assertEquals(Minisign.parsePublicKey(text("$name.pub")), key.publicKey)
            // Written back out, byte for byte what minisign wrote.
            assertEquals(text("$name.key"), Minisign.writeSecretKey(key, password = null, workFactor = 18))
        }
    }

    @Test
    fun anEd25519SecretKeyHoldsItsSeedThenItsPublicKey() {
        val key = Minisign.parseSecretKey(text("ed-nopw.key")).open(null)
        val rebuilt = Minisign.ed25519FromSeed(key.secret.copyOfRange(0, 32), key.keyId)
        assertArrayEquals(key.secret, rebuilt.secret)
    }

    @Test
    fun aDamagedSlhDsaKeyWithoutAPasswordIsRefused() {
        val lines = text("slh-nopw.key").split('\n')
        val raw = java.util.Base64.getDecoder().decode(lines[1])
        raw[70] = (raw[70].toInt() xor 1).toByte()
        val damaged = lines[0] + "\n" + java.util.Base64.getEncoder().encodeToString(raw) + "\n"
        val e = assertThrows(MinisignException::class.java) { Minisign.parseSecretKey(damaged).open(null) }
        assertEquals(MinisignException.Reason.DAMAGED_KEY, e.reason)
    }

    @Test
    fun passwordKeysAskForMinisignsOwnScryptSetting() {
        for (name in listOf("ed-pw", "slh-pw")) {
            val file = Minisign.parseSecretKey(text("$name.key"))
            assertTrue(file.needsPassword)
            assertEquals(Minisign.ScryptParams(20, 8, 1), file.scryptParams)
            assertEquals(1L shl 30, file.scryptParams!!.memoryBytes)
            val e = assertThrows(MinisignException::class.java) { file.open(null) }
            assertEquals(MinisignException.Reason.PASSWORD_NEEDED, e.reason)
        }
    }

    @Test
    fun opensPasswordKeysMadeByMinisign() {
        for (name in listOf("ed-pw", "slh-pw")) {
            val file = Minisign.parseSecretKey(text("$name.key"))
            val key = file.open(PASSWORD.toByteArray(), recordedKdf(name))
            assertEquals(Minisign.parsePublicKey(text("$name.pub")), key.publicKey)
            val e = assertThrows(MinisignException::class.java) { file.open("wrong".toByteArray(), recordedKdf(name)) }
            assertEquals(MinisignException.Reason.WRONG_PASSWORD, e.reason)
        }
    }

    @Test
    fun scryptSettingsFollowLibsodium() {
        assertEquals(Minisign.ScryptParams(20, 8, 1), Minisign.scryptParamsFor(33554432, 1073741824))
        // libsodium's INTERACTIVE limits: 2^14, r = 8, p = 1.
        assertEquals(Minisign.ScryptParams(14, 8, 1), Minisign.scryptParamsFor(524288, 16777216))
        // What AgePony writes for each work factor reads back as that work factor.
        for (wf in 10..24) {
            val mem = 1024L shl wf
            assertEquals(Minisign.ScryptParams(wf, 8, 1), Minisign.scryptParamsFor(mem / 32, mem))
        }
        assertThrows(MinisignException::class.java) { Minisign.scryptParamsFor(1, 100) }
        assertThrows(MinisignException::class.java) { Minisign.scryptParamsFor(Long.MAX_VALUE, Long.MAX_VALUE) }
    }

    @Test
    fun aKeyWrittenWithAPasswordOpensAgain() {
        val key = Minisign.generateEd25519()
        val written = Minisign.writeSecretKey(key, "correct horse".toByteArray(), workFactor = 10)
        assertTrue(written.startsWith("untrusted comment: minisign encrypted secret key\n"))
        val file = Minisign.parseSecretKey(written)
        assertTrue(file.needsPassword)
        assertEquals(Minisign.ScryptParams(10, 8, 1), file.scryptParams)
        assertArrayEquals(key.secret, file.open("correct horse".toByteArray()).secret)
        val e = assertThrows(MinisignException::class.java) { file.open("correct horsf".toByteArray()) }
        assertEquals(MinisignException.Reason.WRONG_PASSWORD, e.reason)
        // Two writes of one key differ: the salt is random.
        assertFalse(written == Minisign.writeSecretKey(key, "correct horse".toByteArray(), workFactor = 10))
    }

    @Test
    fun verifiesMinisignsEd25519Signatures() {
        assertEquals(Verdict.VALID, verify("ed-nopw.pub", "empty.bin.minisig", "empty.bin"))
        assertEquals(Verdict.VALID, verify("ed-nopw.pub", "short.txt.minisig", "short.txt"))
        assertEquals(Verdict.VALID, verify("ed-nopw.pub", "random.bin.minisig", "random.bin"))
        assertEquals(Verdict.VALID, verify("ed-pw.pub", "short.txt.pw.minisig", "short.txt"))
        assertEquals("vector short", Minisign.parseSignature(text("short.txt.minisig")).trustedComment)
    }

    @Test
    fun legacySignaturesAreRefusedUnlessAskedFor() {
        val sig = Minisign.parseSignature(text("short.txt.legacy.minisig"))
        assertEquals(Minisign.SignatureFormat.ED25519_LEGACY, sig.format)
        assertEquals(Verdict.LEGACY_REFUSED, verify("ed-nopw.pub", "short.txt.legacy.minisig", "short.txt"))
        assertEquals(Verdict.VALID, verify("ed-nopw.pub", "short.txt.legacy.minisig", "short.txt", allowLegacy = true))
        assertEquals(Verdict.BAD_SIGNATURE, verify("ed-nopw.pub", "short.txt.legacy.minisig", "empty.bin", allowLegacy = true))
    }

    @Test
    fun theWrongFileOrTheWrongKeyFails() {
        assertEquals(Verdict.BAD_SIGNATURE, verify("ed-nopw.pub", "short.txt.minisig", "empty.bin"))
        assertEquals(Verdict.WRONG_KEY, verify("ed-pw.pub", "short.txt.minisig", "short.txt"))
        // An Ed25519 signature against an SLH-DSA key, and the reverse.
        assertEquals(Verdict.WRONG_KEY, verify("slh-nopw.pub", "short.txt.minisig", "short.txt"))
        assertEquals(Verdict.WRONG_KEY, verify("ed-nopw.pub", "short.txt.minisig2", "short.txt"))
    }

    @Test
    fun aChangedTrustedCommentFails() {
        val tampered = text("short.txt.minisig").replace("trusted comment: vector short", "trusted comment: vector shorT")
        val data = bytes("short.txt")
        val verdict = Minisign.verify(
            Minisign.parsePublicKey(text("ed-nopw.pub")),
            Minisign.parseSignature(tampered),
            prehash = { Minisign.prehash(ByteArrayInputStream(data)) },
            wholeFile = { data },
        )
        assertEquals(Verdict.BAD_COMMENT, verdict)
    }

    @Test
    fun readsSlhDsaSignaturesAndWritesThemBackUnchanged() {
        for (name in listOf("empty.bin.minisig2", "short.txt.minisig2", "random.bin.minisig2", "short.txt.pw.minisig2")) {
            val sig = Minisign.parseSignature(text(name))
            assertEquals(Minisign.SignatureFormat.SLH_DSA, sig.format)
            assertEquals(Minisign.SLH_DSA_SIGNATURE_BYTES, sig.signature.size)
            assertNull(sig.globalSignature)
            assertEquals(text(name), sig.toFileText())
        }
    }

    @Test
    fun verifiesMinisign2SlhDsaSignatures() {
        assertEquals(Verdict.VALID, verify("slh-nopw.pub", "empty.bin.minisig2", "empty.bin"))
        assertEquals(Verdict.VALID, verify("slh-nopw.pub", "short.txt.minisig2", "short.txt"))
        assertEquals(Verdict.VALID, verify("slh-nopw.pub", "random.bin.minisig2", "random.bin"))
        assertEquals(Verdict.VALID, verify("slh-pw.pub", "short.txt.pw.minisig2", "short.txt"))
        assertEquals(Verdict.BAD_SIGNATURE, verify("slh-nopw.pub", "short.txt.minisig2", "empty.bin"))
        assertEquals(Verdict.WRONG_KEY, verify("slh-pw.pub", "short.txt.minisig2", "short.txt"))
        // The comment is inside what is signed: a changed one is a bad signature.
        val tampered = text("short.txt.minisig2").replace("trusted comment: vector short", "trusted comment: vector shorT")
        val data = bytes("short.txt")
        val verdict = Minisign.verify(
            Minisign.parsePublicKey(text("slh-nopw.pub")), Minisign.parseSignature(tampered),
            prehash = { error("not used") }, wholeFile = { error("not used") },
            sha256 = { Minisign.sha256(ByteArrayInputStream(data)) },
        )
        assertEquals(Verdict.BAD_SIGNATURE, verdict)
    }

    @Test
    fun slhDsaKeysFromMinisignSignAndAreRebuiltFromTheirSeed() {
        val key = Minisign.parseSecretKey(text("slh-nopw.key")).open(null)
        // The 48-byte seed gives back the whole 64-byte secret, root included.
        val rebuilt = Minisign.slhDsaFromSeed(Minisign.seedOf(key), key.keyId)
        assertArrayEquals(key.secret, rebuilt.secret)
        // A signature made here verifies, and two of one file differ (hedged).
        val data = bytes("short.txt")
        val digest = Minisign.sha256(ByteArrayInputStream(data))
        val a = Minisign.signSlhDsa(key, digest, "made here")
        val b = Minisign.signSlhDsa(key, digest, "made here")
        assertEquals(Minisign.SLH_DSA_SIGNATURE_BYTES, a.signature.size)
        assertFalse(a.signature.contentEquals(b.signature))
        assertTrue(a.toFileText().startsWith("untrusted comment: signature from minisign2 secret key\n"))
        val parsed = Minisign.parseSignature(a.toFileText())
        val verdict = Minisign.verify(
            Minisign.parsePublicKey(text("slh-nopw.pub")), parsed,
            prehash = { error("not used") }, wholeFile = { error("not used") },
            sha256 = { Minisign.sha256(ByteArrayInputStream(data)) },
        )
        assertEquals(Verdict.VALID, verdict)
    }

    @Test
    fun aNewSlhDsaKeyRoundTripsThroughAPasswordFile() {
        val key = Minisign.generateSlhDsa()
        assertEquals(Minisign.Algorithm.SLH_DSA, key.algorithm)
        val written = Minisign.writeSecretKey(key, "pw".toByteArray(), workFactor = 10)
        assertTrue(written.startsWith("untrusted comment: minisign2 encrypted secret key\n"))
        assertArrayEquals(key.secret, Minisign.parseSecretKey(written).open("pw".toByteArray()).secret)
        assertTrue(key.publicKey.toFileText().startsWith("untrusted comment: minisign2 public key "))
    }

    @Test
    fun ed25519SignaturesAreWrittenBackUnchanged() {
        for (name in listOf("empty.bin.minisig", "short.txt.minisig", "short.txt.legacy.minisig", "short.txt.pw.minisig")) {
            assertEquals(text(name), Minisign.parseSignature(text(name)).toFileText())
        }
    }

    @Test
    fun signingMatchesMinisignByteForByte() {
        // Ed25519 is deterministic, so the same key, file and comment give minisign's own file.
        val key = Minisign.parseSecretKey(text("ed-nopw.key")).open(null)
        for ((file, comment) in listOf("empty.bin" to "vector empty", "short.txt" to "vector short", "random.bin" to "vector random")) {
            val sig = Minisign.signEd25519(key, Minisign.prehash(ByteArrayInputStream(bytes(file))), comment)
            assertEquals(text("$file.minisig"), sig.toFileText())
        }
    }

    @Test
    fun aNewKeySignsAndVerifies() {
        val key = Minisign.generateEd25519()
        val data = "hello".toByteArray()
        val comment = Minisign.defaultTrustedComment("hello.txt", 1766113200)
        assertEquals("timestamp:1766113200\tfile:hello.txt\thashed", comment)
        val sig = Minisign.signEd25519(key, Minisign.prehash(ByteArrayInputStream(data)), comment)
        val parsed = Minisign.parseSignature(sig.toFileText())
        val verdict = Minisign.verify(
            Minisign.parsePublicKey(key.publicKey.toFileText()), parsed,
            prehash = { Minisign.prehash(ByteArrayInputStream(data)) }, wholeFile = { data },
        )
        assertEquals(Verdict.VALID, verdict)
        assertEquals(comment, parsed.trustedComment)
    }

    @Test
    fun trustedCommentsMustBeOneLineOfPrintableText() {
        assertTrue(Minisign.isPrintable("timestamp:1\tfile:a b.txt\thashed"))
        assertTrue(Minisign.isPrintable("Größe 10 MB, 文件"))
        assertFalse(Minisign.isPrintable("two\nlines"))
        assertFalse(Minisign.isPrintable("bell\u0007"))
        assertFalse(Minisign.isPrintable("del\u007f"))
        val key = Minisign.generateEd25519()
        val e = assertThrows(MinisignException::class.java) { Minisign.signEd25519(key, ByteArray(64), "two\nlines") }
        assertEquals(MinisignException.Reason.COMMENT, e.reason)
        assertThrows(MinisignException::class.java) { Minisign.signEd25519(key, ByteArray(64), "x".repeat(9000)) }
    }

    @Test
    fun refusesDamagedSignatureFiles() {
        val good = text("short.txt.minisig")
        val lines = good.split('\n')
        val bad = listOf(
            "",
            lines[0] + "\n",
            lines[1] + "\n" + lines[2] + "\n" + lines[3] + "\n",
            lines[0] + "\n" + lines[1].dropLast(8) + "\n" + lines[2] + "\n" + lines[3] + "\n",
            lines[0] + "\n" + lines[1] + "\n" + "comment: vector short\n" + lines[3] + "\n",
            lines[0] + "\n" + lines[1] + "\n" + lines[2] + "\n",
        )
        for (text in bad) assertThrows(MinisignException::class.java) { Minisign.parseSignature(text) }
        assertNotNull(Minisign.parseSignature(good.replace("\n", "\r\n")))
    }

    private companion object {
        const val PASSWORD = "agepony-test"
    }
}
