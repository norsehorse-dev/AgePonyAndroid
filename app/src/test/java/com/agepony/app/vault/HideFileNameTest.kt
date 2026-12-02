package com.agepony.app.vault

import com.agepony.core.Age
import com.agepony.core.AgeHeader
import com.agepony.core.archive.NamedBundle
import com.agepony.core.archive.SignedBundle
import com.agepony.core.archive.TarArchive
import com.agepony.core.naming.NameStanza
import com.agepony.core.recipients.ScryptIdentity
import com.agepony.core.recipients.X25519Identity
import com.agepony.core.recipients.X25519Recipient
import com.agepony.core.signing.SSHSig
import com.agepony.core.signing.SSHSigner
import com.agepony.core.signing.SignatureStanza
import org.bouncycastle.crypto.generators.Ed25519KeyPairGenerator
import org.bouncycastle.crypto.params.Ed25519KeyGenerationParameters
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.security.SecureRandom

/**
 * Hide file name (5.2.0, AgePonyiOS #4) in the app layer: the naming decisions in
 * [HideFileName], and the carriers [FileEncryptor] picks for each kind of recipient, round
 * tripped through the same decrypt the Files screen uses. Mirrors iOS HideFileNameTests.
 */
class HideFileNameTest {

    private val randomOuter = Regex("^[0-9a-f]{12}\\.age$")

    // Lowest work factor FileEncryptor allows; keeps the passphrase tests quick.
    private val wf = FileEncryptor.MIN_SCRYPT_WORK_FACTOR

    private fun ed25519(): Pair<ByteArray, ByteArray> {
        val gen = Ed25519KeyPairGenerator().apply { init(Ed25519KeyGenerationParameters(SecureRandom())) }
        val kp = gen.generateKeyPair()
        return (kp.private as Ed25519PrivateKeyParameters).encoded to
            (kp.public as Ed25519PublicKeyParameters).encoded
    }

    // ---- Planning ----

    @Test
    fun carrierFollowsRecipientKindAndSigning() {
        assertEquals(HideFileName.Carrier.NAME_STANZA, HideFileName.carrier(usingPassphrase = false, signed = false))
        assertEquals(HideFileName.Carrier.NAME_STANZA, HideFileName.carrier(usingPassphrase = false, signed = true))
        assertEquals(HideFileName.Carrier.NAMED_BUNDLE, HideFileName.carrier(usingPassphrase = true, signed = false))
        assertEquals(HideFileName.Carrier.SIGNED_BUNDLE, HideFileName.carrier(usingPassphrase = true, signed = true))
    }

    @Test
    fun hiddenNameIsTheArchiveNameForSeveralFiles() {
        assertEquals("bundle.tar", HideFileName.hiddenName("a.txt", archive = true))
        assertEquals("tax-return-2025.pdf", HideFileName.hiddenName("tax-return-2025.pdf", archive = false))
    }

    @Test
    fun blankOuterNameIsRandomAndNewEachTime() {
        val a = HideFileName.outerName("")
        val b = HideFileName.outerName("   ")
        assertTrue(a, randomOuter.matches(a))
        assertTrue(b, randomOuter.matches(b))
        assertFalse(a == b)
    }

    @Test
    fun typedOuterNameGetsAgeOnce() {
        assertEquals("A7.age", HideFileName.outerName("A7"))
        assertEquals("box.age", HideFileName.outerName("box.age"))
        assertEquals("box.age", HideFileName.outerName("  box  "))
    }

    @Test
    fun batchWithTypedNameIsNumberedInPickOrder() {
        assertEquals(listOf("box-1.age", "box-2.age", "box-3.age"), HideFileName.batchOuterNames(3, "box"))
        assertEquals(listOf("box-1.age", "box-2.age"), HideFileName.batchOuterNames(2, "box.age"))
    }

    @Test
    fun batchWithBlankNameGetsOneRandomNameEach() {
        val names = HideFileName.batchOuterNames(4, "")
        assertEquals(4, names.size)
        assertTrue(names.toString(), names.all { randomOuter.matches(it) })
        assertEquals(4, names.toSet().size)
    }

    @Test
    fun foundReadsStanzaOrBundle() {
        assertEquals(HideFileName.Found.None, HideFileName.found(null, NameStanza.Opening.Absent))
        assertEquals(HideFileName.Found.Unreadable, HideFileName.found(null, NameStanza.Opening.Unreadable("bad body")))
        assertEquals(HideFileName.Found.Name("scan.pdf"), HideFileName.found(null, NameStanza.Opening.Opened("scan.pdf")))
        assertEquals(HideFileName.Found.Name("scan.pdf"), HideFileName.found("scan.pdf", NameStanza.Opening.Absent))
    }

    @Test
    fun foundMakesTheNameSafe() {
        assertEquals(HideFileName.Found.Name("b.txt"), HideFileName.found(null, NameStanza.Opening.Opened("../a/b.txt")))
        assertEquals(HideFileName.Found.Unreadable, HideFileName.found(null, NameStanza.Opening.Opened("..")))
        assertEquals(HideFileName.Found.Unreadable, HideFileName.found("   ", NameStanza.Opening.Absent))
    }

    @Test
    fun longRestoredNameKeepsItsExtensionUnder200Bytes() {
        val long = "a".repeat(240) + ".pdf"
        val found = HideFileName.found(null, NameStanza.Opening.Opened(long)) as HideFileName.Found.Name
        assertTrue(found.safeName.endsWith(".pdf"))
        assertTrue(found.safeName.toByteArray(Charsets.UTF_8).size <= 200)
    }

    @Test
    fun renameOnlyWhenTheOfferedNameWasKept() {
        assertTrue(HideFileName.shouldRename("7f3a9c2e41b8", "7f3a9c2e41b8", "scan.pdf"))
        assertFalse(HideFileName.shouldRename("7f3a9c2e41b8", "my copy.pdf", "scan.pdf"))
        // A provider that de-duplicates still kept the offered name.
        assertTrue(HideFileName.shouldRename("7f3a9c2e41b8", "7f3a9c2e41b8 (1)", "scan.pdf"))
        assertFalse(HideFileName.shouldRename("scan.pdf", "scan.pdf", "scan.pdf"))
        assertFalse(HideFileName.shouldRename("x", null, "scan.pdf"))
        // The picker already offered the real name: nothing to do, even when de-duplicated.
        assertFalse(HideFileName.shouldRename("scan.pdf", "scan (1).pdf", "scan.pdf"))
    }

    @Test
    fun keptOfferedAcceptsProviderCopiesOnly() {
        assertTrue(HideFileName.keptOffered("scan.pdf", "scan.pdf"))
        assertTrue(HideFileName.keptOffered("scan.pdf", "scan (1).pdf"))
        assertTrue(HideFileName.keptOffered("scan.pdf", "scan (12).pdf"))
        assertTrue(HideFileName.keptOffered("7f3a9c2e41b8", "7f3a9c2e41b8 (2)"))
        assertTrue(HideFileName.keptOffered("archive.tar.gz", "archive.tar (1).gz"))
        assertTrue(HideFileName.keptOffered(".env", ".env (1)"))
        assertFalse(HideFileName.keptOffered("scan.pdf", "scan ().pdf"))
        assertFalse(HideFileName.keptOffered("scan.pdf", "scan (a).pdf"))
        assertFalse(HideFileName.keptOffered("scan.pdf", "scan (1).txt"))
        assertFalse(HideFileName.keptOffered("scan.pdf", "my scan.pdf"))
        assertFalse(HideFileName.keptOffered("scan.pdf", "scan.pdf (1)"))
    }

    // ---- Reading the name before the save picker ----

    private fun peek(
        ciphertext: ByteArray,
        identities: List<com.agepony.core.recipients.AgeIdentity>,
        passphrase: String?,
    ): HideFileName.Found? {
        val (armored, input) = FileEncryptor.sniffArmored(ByteArrayInputStream(ciphertext))
        return FileEncryptor.peekHiddenName(input, armored, identities, passphrase)
    }

    @Test
    fun peekReadsKeyFileName() {
        val id = X25519Identity.generate()
        val ct = encryptHiding(ByteArray(200_000) { it.toByte() }, "budget 2027.xlsx", listOf(X25519Recipient(id.publicKey)), null)
        assertEquals(HideFileName.Found.Name("budget 2027.xlsx"), peek(ct, listOf(id), null))
    }

    @Test
    fun peekReadsArmoredKeyFileName() {
        val id = X25519Identity.generate()
        val ct = encryptHiding("armored".toByteArray(), "notes.txt", listOf(X25519Recipient(id.publicKey)), null, armor = true)
        assertEquals(HideFileName.Found.Name("notes.txt"), peek(ct, listOf(id), null))
    }

    @Test
    fun peekReadsPassphraseFileName() {
        val ct = encryptHiding(ByteArray(200_000) { (it * 7).toByte() }, "scan.pdf", emptyList(), "correct horse")
        assertEquals(HideFileName.Found.Name("scan.pdf"), peek(ct, emptyList(), "correct horse"))
        assertNull(peek(ct, emptyList(), "wrong horse"))
    }

    @Test
    fun peekOnFilesThatHideNothing() {
        val id = X25519Identity.generate()
        val keyOut = ByteArrayOutputStream()
        FileEncryptor.encryptStream(ByteArrayInputStream("plain".toByteArray()), listOf(X25519Recipient(id.publicKey)), null, false, keyOut, wf)
        assertEquals(HideFileName.Found.None, peek(keyOut.toByteArray(), listOf(id), null))
        assertNull(peek(keyOut.toByteArray(), listOf(X25519Identity.generate()), null))

        // A passphrase file whose plaintext is an ordinary tar, or starts with a zero block.
        for (plaintext in listOf(
            TarArchive.create(listOf(TarArchive.Entry("one.txt", "1".toByteArray()))),
            ByteArray(2048),
        )) {
            val passOut = ByteArrayOutputStream()
            FileEncryptor.encryptStream(ByteArrayInputStream(plaintext), emptyList(), "pw", false, passOut, wf)
            assertEquals(HideFileName.Found.None, peek(passOut.toByteArray(), emptyList(), "pw"))
        }
    }

    // ---- Carriers, through FileEncryptor ----

    private fun encryptHiding(
        plaintext: ByteArray,
        name: String,
        recipients: List<com.agepony.core.recipients.AgeRecipient>,
        passphrase: String?,
        armor: Boolean = false,
    ): ByteArray {
        val out = ByteArrayOutputStream()
        FileEncryptor.encryptStreamHidingName(
            ByteArrayInputStream(plaintext), plaintext.size.toLong(), name, recipients, passphrase, armor, out, wf,
        )
        return out.toByteArray()
    }

    private fun decrypt(
        ciphertext: ByteArray,
        identities: List<com.agepony.core.recipients.AgeIdentity>,
        passphrase: String?,
    ): Pair<FileEncryptor.UnwrappedDecrypt, ByteArray> {
        val (armored, input) = FileEncryptor.sniffArmored(ByteArrayInputStream(ciphertext))
        val out = ByteArrayOutputStream()
        val r = FileEncryptor.decryptStreamUnwrapping(input, armored, identities, passphrase, out)
        return r to out.toByteArray()
    }

    @Test
    fun keyRecipientHidesNameInStanza() {
        val id = X25519Identity.generate()
        val plaintext = "budget numbers".toByteArray()
        val ct = encryptHiding(plaintext, "budget 2027.xlsx", listOf(X25519Recipient(id.publicKey)), null)

        // Plain age returns the bare file, and the header carries the stanza.
        assertArrayEquals(plaintext, Age.decrypt(ct, listOf(id)))
        assertEquals(listOf("X25519", NameStanza.TYPE), AgeHeader.parse(ct).stanzas.map { it.type })

        val (r, bytes) = decrypt(ct, listOf(id), null)
        assertArrayEquals(plaintext, bytes)
        assertNull(r.signedBundle)
        assertNull(r.namedBundleName)
        assertEquals(HideFileName.Found.Name("budget 2027.xlsx"), HideFileName.found(r.namedBundleName, r.nameStanza))
    }

    @Test
    fun armoredKeyRecipientHidesNameToo() {
        val id = X25519Identity.generate()
        val ct = encryptHiding("armored".toByteArray(), "notes.txt", listOf(X25519Recipient(id.publicKey)), null, armor = true)
        assertTrue(FileEncryptor.isArmored(ct))
        val (r, bytes) = decrypt(ct, listOf(id), null)
        assertArrayEquals("armored".toByteArray(), bytes)
        assertEquals(NameStanza.Opening.Opened("notes.txt"), r.nameStanza)
    }

    @Test
    fun passphraseUsesNamedBundle() {
        val plaintext = ByteArray(50_000) { (it * 3).toByte() }
        val ct = encryptHiding(plaintext, "scan.pdf", emptyList(), "correct horse")
        assertEquals(listOf("scrypt"), AgeHeader.parse(ct).stanzas.map { it.type })

        // Plain age gives the wrapper: a tar whose entries are the marker and the file.
        val tar = Age.decrypt(ct, listOf(ScryptIdentity("correct horse")))
        val entries = TarArchive.extract(tar)
        assertEquals(listOf(NamedBundle.MARKER, "scan.pdf"), entries.map { it.name })
        assertArrayEquals(plaintext, entries[1].data)

        val (r, bytes) = decrypt(ct, emptyList(), "correct horse")
        assertArrayEquals(plaintext, bytes)
        assertEquals("scan.pdf", r.namedBundleName)
        assertEquals(HideFileName.Found.Name("scan.pdf"), HideFileName.found(r.namedBundleName, r.nameStanza))
    }

    @Test
    fun keyDecryptLeavesATarThatLooksLikeANamedBundleAlone() {
        // The named sink only runs for passphrase decrypts.
        val id = X25519Identity.generate()
        val wrapped = NamedBundle.build("x.txt", "x".toByteArray())
        val ct = FileEncryptor.encrypt(wrapped, listOf(X25519Recipient(id.publicKey)), null, armor = false)
        val (r, bytes) = decrypt(ct, listOf(id), null)
        assertArrayEquals(wrapped, bytes)
        assertNull(r.namedBundleName)
    }

    @Test
    fun hideOffKeepsTheOldLayout() {
        val id = X25519Identity.generate()
        val out = ByteArrayOutputStream()
        FileEncryptor.encryptStream(
            ByteArrayInputStream("same as 5.1.1".toByteArray()), listOf(X25519Recipient(id.publicKey)), null, false, out,
        )
        val ct = out.toByteArray()
        assertEquals(listOf("X25519"), AgeHeader.parse(ct).stanzas.map { it.type })
        val (r, _) = decrypt(ct, listOf(id), null)
        assertEquals(HideFileName.Found.None, HideFileName.found(r.namedBundleName, r.nameStanza))
    }

    @Test
    fun hideOffPassphraseIsNotWrapped() {
        val out = ByteArrayOutputStream()
        FileEncryptor.encryptStream(ByteArrayInputStream("plain".toByteArray()), emptyList(), "pw", false, out, wf)
        val (r, bytes) = decrypt(out.toByteArray(), emptyList(), "pw")
        assertArrayEquals("plain".toByteArray(), bytes)
        assertNull(r.namedBundleName)
    }

    @Test
    fun signedToKeyCarriesStanzaBeforeSignature() {
        val id = X25519Identity.generate()
        val (seed, pub) = ed25519()
        val plaintext = "signed".toByteArray()
        val prepared = FileEncryptor.prepareSigned(listOf(X25519Recipient(id.publicKey)), hidingName = "letter.pdf")
        val sha = SSHSig.hashMessage(plaintext, SSHSig.HASH_SHA512)
        val sig = SSHSigner.signEd25519Hashed(seed, pub, prepared.messageHash(sha), SignatureStanza.NAMESPACE_V2)
        val ct = FileEncryptor.encryptSignedV2(prepared, plaintext, sig, armor = false)
        val types = AgeHeader.parse(ct).stanzas.map { it.type }
        assertEquals(listOf("X25519", NameStanza.TYPE, SignatureStanza.TYPE), types)
        val recovered = FileEncryptor.decryptSignedBytes(ct, listOf(id))
        assertArrayEquals(plaintext, recovered.plaintext)
        assertNotNull(recovered.signatureArmored)
        assertEquals(NameStanza.Opening.Opened("letter.pdf"), recovered.name)
    }

    @Test
    fun signedPassphraseBundleIsNotUnwrappedByTheNamedSink() {
        val (seed, pub) = ed25519()
        val payload = "signed with a passphrase".toByteArray()
        val sha = SSHSig.hashMessage(payload, SSHSig.HASH_SHA512)
        val sig = SSHSigner.signEd25519Hashed(seed, pub, SignedBundle.v2MessageHash("memo.txt", sha), SignedBundle.NAMESPACE_V2)
        val bundle = SignedBundle.bundleSourceV2("memo.txt", payload.size.toLong(), ByteArrayInputStream(payload), sig)

        val out = ByteArrayOutputStream()
        FileEncryptor.encryptStream(bundle, emptyList(), "pw", false, out, wf)
        val (r, bytes) = decrypt(out.toByteArray(), emptyList(), "pw")
        assertNotNull(r.signedBundle)
        assertEquals("memo.txt", r.signedBundle!!.name)
        assertNull(r.namedBundleName)
        assertArrayEquals(payload, bytes)
    }

    @Test
    fun damagedNamedBundleThrows() {
        // Marker entry with a manifest of the wrong version.
        val broken = TarArchive.create(
            listOf(
                TarArchive.Entry(NamedBundle.MARKER, "agepony-name/9\nname=x\n".toByteArray()),
                TarArchive.Entry("x", "x".toByteArray()),
            ),
        )
        val ct = FileEncryptor.encrypt(broken, emptyList(), "pw", armor = false, workFactor = wf)
        try {
            decrypt(ct, emptyList(), "pw")
            fail("expected a damaged named bundle")
        } catch (_: NamedBundle.BundleException) {
        }
    }

    @Test
    fun reencryptKeepsTheNameHidden() {
        // MigrateFlow's path: read the name, seal it again for the new recipient.
        val first = X25519Identity.generate()
        val second = X25519Identity.generate()
        val ct = FileEncryptor.encrypt("move me".toByteArray(), listOf(X25519Recipient(first.publicKey)), null, false, hidingName = "keys.kdbx")
        val recovered = FileEncryptor.decryptSignedBytes(ct, listOf(first))
        val found = HideFileName.found(null, recovered.name) as HideFileName.Found.Name
        val moved = FileEncryptor.encrypt(recovered.plaintext, listOf(X25519Recipient(second.publicKey)), null, false, hidingName = found.safeName)
        assertEquals(NameStanza.Opening.Opened("keys.kdbx"), FileEncryptor.decryptSignedBytes(moved, listOf(second)).name)
    }

    @Test
    fun stanzaRefusesAPassphraseRecipient() {
        try {
            FileEncryptor.encrypt("x".toByteArray(), emptyList(), "pw", false, workFactor = wf, hidingName = "x.txt")
            fail("a name stanza can't go in a passphrase file")
        } catch (e: FileEncryptorException) {
            assertTrue(e.cause is NameStanza.PassphraseRecipientException)
        }
    }
}
