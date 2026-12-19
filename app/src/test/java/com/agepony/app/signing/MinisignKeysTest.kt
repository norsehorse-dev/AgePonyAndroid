package com.agepony.app.signing

import com.agepony.app.security.NativeScrypt
import com.agepony.app.vault.KeyPortability
import com.agepony.app.vault.SigningOnlyKeyException
import com.agepony.app.vault.StoredIdentity
import com.agepony.app.vault.StoredIdentityType
import com.agepony.app.vault.StoredSigner
import com.agepony.app.vault.StoredSignerSource
import com.agepony.app.vault.TestKeyNames
import com.agepony.app.vault.isDeviceBound
import com.agepony.app.vault.isSigningOnly
import com.agepony.app.vault.publicDisplayString
import com.agepony.app.vault.toAgeRecipient
import com.agepony.core.signing.Minisign
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream

/** Host tests for Minisign keys in the vault, signing and trust (5.4.0). No Android APIs. */
class MinisignKeysTest {
    private val data = "the quick brown fox".toByteArray()

    private fun verify(
        sig: String,
        identities: List<StoredIdentity> = emptyList(),
        signers: List<StoredSigner> = emptyList(),
        pasted: Minisign.PublicKey? = null,
        bytes: ByteArray = data,
    ) = MinisignKeys.verify(sig, identities, signers, pasted) { ByteArrayInputStream(bytes) }

    @Test
    fun aNewIdentityIsASigningOnlyKeyThatCanMove() {
        val identity = MinisignKeys.generate("release key")
        assertEquals(StoredIdentityType.MINISIGN_ED25519, identity.type)
        assertTrue(identity.type.isSigningOnly)
        assertFalse(identity.type.isDeviceBound)
        assertTrue(KeyPortability.isTransferable(identity))
        assertTrue(KeyPortability.isConsistent(identity))
        assertTrue(KeyPortability.isPaperBackable(identity))
        assertNull(KeyPortability.identityLine(identity))
        // What the detail screen shows is the line `minisign -P` takes.
        assertEquals(MinisignKeys.publicKeyOf(identity).toBase64(), identity.publicDisplayString())
    }

    @Test
    fun aRecordPairingSomeoneElsesPublicKeyIsRefused() {
        val mine = MinisignKeys.generate("mine")
        val theirs = MinisignKeys.generate("theirs")
        assertFalse(KeyPortability.isConsistent(mine.copy(publicKeyB64 = theirs.publicKeyB64)))
        assertFalse(KeyPortability.isConsistent(mine.copy(privateKeyB64 = theirs.privateKeyB64)))
    }

    @Test
    fun aSignatureFromMyOwnKeyIsTrustedUnderItsName() {
        val identity = MinisignKeys.generate("release key")
        val sig = MinisignKeys.signStream(identity, "fox.txt", null, nowSeconds = 1766113200) { ByteArrayInputStream(data) }
        assertEquals("fox.txt.minisig", MinisignKeys.signatureName("fox.txt", identity))
        val result = verify(sig, identities = listOf(identity))
        assertEquals(MinisignKeys.Trust.TRUSTED, result.trust)
        assertEquals("release key", result.signerName)
        assertEquals("timestamp:1766113200\tfile:fox.txt\thashed", result.trustedComment)
        assertEquals(MinisignKeys.publicKeyOf(identity).keyIdHex, result.keyIdHex)
    }

    @Test
    fun aTypedTrustedCommentIsKept() {
        val identity = MinisignKeys.generate("k")
        val sig = MinisignKeys.signStream(identity, "fox.txt", "release 5.4.0") { ByteArrayInputStream(data) }
        assertEquals("release 5.4.0", verify(sig, identities = listOf(identity)).trustedComment)
        assertThrows(Minisign.MinisignException::class.java) {
            MinisignKeys.signStream(identity, "fox.txt", "two\nlines") { ByteArrayInputStream(data) }
        }
    }

    @Test
    fun aTrustedSignerIsNamedAndAPastedKeyIsOnlyValid() {
        val theirs = MinisignKeys.generate("theirs")
        val key = MinisignKeys.publicKeyOf(theirs)
        val sig = MinisignKeys.signStream(theirs, "fox.txt", null) { ByteArrayInputStream(data) }

        val signer = MinisignKeys.signerOf("Upstream", key, StoredSignerSource.PASTE_KEY)
        assertTrue(signer.isMinisign)
        assertEquals(key.keyIdHex, signer.fingerprint())
        assertEquals(key, MinisignKeys.publicKeyOf(signer))

        val trusted = verify(sig, signers = listOf(signer))
        assertEquals(MinisignKeys.Trust.TRUSTED, trusted.trust)
        assertEquals("Upstream", trusted.signerName)

        val pasted = verify(sig, pasted = key)
        assertEquals(MinisignKeys.Trust.VALID_UNKNOWN, pasted.trust)
        assertNull(pasted.signerName)
        assertEquals(key, pasted.publicKey)
    }

    @Test
    fun aStoredKeyUnderAnotherKeyIdCanBePickedByHand() {
        // The same key saved under a different key id: not found by id, good when picked.
        val signerIdentity = MinisignKeys.generate("signer")
        val real = MinisignKeys.publicKeyOf(signerIdentity)
        val relabelled = Minisign.PublicKey(real.algorithm, ByteArray(8) { 7 }, real.key)
        val saved = MinisignKeys.signerOf("Upstream", relabelled, StoredSignerSource.PASTE_KEY)
        val sig = MinisignKeys.signStream(signerIdentity, "fox.txt", null) { ByteArrayInputStream(data) }

        assertEquals(MinisignKeys.Failure.WRONG_KEY, verify(sig, signers = listOf(saved)).failure)
        val picked = MinisignKeys.verify(sig, emptyList(), listOf(saved), pastedKey = relabelled, pastedKeyAnyId = true) {
            ByteArrayInputStream(data)
        }
        assertEquals(MinisignKeys.Trust.TRUSTED, picked.trust)
        assertEquals("Upstream", picked.signerName)
    }

    @Test
    fun pickingAStoredKeyThatDidNotSignSaysSoAndIsNotAVerdictOnTheFile() {
        val signer = MinisignKeys.generate("signer")
        val other = MinisignKeys.generate("other")
        val otherKey = MinisignKeys.publicKeyOf(other)
        val sig = MinisignKeys.signStream(signer, "fox.txt", null) { ByteArrayInputStream(data) }
        val result = MinisignKeys.verify(sig, listOf(other), emptyList(), pastedKey = otherKey, pastedKeyAnyId = true) {
            ByteArrayInputStream(data)
        }
        assertEquals(MinisignKeys.Trust.INVALID, result.trust)
        assertEquals(MinisignKeys.Failure.WRONG_KEY, result.failure)
        assertEquals(otherKey.keyIdHex, result.triedKeyIdHex)
    }

    @Test
    fun aPastedKeyTheVaultAlreadyHoldsIsTrusted() {
        val mine = MinisignKeys.generate("release key")
        val sig = MinisignKeys.signStream(mine, "fox.txt", null) { ByteArrayInputStream(data) }
        val stored = MinisignKeys.storedKeys(listOf(mine), emptyList())
        assertEquals(1, stored.size)
        assertTrue(stored[0].isOwn)
        assertEquals(MinisignKeys.Trust.TRUSTED, verify(sig, identities = listOf(mine), pasted = MinisignKeys.publicKeyOf(mine)).trust)
    }

    @Test
    fun withNoMatchingKeyThereIsNothingToCheckAgainst() {
        val theirs = MinisignKeys.generate("theirs")
        val other = MinisignKeys.generate("other")
        val sig = MinisignKeys.signStream(theirs, "fox.txt", null) { ByteArrayInputStream(data) }
        for (result in listOf(verify(sig), verify(sig, identities = listOf(other)), verify(sig, pasted = MinisignKeys.publicKeyOf(other)))) {
            assertEquals(MinisignKeys.Trust.INVALID, result.trust)
            assertEquals(MinisignKeys.Failure.WRONG_KEY, result.failure)
            assertNull(result.trustedComment)
        }
    }

    @Test
    fun aChangedFileOrCommentIsInvalidAndShowsNoComment() {
        val identity = MinisignKeys.generate("k")
        val sig = MinisignKeys.signStream(identity, "fox.txt", "release 5.4.0") { ByteArrayInputStream(data) }

        val wrongFile = verify(sig, identities = listOf(identity), bytes = "the quick brown fax".toByteArray())
        assertEquals(MinisignKeys.Trust.INVALID, wrongFile.trust)
        assertEquals(MinisignKeys.Failure.FILE_MISMATCH, wrongFile.failure)
        assertNull(wrongFile.trustedComment)

        val wrongComment = verify(sig.replace("release 5.4.0", "release 5.4.1"), identities = listOf(identity))
        assertEquals(MinisignKeys.Trust.INVALID, wrongComment.trust)
        assertEquals(MinisignKeys.Failure.COMMENT_MISMATCH, wrongComment.failure)
        assertNull(wrongComment.trustedComment)

        val garbage = verify("-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n", identities = listOf(identity))
        assertEquals(MinisignKeys.Failure.MALFORMED, garbage.failure)
    }

    @Test
    fun tellsAMinisignSignatureFromAnSshOne() {
        val identity = MinisignKeys.generate("k")
        val sig = MinisignKeys.signStream(identity, "fox.txt", null) { ByteArrayInputStream(data) }
        assertTrue(MinisignKeys.looksLikeSignature(sig))
        assertFalse(MinisignKeys.looksLikeSignature("-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n"))
        assertFalse(MinisignKeys.looksLikeSignature(MinisignKeys.exportPublicKey(identity)))
    }

    @Test
    fun anExportedKeyComesBackAsTheSameKey() {
        val identity = MinisignKeys.generate("k")
        val password = "correct horse".toByteArray()
        val text = MinisignKeys.exportSecretKey(identity, password, workFactor = 10, kdf = Minisign.heapKdf)
        val file = Minisign.parseSecretKey(text)
        assertTrue(file.needsPassword)
        val back = MinisignKeys.importSecretKey("again", file, password, Minisign.heapKdf)
        assertEquals(identity.publicKeyB64, back.publicKeyB64)
        assertEquals(identity.privateKeyB64, back.privateKeyB64)
        assertEquals(MinisignKeys.exportPublicKey(identity), MinisignKeys.exportPublicKey(back))

        val open = MinisignKeys.exportSecretKey(identity, null, workFactor = 18, kdf = Minisign.heapKdf)
        assertFalse(Minisign.parseSecretKey(open).needsPassword)
        assertEquals(identity.privateKeyB64, MinisignKeys.importSecretKey("x", Minisign.parseSecretKey(open), null, Minisign.heapKdf).privateKeyB64)
    }

    @Test
    fun aMinisignKeyCannotMakeAnSshSignatureOrBeEncryptedTo() {
        val identity = MinisignKeys.generate("k")
        assertFalse(identity.type in FileSigner.SIGNING_TYPES)
        assertThrows(SigningOnlyKeyException::class.java) { identity.toAgeRecipient() }
    }

    @Test
    fun theMemoryCheckGoesByThePhonesSizeAndHowBusyItIs() {
        val gib = 1L shl 30
        val mib = 1L shl 20
        // The first RC2 device pass: a 4 GB phone (about 3.7 GB reported) with 895 MB free.
        assertTrue(NativeScrypt.fits(gib, 895 * mib, 3700 * mib))
        assertTrue(NativeScrypt.fits(gib, 3 * gib, 8 * gib))
        // Too small a phone for a 1 GiB block, however empty it is.
        assertFalse(NativeScrypt.fits(gib, 1500 * mib, 2 * gib))
        // Big enough, but already short: less than half the block is free.
        assertFalse(NativeScrypt.fits(gib, 400 * mib, 3700 * mib))
        // A key AgePony wrote at the default work factor (256 MiB) opens on a small phone.
        assertTrue(NativeScrypt.fits(256 * mib, 300 * mib, 2 * gib))
    }

    @Test
    fun textIsSignedAsItsExactBytes() {
        val identity = MinisignKeys.generate("k")
        val sig = MinisignKeys.signText(identity, "hello\n", "note", nowSeconds = 1766113200)
        assertEquals(MinisignKeys.Trust.TRUSTED, MinisignKeys.verifyText("hello\n", sig, listOf(identity), emptyList()).trust)
        // A final newline counts.
        assertEquals(
            MinisignKeys.Failure.FILE_MISMATCH,
            MinisignKeys.verifyText("hello", sig, listOf(identity), emptyList()).failure,
        )
        // Pasted with blank lines around it, and with Windows line endings.
        val pasted = "\n\n" + sig.replace("\n", "\r\n") + "\n"
        assertEquals(MinisignKeys.Trust.TRUSTED, MinisignKeys.verifyText("hello\n", pasted, listOf(identity), emptyList()).trust)
        val byDefault = MinisignKeys.signText(identity, "hello\n", null, nowSeconds = 1766113200)
        assertEquals(
            "timestamp:1766113200\tfile:text.txt\thashed",
            MinisignKeys.verifyText("hello\n", byDefault, listOf(identity), emptyList()).trustedComment,
        )
    }

    // region 5.4.0 RC3: Minisign 2 (SLH-DSA), transfer, backup and paper

    @Test
    fun aMinisign2KeySignsAndIsTrustedUnderItsName() {
        val identity = MinisignKeys.generate("release key", Minisign.Algorithm.SLH_DSA)
        assertEquals(StoredIdentityType.MINISIGN_SLHDSA, identity.type)
        assertTrue(identity.type.isSigningOnly)
        assertTrue(KeyPortability.isConsistent(identity))
        assertEquals("fox.txt.minisig2", MinisignKeys.signatureName("fox.txt", identity))
        val sig = MinisignKeys.signStream(identity, "fox.txt", "v2", nowSeconds = 1766113200) { ByteArrayInputStream(data) }
        assertTrue(sig.startsWith("untrusted comment: signature from minisign2 secret key\n"))
        val r = verify(sig, identities = listOf(identity))
        assertEquals(MinisignKeys.Trust.TRUSTED, r.trust)
        assertEquals("release key", r.signerName)
        assertEquals("v2", r.trustedComment)
        assertEquals(Minisign.Algorithm.SLH_DSA, r.algorithm)
        // A changed file or a changed comment fails alike: the signature covers both.
        assertEquals(MinisignKeys.Failure.FILE_MISMATCH, verify(sig, identities = listOf(identity), bytes = "other".toByteArray()).failure)
        val edited = sig.replace("trusted comment: v2", "trusted comment: v3")
        assertEquals(MinisignKeys.Failure.FILE_MISMATCH, verify(edited, identities = listOf(identity)).failure)
    }

    @Test
    fun aMinisign2SignerIsTrustedAndAnUnknownKeyIsNeeded() {
        val identity = MinisignKeys.generate("theirs", Minisign.Algorithm.SLH_DSA)
        val key = MinisignKeys.publicKeyOf(identity)
        val signer = MinisignKeys.signerOf("Upstream", key, StoredSignerSource.PASTE_KEY)
        assertEquals(StoredSigner.KEY_TYPE_MINISIGN_SLH_DSA, signer.keyType)
        val sig = MinisignKeys.signText(identity, "hello", null)
        assertEquals(MinisignKeys.Trust.TRUSTED, MinisignKeys.verifyText("hello", sig, emptyList(), listOf(signer)).trust)
        val unknown = MinisignKeys.verifyText("hello", sig, emptyList(), emptyList())
        assertEquals(MinisignKeys.Failure.WRONG_KEY, unknown.failure)
        assertEquals(MinisignKeys.Trust.VALID_UNKNOWN, MinisignKeys.verifyText("hello", sig, emptyList(), emptyList(), pastedKey = key).trust)
    }

    @Test
    fun aMinisign2KeyFileImportsWithItsPassword() {
        val identity = MinisignKeys.generate("release key", Minisign.Algorithm.SLH_DSA)
        val text = MinisignKeys.exportSecretKey(identity, "pw".toByteArray(), 10, Minisign.heapKdf)
        assertTrue(MinisignKeys.isSecretKeyText(text))
        val back = MinisignKeys.importSecretKey("back", Minisign.parseSecretKey(text), "pw".toByteArray(), Minisign.heapKdf)
        assertEquals(StoredIdentityType.MINISIGN_SLHDSA, back.type)
        assertEquals(identity.publicKeyB64, back.publicKeyB64)
        assertEquals(identity.privateKeyB64, back.privateKeyB64)
    }

    @Test
    fun minisignKeysAndSignersTravelInATransfer() {
        val ed = MinisignKeys.generate("Release")
        val slh = MinisignKeys.generate("Release", Minisign.Algorithm.SLH_DSA)
        val signer = MinisignKeys.signerOf("Upstream", MinisignKeys.publicKeyOf(slh), StoredSignerSource.PASTE_KEY)
        val bundle = KeyPortability.buildBundle(listOf(ed, slh), emptyList(), listOf(signer))
        // Two keys with one name get files of their own, each a key minisign reads as it is.
        assertEquals(setOf("Release.key", "Release.pub", "Release-2.key", "Release-2.pub"), bundle.minisignFiles.keys)
        assertTrue(MinisignKeys.isSecretKeyText(bundle.minisignFiles.getValue("Release.key")))
        assertFalse(Minisign.parseSecretKey(bundle.minisignFiles.getValue("Release-2.key")).needsPassword)
        assertTrue(bundle.identitiesTxt.isBlank())
        val incoming = KeyPortability.readBundle(bundle, TestKeyNames)
        assertEquals(setOf(ed.publicKeyB64, slh.publicKeyB64), incoming.identities.map { it.publicKeyB64 }.toSet())
        assertEquals(listOf(signer.publicKeyWireB64), incoming.signers.map { it.publicKeyWireB64 })
        // A hand-built bundle with only the minisign folder still gives the keys.
        val bare = KeyPortability.readBundle(
            com.agepony.core.portability.KeyTransfer.Bundle("", emptyMap(), "", bundle.minisignFiles), TestKeyNames,
        )
        assertEquals(setOf(ed.publicKeyB64, slh.publicKeyB64), bare.identities.map { it.publicKeyB64 }.toSet())
    }

    @Test
    fun aSignerWhoseKeyDoesNotMatchItsTypeIsDropped() {
        val slh = MinisignKeys.generate("theirs", Minisign.Algorithm.SLH_DSA)
        val signer = MinisignKeys.signerOf("Upstream", MinisignKeys.publicKeyOf(slh), StoredSignerSource.PASTE_KEY)
            .copy(keyType = StoredSigner.KEY_TYPE_MINISIGN_ED25519)
        val bundle = KeyPortability.buildBundle(emptyList(), emptyList(), listOf(signer))
        assertTrue(KeyPortability.readBundle(bundle, TestKeyNames).signers.isEmpty())
    }

    @Test
    fun aPaperPageTypedBackInGroupsRestoresTheKey() {
        for (algorithm in Minisign.Algorithm.entries) {
            val identity = MinisignKeys.generate("paper", algorithm)
            val text = MinisignKeys.exportSecretKey(identity, null, 18, Minisign.heapKdf).trim().lines()
            val typed = text.first() + "\n" + com.agepony.core.portability.PaperBackup.transcriptionGroups(text.last(), 12).joinToString("\n")
            val restored = KeyPortability.identitiesFromText(typed, TestKeyNames)
            assertEquals(1, restored.size)
            assertEquals(identity.privateKeyB64, restored.single().privateKeyB64)
            assertEquals(MinisignKeys.typeOf(algorithm), restored.single().type)
        }
    }

    // endregion
}
