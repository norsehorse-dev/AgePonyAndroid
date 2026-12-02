package com.agepony.app.signing

import com.agepony.app.R
import com.agepony.app.vault.FileEncryptor
import com.agepony.app.vault.StoredIdentity
import com.agepony.app.vault.StoredIdentityType
import com.agepony.app.vault.TextDecryptor
import com.agepony.app.vault.b64e
import com.agepony.core.archive.SignedBundle
import com.agepony.core.recipients.X25519Identity
import com.agepony.core.recipients.X25519Recipient
import com.agepony.core.signing.SSHSig
import com.agepony.core.signing.SSHSigVerifier
import com.agepony.core.signing.SSHSigner
import com.agepony.core.signing.SignatureStanza
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * 5.2.0, iOS PLANNED_FEATURES item 5: Sign text, Verify text and signing while encrypting text.
 * The text is signed as its UTF-8 bytes exactly as entered, so the app and `ssh-keygen -Y verify`
 * agree on the same bytes. [GOLDEN_SIG] was made outside the app over [GOLDEN_TEXT] with the
 * known test key (seed 0x00..0x1f) and checked with OpenSSH's ssh-keygen -Y verify -n agepony;
 * the same text with CRLF line endings failed there, as it must here.
 */
class TextSignatureTest {
    private fun unhex(s: String) = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

    private val seed32 = ByteArray(32) { it.toByte() }
    private val pub32 = unhex("03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8")

    private fun ownIdentity() = StoredIdentity(
        id = "id-own",
        name = "Own key",
        type = StoredIdentityType.SSH_ED25519,
        publicKeyB64 = b64e(pub32),
        privateKeyB64 = b64e(seed32),
        createdAt = 0L,
    )

    /** What FileSigner.signText does for an in-app ed25519 key: sign the hash of the text's bytes. */
    private fun signText(text: String, namespace: String = SSHSig.NAMESPACE_AGEPONY): String =
        SSHSigner.signEd25519Hashed(
            seed32, pub32, SSHSig.hashMessage(TextSignature.bytes(text), SSHSig.HASH_SHA512), namespace,
        )

    // ---- The bytes signed ----

    @Test
    fun bytesAreTheTextAsEntered() {
        val text = "line one\r\nline two \né"
        assertArrayEquals(text.toByteArray(Charsets.UTF_8), TextSignature.bytes(text))
        // No newline added at the end, none taken away, CR kept.
        assertArrayEquals(byteArrayOf(0x61, 0x0d, 0x0a), TextSignature.bytes("a\r\n"))
        assertArrayEquals(byteArrayOf(0x61), TextSignature.bytes("a"))
    }

    @Test
    fun appSignatureMatchesTheOpenSshCheckedVector() {
        // Ed25519 is deterministic, so the app's signature over the same text is the same blob.
        val ours = signText(GOLDEN_TEXT)
        assertArrayEquals(SSHSig.dearmor(GOLDEN_SIG), SSHSig.dearmor(ours))
        // And the hashed path FileSigner uses equals the whole-message signer.
        assertEquals(SSHSigner.signEd25519(seed32, pub32, GOLDEN_TEXT.toByteArray()), ours)
    }

    // ---- Verify text ----

    @Test
    fun knownSignatureVerifiesAsOwnKey() {
        val r = TextSignature.verify(GOLDEN_TEXT, GOLDEN_SIG, listOf(ownIdentity()), emptyList())
        assertEquals(FileVerifier.Trust.TRUSTED, r.trust)
        assertEquals("Own key", r.signerName)
        assertEquals(SSHSig.KEY_ED25519, r.keyType)
    }

    @Test
    fun knownSignatureFromAStrangerIsValidUnknown() {
        val r = TextSignature.verify(GOLDEN_TEXT, GOLDEN_SIG, emptyList(), emptyList())
        assertEquals(FileVerifier.Trust.VALID_UNKNOWN, r.trust)
    }

    @Test
    fun oneChangedCharacterFailsWithTheMismatchReason() {
        val r = TextSignature.verify(GOLDEN_TEXT.replace("noon", "nine"), GOLDEN_SIG, listOf(ownIdentity()), emptyList())
        assertEquals(FileVerifier.Trust.INVALID, r.trust)
        assertEquals(R.string.sign_reason_mismatch, r.reason?.id)
    }

    @Test
    fun crlfLineEndingsAreDifferentBytesAndFail() {
        val r = TextSignature.verify(GOLDEN_TEXT.replace("\n", "\r\n"), GOLDEN_SIG, listOf(ownIdentity()), emptyList())
        assertEquals(FileVerifier.Trust.INVALID, r.trust)
        // A missing final newline fails too.
        val trimmed = TextSignature.verify(GOLDEN_TEXT.trimEnd(), GOLDEN_SIG, listOf(ownIdentity()), emptyList())
        assertEquals(FileVerifier.Trust.INVALID, trimmed.trust)
    }

    @Test
    fun oneChangedSignatureCharacterFails() {
        val lines = GOLDEN_SIG.lines().toMutableList()
        val chars = lines[2].toCharArray()
        chars[10] = if (chars[10] == 'A') 'B' else 'A'
        lines[2] = String(chars)
        val r = TextSignature.verify(GOLDEN_TEXT, lines.joinToString("\n"), listOf(ownIdentity()), emptyList())
        assertEquals(FileVerifier.Trust.INVALID, r.trust)
    }

    @Test
    fun signatureForAnotherNamespaceIsRefused() {
        val sig = signText(GOLDEN_TEXT, SignatureStanza.NAMESPACE_V2)
        val r = TextSignature.verify(GOLDEN_TEXT, sig, listOf(ownIdentity()), emptyList())
        assertEquals(FileVerifier.Trust.INVALID, r.trust)
        assertEquals(R.string.sign_reason_namespace, r.reason?.id)
    }

    @Test
    fun notASignatureIsInvalidNotAnException() {
        val r = TextSignature.verify(GOLDEN_TEXT, "hello", listOf(ownIdentity()), emptyList())
        assertEquals(FileVerifier.Trust.INVALID, r.trust)
    }

    @Test
    fun signatureBlockIsTakenOutOfPastedChat() {
        val pasted = "here you go:\n$GOLDEN_SIG\nthanks"
        val block = TextSignature.extractSignatureBlock(pasted)
        assertTrue(block.startsWith("-----BEGIN SSH SIGNATURE-----"))
        assertTrue(block.endsWith("-----END SSH SIGNATURE-----"))
        assertEquals(FileVerifier.Trust.TRUSTED, TextSignature.verify(GOLDEN_TEXT, block, listOf(ownIdentity()), emptyList()).trust)
        assertEquals("no marker", TextSignature.extractSignatureBlock("no marker"))
    }

    // ---- Sign while encrypting text ----

    @Test
    fun signedTextToAKeyCarriesAV2StanzaAndDecryptsTrusted() {
        val x = X25519Identity.generate()
        val prepared = TextSignature.prepare("for your eyes\n", listOf(X25519Recipient(x.publicKey)), null)
        assertEquals(SignatureStanza.NAMESPACE_V2, prepared.namespace)
        val sig = SSHSigner.signEd25519Hashed(seed32, pub32, prepared.messageHash, prepared.namespace)
        val armored = TextSignature.finish(prepared, sig)
        assertTrue(armored.startsWith("-----BEGIN AGE ENCRYPTED FILE-----"))

        val out = TextDecryptor.decrypt(FileEncryptor.toBinary(armored.toByteArray()), listOf(x), null, listOf(ownIdentity()), emptyList())
        assertArrayEquals("for your eyes\n".toByteArray(), out.plaintext)
        val check = out.signature as TextDecryptor.SignatureCheck.Checked
        assertEquals(FileVerifier.Trust.TRUSTED, check.result.trust)
        assertEquals(null, check.olderFormat)
    }

    @Test
    fun signedTextWithAPassphraseUsesABundleNamedTextTxt() {
        val prepared = TextSignature.prepare("passphrase text", emptyList(), "a long test passphrase", workFactor = 16)
        assertEquals(SignedBundle.NAMESPACE_V2, prepared.namespace)
        val sig = SSHSigner.signEd25519Hashed(seed32, pub32, prepared.messageHash, prepared.namespace)
        val armored = TextSignature.finish(prepared, sig)

        val binary = FileEncryptor.toBinary(armored.toByteArray())
        val inner = SignedBundle.parse(FileEncryptor.decryptWithPassphrase(binary, "a long test passphrase"))
        assertEquals(TextSignature.TEXT_BUNDLE_NAME, inner?.name)
        assertEquals("text.txt", TextSignature.TEXT_BUNDLE_NAME)

        val out = TextDecryptor.decrypt(binary, emptyList(), "a long test passphrase", listOf(ownIdentity()), emptyList())
        assertArrayEquals("passphrase text".toByteArray(), out.plaintext)
        val check = out.signature as TextDecryptor.SignatureCheck.Checked
        assertEquals(FileVerifier.Trust.TRUSTED, check.result.trust)
    }

    @Test
    fun aSignatureOverAnotherMessageIsRefusedBeforeOutput() {
        val x = X25519Identity.generate()
        val prepared = TextSignature.prepare("one", listOf(X25519Recipient(x.publicKey)), null)
        val wrong = signText("one") // a plain text signature: right text, wrong message and namespace
        try {
            TextSignature.finish(prepared, wrong)
            fail("a signature over the wrong message must be refused")
        } catch (_: Exception) {
        }
    }

    @Test
    fun theMessageHashIsWhatTheEncryptFlowSigns() {
        // The prepare / finish split is where a security key's tap goes: the hash is fixed by
        // pass 1, and any signer over it (here the in-app key) finishes the same text.
        val x = X25519Identity.generate()
        val prepared = TextSignature.prepare("split", listOf(X25519Recipient(x.publicKey)), null)
        val sig = SSHSigner.signEd25519Hashed(seed32, pub32, prepared.messageHash, prepared.namespace)
        val result = SSHSigVerifier.verifyHashed(sig.toByteArray(), prepared.namespace) { prepared.messageHash }
        assertTrue(result.valid)
        assertFalse(TextSignature.finish(prepared, sig).isEmpty())
    }

    private companion object {
        const val GOLDEN_TEXT = "Meet at noon.\nBring the keys.\n"
        val GOLDEN_SIG = """
            -----BEGIN SSH SIGNATURE-----
            U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgA6EHv/POEL4dcN0Y50vAmWfk1j
            CbpQ1fHdyGZBJVMbgAAAAHYWdlcG9ueQAAAAAAAAAGc2hhNTEyAAAAUwAAAAtzc2gtZWQy
            NTUxOQAAAEDoSX2EHWyU4WqsK+9YQb0yb+LqTozaW9yZJh0MO8r5c2K14X9hglmzMUEqZE
            KAtEo7nnEM9vONiTN0Li79ktgN
            -----END SSH SIGNATURE-----
        """.trimIndent()
    }
}
