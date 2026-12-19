package com.agepony.app.signing

import com.agepony.app.vault.FileEncryptor
import com.agepony.app.vault.StoredIdentity
import com.agepony.app.vault.StoredSigner
import com.agepony.core.archive.SignedBundle
import com.agepony.core.recipients.AgeRecipient
import com.agepony.core.signing.SSHSig
import com.agepony.core.signing.SignatureStanza
import com.agepony.core.signing.SignedEncryption

/**
 * Sign text, Verify text and signing while encrypting text (5.2.0, iOS PLANNED_FEATURES item 5),
 * kept free of Android types so host tests pin them. The Text screen does the prompting and the
 * security-key tap; this file decides which bytes are signed and how the result is carried.
 *
 * The bytes signed are the text's UTF-8, exactly as entered: line endings, trailing spaces and a
 * final newline (or its absence) all count, and nothing is normalized. Saving the same text to a
 * file without changing a byte and running `ssh-keygen -Y verify -n agepony` on it gives the same
 * verdict as the app.
 */
object TextSignature {

    /**
     * Name a signed-and-encrypted text's bundle records (passphrase only; a key recipient's text
     * carries a v2 stanza and no name). Text decrypt shows the payload and never uses it, but the
     * bundle format needs one. The same name iOS writes.
     */
    const val TEXT_BUNDLE_NAME: String = "text.txt"

    /** The exact bytes a text signature covers: UTF-8, as entered. */
    fun bytes(text: String): ByteArray = text.toByteArray(Charsets.UTF_8)

    private const val SIG_BEGIN = "-----BEGIN SSH SIGNATURE-----"
    private const val SIG_END = "-----END SSH SIGNATURE-----"

    /**
     * The armored signature block out of pasted text, so a signature pasted with a line of chat
     * around it still checks. Text without the BEGIN line comes back unchanged.
     */
    fun extractSignatureBlock(pasted: String): String {
        val start = pasted.indexOf(SIG_BEGIN)
        if (start < 0) return pasted
        val end = pasted.indexOf(SIG_END, start)
        return if (end < 0) pasted.substring(start) else pasted.substring(start, end + SIG_END.length)
    }

    /**
     * Whether [text] is itself a detached signature, SSH or Minisign (5.4.0): what Verify text
     * looks for in the text field, where a signature is easily pasted by mistake.
     */
    fun looksLikeAnySignature(text: String): Boolean =
        text.trimStart().startsWith(SIG_BEGIN) || MinisignKeys.looksLikeSignature(text)

    /** Check [signatureArmored] over [text] the way Verify a file checks a file: any namespace (#20). */
    fun verify(
        text: String,
        signatureArmored: String,
        knownIdentities: List<StoredIdentity>,
        knownSigners: List<StoredSigner>,
    ): FileVerifier.Result = FileVerifier().verify(
        signatureArmored.trim().toByteArray(Charsets.UTF_8),
        bytes(text),
        knownIdentities,
        knownSigners,
        namespace = null,
    )

    // ---- Sign while encrypting ----

    /**
     * What the first pass found: the hash to sign under [namespace], and how to finish. The
     * signature goes between [prepare] and [finish], which is where a security key's tap lands.
     */
    class Prepared internal constructor(
        internal val stanza: SignedEncryption?,
        internal val plaintext: ByteArray,
        internal val passphrase: String?,
        internal val workFactor: Int,
        /** SHA-512 of the message the signature covers. Sign it with hash algorithm sha512. */
        val messageHash: ByteArray,
        val namespace: String,
    )

    /**
     * Pass 1. Public-key recipients get a v2 `agepony.com/sig` stanza, whose message covers the
     * recipient stanzas, so the file key is made and wrapped here. A passphrase (no stanza
     * possible) gets a v2 signed bundle named [TEXT_BUNDLE_NAME].
     */
    fun prepare(
        text: String,
        recipients: List<AgeRecipient>,
        passphrase: String?,
        workFactor: Int = FileEncryptor.DEFAULT_SCRYPT_WORK_FACTOR,
    ): Prepared {
        val plaintext = bytes(text)
        val sha512 = SSHSig.hashMessage(plaintext, SSHSig.HASH_SHA512)
        if (passphrase.isNullOrEmpty()) {
            val enc = FileEncryptor.prepareSigned(recipients)
            return Prepared(
                stanza = enc,
                plaintext = plaintext,
                passphrase = null,
                workFactor = workFactor,
                messageHash = enc.messageHash(sha512),
                namespace = SignatureStanza.NAMESPACE_V2,
            )
        }
        return Prepared(
            stanza = null,
            plaintext = plaintext,
            passphrase = passphrase,
            workFactor = workFactor,
            messageHash = SignedBundle.v2MessageHash(TEXT_BUNDLE_NAME, sha512),
            namespace = SignedBundle.NAMESPACE_V2,
        )
    }

    /**
     * Pass 2: the armored age text carrying [signatureArmored], an SSHSIG over
     * [Prepared.messageHash] under [Prepared.namespace]. For a key recipient a signature over
     * any other message is refused here, before any output exists.
     */
    fun finish(prepared: Prepared, signatureArmored: String): String {
        val stanza = prepared.stanza
        val out = if (stanza != null) {
            FileEncryptor.encryptSignedV2(stanza, prepared.plaintext, signatureArmored, armor = true)
        } else {
            val bundle = SignedBundle.buildV2(TEXT_BUNDLE_NAME, prepared.plaintext, signatureArmored)
            FileEncryptor.encrypt(bundle, emptyList(), prepared.passphrase, armor = true, workFactor = prepared.workFactor)
        }
        return String(out, Charsets.UTF_8)
    }
}
