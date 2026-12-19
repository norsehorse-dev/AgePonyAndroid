package com.agepony.app.vault

import com.agepony.app.security.Fido2HmacBroker
import com.agepony.app.security.piv.YubiKeyBroker
import com.agepony.core.Age
import com.agepony.core.piv.YubiKeyIdentityFile
import com.agepony.core.piv.YubiKeyPinPolicy
import com.agepony.core.recipients.Fido2Hmac
import com.agepony.core.recipients.HybridIdentity
import com.agepony.core.recipients.YubiKeyStub
import com.agepony.core.recipients.SSHEd25519Identity
import com.agepony.core.recipients.X25519Identity
import com.agepony.core.signing.SSHSig
import com.agepony.core.ssh.OpenSSHEncryptedKey
import com.agepony.core.ssh.OpenSSHPrivateKey
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.util.UUID

//
// Android counterpart of iOS's SSHIdentityImporter, plus the age-secret-key
// path. Produces a StoredIdentity ready for the vault. age X25519, age
// post-quantum (AGE-SECRET-KEY-PQ-), ssh-ed25519, and ssh-rsa are supported.
//

/** [kind] is what the app shows; the message is internal and never shown (5.1.0, UI plan U5). */
class IdentityImportException(val kind: Kind, message: String, cause: Throwable? = null) : Exception(message, cause) {
    enum class Kind { PASSPHRASE_REQUIRED, WRONG_PASSPHRASE, UNSUPPORTED, MALFORMED, FILE_TOO_LARGE, OLD_FIDO2_FORMAT, KEY_MISMATCH }
}

object IdentityImport {

    /**
     * Import an age secret key string. Handles both the classical `AGE-SECRET-KEY-1…`
     * and the post-quantum `AGE-SECRET-KEY-PQ-1…` forms, routing on the prefix.
     */
    fun fromAgeSecretKey(secret: String, name: String, names: DefaultKeyNames): StoredIdentity {
        val t = secret.trim()
        return if (t.uppercase().startsWith("AGE-SECRET-KEY-PQ-")) {
            fromAgePqSecretKey(t, name, names)
        } else {
            fromAgeClassicSecretKey(t, name, names)
        }
    }

    private fun fromAgeClassicSecretKey(t: String, name: String, names: DefaultKeyNames): StoredIdentity {
        val identity = try {
            X25519Identity(t)
        } catch (e: Exception) {
            throw IdentityImportException(
                IdentityImportException.Kind.MALFORMED,
                "Not a valid AGE-SECRET-KEY-1… string."
            )
        }
        return StoredIdentity(
            id = UUID.randomUUID().toString(),
            name = name.trim().ifBlank { names.identity(StoredIdentityType.X25519) },
            type = StoredIdentityType.X25519,
            publicKeyB64 = b64e(identity.publicKey),
            privateKeyB64 = b64e(identity.privateKey),
            createdAt = System.currentTimeMillis(),
        )
    }

    /** Import a post-quantum `AGE-SECRET-KEY-PQ-1…` private key string. */
    private fun fromAgePqSecretKey(t: String, name: String, names: DefaultKeyNames): StoredIdentity {
        val identity = try {
            HybridIdentity(t)
        } catch (e: Exception) {
            throw IdentityImportException(
                IdentityImportException.Kind.MALFORMED,
                "Not a valid AGE-SECRET-KEY-PQ-1… string."
            )
        }
        return StoredIdentity(
            id = UUID.randomUUID().toString(),
            name = name.trim().ifBlank { names.identity(StoredIdentityType.MLKEM768X25519) },
            type = StoredIdentityType.MLKEM768X25519,
            publicKeyB64 = b64e(identity.publicKey),
            privateKeyB64 = b64e(identity.seed),
            createdAt = System.currentTimeMillis(),
        )
    }

    // ---- Import from a file (5.3.0, #18) ----

    /** What a picked file is, as far as importing an identity from it goes. */
    enum class FileKind {
        /** Not an age file: a key file, an OpenSSH key, anything else. It goes down the paste path. */
        TEXT,

        /** An age file encrypted with a passphrase, binary or armored: `age -p -o key.age key.txt`. */
        PASSPHRASE_FILE,

        /** An age file encrypted to keys. Not something to import; decrypt it first. */
        KEY_ENCRYPTED_FILE,
    }

    /** Identity files are a few lines. Anything past this is some other file. */
    const val MAX_FILE_BYTES = 1 shl 20

    /** Read a picked file whole, up to [MAX_FILE_BYTES]. Does not close [input]. */
    fun readFile(input: InputStream): ByteArray {
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(16 * 1024)
        while (true) {
            val n = input.read(buffer)
            if (n < 0) break
            out.write(buffer, 0, n)
            if (out.size() > MAX_FILE_BYTES) {
                throw IdentityImportException(IdentityImportException.Kind.FILE_TOO_LARGE, "file is too large to be an identity file")
            }
        }
        return out.toByteArray()
    }

    /** Reads only the age header, so nothing is derived and no passphrase is needed. */
    fun fileKind(bytes: ByteArray): FileKind {
        val header = try {
            Age.parseHeaderStream(FileEncryptor.toBinary(bytes).inputStream())
        } catch (e: Exception) {
            return FileKind.TEXT
        }
        return if (header.stanzas.any { it.type == "scrypt" }) FileKind.PASSPHRASE_FILE else FileKind.KEY_ENCRYPTED_FILE
    }

    /**
     * Open a passphrase-encrypted identity file and return the text inside. The scrypt memory
     * guard runs before the passphrase is tried, so a work factor this device can't hold is
     * refused instead of taking the app down. Throws [WrongPassphraseException] on a mismatch.
     */
    fun openPassphraseFile(bytes: ByteArray, passphrase: String): String =
        String(FileEncryptor.decryptWithPassphrase(FileEncryptor.toBinary(bytes), passphrase), Charsets.UTF_8)

    /** The age secret key lines of an identity file: every line that isn't a comment and starts as one. */
    fun ageSecretKeyLines(text: String): List<String> =
        text.lineSequence()
            .map { it.trim() }
            .filter { !it.startsWith("#") && it.startsWith("AGE-SECRET-KEY-", ignoreCase = true) }
            .toList()

    /**
     * Every identity in [text]: one for each age secret key line of an identity file, or the
     * one OpenSSH key when it has none. With several keys, [name] is numbered; left blank, each
     * key gets its type's default name.
     */
    fun allFrom(text: String, name: String, pemPassphrase: String?, names: DefaultKeyNames): List<StoredIdentity> {
        val lines = ageSecretKeyLines(text)
        if (lines.isEmpty()) return listOf(fromOpenSSHPem(text, pemPassphrase, name, names))
        val base = name.trim()
        return lines.mapIndexed { i, line ->
            fromAgeSecretKey(line, if (lines.size == 1 || base.isEmpty()) base else "$base ${i + 1}", names)
        }
    }

    /** True when [text] is an age-plugin-yubikey identity file or a bare AGE-PLUGIN-YUBIKEY-1 line. */
    fun isYubiKeyIdentity(text: String): Boolean = YubiKeyIdentityFile.contains(text)

    /**
     * Import an age-plugin-yubikey identity (5.0.0; PIN policy 5.1.0 item 1). A full identity
     * file carries the public key in its `Recipient:` comment, which saves a tap, and the slot's
     * PIN policy in its `PIN policy:` comment. Without the recipient line, [readKey] taps the
     * YubiKey for the public key and GET METADATA; the policy that tap reads wins when the key
     * answers. [defaultName] names the key from its serial when [name] is blank.
     */
    fun fromYubiKey(
        text: String,
        name: String,
        defaultName: (serial: Long) -> String,
        readKey: (YubiKeyStub) -> Pair<ByteArray, YubiKeyPinPolicy> = YubiKeyBroker::readPublicKeyAndPinPolicy,
    ): StoredIdentity {
        val file = try {
            YubiKeyIdentityFile.parse(text)
        } catch (e: Exception) {
            throw IdentityImportException(
                IdentityImportException.Kind.MALFORMED,
                "Not a valid AGE-PLUGIN-YUBIKEY-1… identity."
            )
        }
        val fromFile = file.publicKey
        val (publicKey, policy) = if (fromFile != null) {
            fromFile to file.pinPolicy
        } else {
            val (key, tapped) = readKey(file.stub)
            key to (if (tapped != YubiKeyPinPolicy.UNKNOWN) tapped else file.pinPolicy)
        }
        return StoredIdentity(
            id = UUID.randomUUID().toString(),
            name = name.trim().ifBlank { defaultName(file.stub.serial) },
            type = StoredIdentityType.YUBIKEY_PIV,
            publicKeyB64 = b64e(publicKey),
            privateKeyB64 = b64e(file.stub.toBytes()),
            createdAt = System.currentTimeMillis(),
        ).withYubiKeyPinPolicy(policy)
    }

    // ---- age-plugin-fido2-hmac (5.3.0) ----

    /** The identity line of an age-plugin-fido2-hmac identity file, or of a bare paste. */
    private fun fido2HmacLine(text: String): String? =
        text.lineSequence().map { it.trim() }.firstOrNull { !it.startsWith("#") && Fido2Hmac.isIdentity(it) }

    /** True when [text] holds an `AGE-PLUGIN-FIDO2-HMAC-1` identity line. */
    fun isFido2HmacIdentity(text: String): Boolean = fido2HmacLine(text) != null

    /** The recipients an identity file states in its `# public key` comments. */
    private fun statedPublicKeys(text: String): List<String> =
        text.lineSequence().map { it.trim() }
            .filter { it.startsWith("#") && it.contains("public key", ignoreCase = true) }
            .map { it.substringAfter(':', "").trim() }
            .filter { it.startsWith("age1") }
            .toList()

    /**
     * Import an age-plugin-fido2-hmac identity (5.3.0). The line holds a credential id and a
     * salt and no key, so [readSecret] taps the security key once (PIN first, when the identity
     * was made to need it) and the public key is worked out from what the key answers. A key
     * that doesn't hold the credential says so, which is how the wrong key is caught.
     *
     * The line doesn't say whether the key is used as X25519 or as a post-quantum key, and the
     * same secret serves as either. The plugin's file does: `# public key:` for X25519 and
     * `# public key (pq safe):` for post-quantum. With only the post-quantum line the record is
     * post-quantum; otherwise X25519, which every version of the plugin opens. A stated key
     * that the security key doesn't give is refused.
     */
    fun fromFido2Hmac(
        text: String,
        name: String,
        names: DefaultKeyNames,
        readSecret: (Fido2Hmac.Challenge) -> ByteArray = Fido2HmacBroker::secret,
    ): StoredIdentity {
        val line = fido2HmacLine(text)
            ?: throw IdentityImportException(IdentityImportException.Kind.MALFORMED, "no fido2-hmac identity line")
        val challenge = try {
            Fido2Hmac.parseIdentity(line)
        } catch (e: Fido2Hmac.FormatException) {
            throw IdentityImportException(
                when (e.reason) {
                    Fido2Hmac.FormatException.Reason.LEGACY_VERSION -> IdentityImportException.Kind.OLD_FIDO2_FORMAT
                    Fido2Hmac.FormatException.Reason.UNSUPPORTED_VERSION -> IdentityImportException.Kind.UNSUPPORTED
                    Fido2Hmac.FormatException.Reason.MALFORMED -> IdentityImportException.Kind.MALFORMED
                },
                "Not a usable AGE-PLUGIN-FIDO2-HMAC-1… identity.",
                e,
            )
        }
        val stated = statedPublicKeys(text)
        val classic = stated.firstOrNull { !it.startsWith("age1pq1") && !Fido2Hmac.isRecipient(it) }
        val quantumSafe = stated.firstOrNull { it.startsWith("age1pq1") }
        val postQuantum = classic == null && quantumSafe != null
        val secret = readSecret(challenge)
        val publicKey = try {
            Fido2Hmac.publicKey(secret, postQuantum)
        } finally {
            secret.fill(0)
        }
        val expected = if (postQuantum) quantumSafe else classic
        if (expected != null && expected != Fido2Hmac.nativeRecipientString(publicKey)) {
            throw IdentityImportException(IdentityImportException.Kind.KEY_MISMATCH, "the key's answer doesn't give the stated public key")
        }
        return StoredIdentity(
            id = UUID.randomUUID().toString(),
            name = name.trim().ifBlank { names.identity(StoredIdentityType.FIDO2_HMAC) },
            type = StoredIdentityType.FIDO2_HMAC,
            publicKeyB64 = b64e(publicKey),
            privateKeyB64 = b64e(Fido2Hmac.identityBytes(challenge)),
            createdAt = System.currentTimeMillis(),
        )
    }

    /** Import an OpenSSH private key PEM (ed25519 and rsa). */
    fun fromOpenSSHPem(pem: String, passphrase: String?, name: String, names: DefaultKeyNames): StoredIdentity {
        val parsed = try {
            OpenSSHPrivateKey.parse(pem.trim(), passphrase?.ifBlank { null })
        } catch (e: Exception) {
            val m = e.message ?: e.javaClass.simpleName
            throw when {
                m.contains("no passphrase provided") -> IdentityImportException(
                    IdentityImportException.Kind.PASSPHRASE_REQUIRED,
                    "This key is passphrase-protected. Enter its passphrase."
                )

                m.contains("wrong passphrase") -> IdentityImportException(
                    IdentityImportException.Kind.WRONG_PASSPHRASE,
                    "Wrong passphrase."
                )

                m.contains("unsupported", ignoreCase = true) -> IdentityImportException(
                    IdentityImportException.Kind.UNSUPPORTED, m, e
                )

                else -> IdentityImportException(
                    IdentityImportException.Kind.MALFORMED,
                    "Couldn't read that OpenSSH key ($m).",
                    e,
                )
            }
        }

        // The parsers are stricter since 5.0.1 (Ed25519 points, RSA key consistency, bcrypt round
        // caps) and throw IllegalArgumentException as well as their own exceptions; anything
        // thrown past the parse still has to reach the user as a readable import error.
        return try {
            storedFromParsed(parsed, pem, passphrase, name, names)
        } catch (e: IdentityImportException) {
            throw e
        } catch (e: Exception) {
            throw IdentityImportException(
                IdentityImportException.Kind.MALFORMED,
                "Couldn't read that OpenSSH key (${e.message ?: e.javaClass.simpleName})."
            )
        }
    }

    private fun storedFromParsed(
        parsed: OpenSSHPrivateKey,
        pem: String,
        passphrase: String?,
        name: String,
        names: DefaultKeyNames,
    ): StoredIdentity {
        return when (parsed) {
            is OpenSSHPrivateKey.Ed25519 -> {
                val identity = SSHEd25519Identity(parsed)
                StoredIdentity(
                    id = UUID.randomUUID().toString(),
                    name = name.trim().ifBlank { names.identity(StoredIdentityType.SSH_ED25519) },
                    type = StoredIdentityType.SSH_ED25519,
                    publicKeyB64 = b64e(identity.edPublicKey),
                    privateKeyB64 = b64e(identity.edSeed),
                    sshComment = null,
                    createdAt = System.currentTimeMillis(),
                )
            }

            // 5.4.0 RC3 (#23): OpenSSH 10.6's composite key. The parser has checked that the two
            // seeds give the stored public key; the comment travels as the SSH comment.
            is OpenSSHPrivateKey.MlDsa44Ed25519 -> StoredIdentity(
                id = UUID.randomUUID().toString(),
                name = name.trim().ifBlank { names.identity(StoredIdentityType.SSH_MLDSA44_ED25519) },
                type = StoredIdentityType.SSH_MLDSA44_ED25519,
                publicKeyB64 = b64e(parsed.publicKey),
                privateKeyB64 = b64e(parsed.privateKey),
                sshComment = parsed.comment,
                createdAt = System.currentTimeMillis(),
            )

            is OpenSSHPrivateKey.RSA -> {
                // Stored form mirrors iOS: priv = UTF-8 bytes of the decrypted OpenSSH
                // PEM (normalized to cipher=none by OpenSSHEncryptedKey, so the vault
                // never needs the import passphrase again), pub = UTF-8 bytes of the
                // `ssh-rsa BASE64 [comment]` line.
                val normalizedPem = try {
                    OpenSSHEncryptedKey.decryptedPem(pem.trim(), passphrase?.ifBlank { null })
                } catch (e: Exception) {
                    throw IdentityImportException(
                        IdentityImportException.Kind.MALFORMED,
                        "Couldn't re-serialize the RSA key (${e.message})."
                    )
                }
                val wireB64 = b64e(SSHSig.rsaPublicWire(parsed.e, parsed.n))
                val c = parsed.comment?.trim().orEmpty()
                val line = if (c.isEmpty()) "ssh-rsa $wireB64" else "ssh-rsa $wireB64 $c"
                StoredIdentity(
                    id = UUID.randomUUID().toString(),
                    name = name.trim().ifBlank { names.identity(StoredIdentityType.SSH_RSA) },
                    type = StoredIdentityType.SSH_RSA,
                    publicKeyB64 = b64e(line.toByteArray(Charsets.UTF_8)),
                    privateKeyB64 = b64e(normalizedPem.toByteArray(Charsets.UTF_8)),
                    sshComment = parsed.comment,
                    createdAt = System.currentTimeMillis(),
                )
            }
        }
    }
}
