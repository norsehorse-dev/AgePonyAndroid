package com.agepony.app.vault

import com.agepony.core.signing.MlDsa44Ed25519
import android.content.Context
import com.agepony.app.R
import com.agepony.core.recipients.AgeIdentity
import com.agepony.core.recipients.AgeRecipient
import com.agepony.app.security.Fido2HmacBroker
import com.agepony.core.recipients.Fido2Hmac
import com.agepony.core.recipients.Fido2HmacIdentity
import com.agepony.core.recipients.Fido2HmacRecipient
import com.agepony.core.recipients.HybridIdentity
import com.agepony.core.recipients.HybridRecipient
import com.agepony.core.recipients.P256Recipient
import com.agepony.core.recipients.SSHEd25519Identity
import com.agepony.core.recipients.SSHEd25519Recipient
import com.agepony.core.recipients.SSHRSAIdentity
import com.agepony.core.recipients.SSHRSARecipient
import com.agepony.core.recipients.TagRecipient
import com.agepony.app.security.keystore.HardwareTagKeyService
import com.agepony.app.security.piv.YubiKeyBroker
import com.agepony.core.crypto.HpkeP256
import com.agepony.core.crypto.MLKEM768
import com.agepony.core.recipients.YubiKeyHybridIdentity
import com.agepony.core.recipients.YubiKeyIdentity
import com.agepony.core.recipients.YubiKeyStub
import com.agepony.core.recipients.X25519Identity
import com.agepony.core.recipients.X25519Recipient
import com.agepony.core.ssh.OpenSSHPublicKey
import java.io.ByteArrayOutputStream

//
// Hydration helpers: turn persisted records back into agepony-core types and
// render display strings. Android counterpart of iOS's StoredIdentity /
// StoredRecipient hydration.
//
// Android storage shapes (differ from iOS, chosen to match the Android core
// constructors directly):
//   x25519          identity: priv = 32-byte scalar;  pub = 32-byte X25519 pub
//   mlkem768x25519  identity: priv = 32-byte seed;    pub = 1216-byte hybrid pub
//   mlkem768x25519  recipient:                         pub = 1216-byte hybrid pub
//   ssh-ed25519     identity: priv = 32-byte seed;    pub = 32-byte ed25519 pub
//   ssh-ed25519     recipient:                         pub = 32-byte ed25519 pub
//   ssh-rsa         identity: priv = UTF-8 bytes of the decrypted OpenSSH PEM
//                    (normalized to cipher=none by OpenSSHEncryptedKey at import);
//                                                     pub = UTF-8 bytes of the
//                                                      `ssh-rsa BASE64 [comment]` line
//   ssh-rsa         recipient:                         pub = UTF-8 bytes of the
//                                                       `ssh-rsa BASE64 [comment]` line
//

internal fun b64d(s: String): ByteArray = java.util.Base64.getDecoder().decode(s)
internal fun b64e(b: ByteArray): String = java.util.Base64.getEncoder().encodeToString(b)

/**
 * A signing-only key (a hardware signing key or a security key) was asked to decrypt or to be an
 * encryption recipient. Mapped by [type]; the message is internal (5.1.0, UI plan U5).
 */
class SigningOnlyKeyException(val type: StoredIdentityType) :
    IllegalStateException("${type.name} is signing-only; it can't decrypt or be an encryption recipient")

/** A stored key that no longer reads as its type. The message is internal. */
class StoredKeyDamagedException(message: String) : IllegalStateException(message)

/** Build a one-line `ssh-ed25519 BASE64 [comment]` string from the raw 32-byte key. */
internal fun sshEd25519Line(edPublicKey: ByteArray, comment: String?): String {
    val out = ByteArrayOutputStream()
    fun sshString(b: ByteArray) {
        val n = b.size
        out.write((n ushr 24) and 0xFF)
        out.write((n ushr 16) and 0xFF)
        out.write((n ushr 8) and 0xFF)
        out.write(n and 0xFF)
        out.write(b)
    }
    sshString("ssh-ed25519".toByteArray(Charsets.US_ASCII))
    sshString(edPublicKey)
    val b64 = java.util.Base64.getEncoder().encodeToString(out.toByteArray())
    val c = comment?.trim().orEmpty()
    return if (c.isEmpty()) "ssh-ed25519 $b64" else "ssh-ed25519 $b64 $c"
}

// MARK: - Identity

fun StoredIdentity.toAgeIdentity(): AgeIdentity = when (type) {
    StoredIdentityType.X25519 -> X25519Identity(b64d(privateKeyB64))
    StoredIdentityType.MLKEM768X25519 -> HybridIdentity(b64d(privateKeyB64))
    StoredIdentityType.SSH_ED25519 -> SSHEd25519Identity(b64d(privateKeyB64))
    StoredIdentityType.SSH_MLDSA44_ED25519 -> throw SigningOnlyKeyException(type)
    StoredIdentityType.SSH_RSA ->
        SSHRSAIdentity.fromPEM(String(b64d(privateKeyB64), Charsets.UTF_8))
    StoredIdentityType.HARDWARE_KEY -> throw SigningOnlyKeyException(type)
    StoredIdentityType.SK_ED25519 -> throw SigningOnlyKeyException(type)
    StoredIdentityType.SK_ECDSA_P256 -> throw SigningOnlyKeyException(type)
    StoredIdentityType.HARDWARE_TAG, StoredIdentityType.HARDWARE_TAG_PQ ->
        HardwareTagKeyService.toTagIdentity(this)
    StoredIdentityType.YUBIKEY_PIV -> {
        val stub = YubiKeyStub.fromBytes(b64d(privateKeyB64))
        val pub = b64d(publicKeyB64)
        // The stored PIN policy decides whether the PIN is asked before the tap (5.1.0 item 1).
        if (stub.hybrid) {
            // A hybrid key from age-plugin-yubikey 0.6.0 (5.3.0): the record holds the whole
            // age1tagpq1 public key, and the ML-KEM seed stays on the YubiKey.
            val p256 = pub.copyOfRange(MLKEM768.ENCAPS_KEY_SIZE, pub.size)
            YubiKeyHybridIdentity(stub, pub, YubiKeyBroker.hybridAgreement(stub, p256, id, yubiKeyPinPolicy))
        } else {
            YubiKeyIdentity(stub, pub, YubiKeyBroker.keyAgreement(stub, id, yubiKeyPinPolicy))
        }
    }
    // A FIDO2 security key (5.3.0). This answers only for `fido2-hmac` stanzas that name its
    // credential and salt, and taps when one is opened. A file made for the native recipient
    // says nothing about a key, so that is tried only when the user asks (DecryptFlow).
    StoredIdentityType.FIDO2_HMAC ->
        Fido2HmacIdentity(Fido2Hmac.identityFromBytes(b64d(privateKeyB64)), Fido2HmacBroker.key)
    StoredIdentityType.MINISIGN_ED25519, StoredIdentityType.MINISIGN_SLHDSA -> throw SigningOnlyKeyException(type)
}

/**
 * A `yubikeyPiv` record's public key as a recipient. A hybrid key (5.3.0) is the 1249-byte
 * `age1tagpq1` encoding; a classic one is a P-256 point, written as `age1yubikey1` because
 * every age-plugin-yubikey version decrypts `piv-p256` for a classic key.
 */
internal fun yubiKeyRecipient(publicKey: ByteArray): AgeRecipient =
    if (publicKey.size == HpkeP256.HYBRID_PUBLIC_KEY_SIZE) TagRecipient(publicKey) else P256Recipient(publicKey)

internal fun yubiKeyRecipientString(publicKey: ByteArray): String =
    if (publicKey.size == HpkeP256.HYBRID_PUBLIC_KEY_SIZE) TagRecipient(publicKey).toBech32() else P256Recipient(publicKey).toBech32()

fun StoredIdentity.toAgeRecipient(): AgeRecipient = when (type) {
    StoredIdentityType.X25519 -> X25519Recipient(b64d(publicKeyB64))
    StoredIdentityType.MLKEM768X25519 -> HybridRecipient(b64d(publicKeyB64))
    StoredIdentityType.SSH_ED25519 -> SSHEd25519Recipient(b64d(publicKeyB64))
    StoredIdentityType.SSH_MLDSA44_ED25519 -> throw SigningOnlyKeyException(type)
    StoredIdentityType.SSH_RSA -> {
        val line = String(b64d(publicKeyB64), Charsets.UTF_8)
        when (val parsed = OpenSSHPublicKey.parse(line)) {
            is OpenSSHPublicKey.RSA -> SSHRSARecipient(parsed)
            else -> throw StoredKeyDamagedException("stored ssh-rsa identity did not parse as RSA")
        }
    }
    StoredIdentityType.HARDWARE_KEY -> throw SigningOnlyKeyException(type)
    StoredIdentityType.SK_ED25519 -> throw SigningOnlyKeyException(type)
    StoredIdentityType.SK_ECDSA_P256 -> throw SigningOnlyKeyException(type)
    StoredIdentityType.HARDWARE_TAG, StoredIdentityType.HARDWARE_TAG_PQ -> TagRecipient(b64d(publicKeyB64))
    // piv-p256, which every age-plugin-yubikey version can decrypt; the tag stanza for a hybrid key.
    StoredIdentityType.YUBIKEY_PIV -> yubiKeyRecipient(b64d(publicKeyB64))
    // The native recipient, as the plugin's identity file gives it: files made for it don't
    // say a security key is involved.
    StoredIdentityType.FIDO2_HMAC -> Fido2Hmac.nativeRecipient(b64d(publicKeyB64))
    StoredIdentityType.MINISIGN_ED25519, StoredIdentityType.MINISIGN_SLHDSA -> throw SigningOnlyKeyException(type)
}

fun StoredIdentity.publicDisplayString(): String = when (type) {
    StoredIdentityType.X25519 -> X25519Recipient(b64d(publicKeyB64)).toBech32()
    StoredIdentityType.MLKEM768X25519 -> HybridRecipient(b64d(publicKeyB64)).toBech32()
    StoredIdentityType.SSH_ED25519 -> sshEd25519Line(b64d(publicKeyB64), sshComment)
    StoredIdentityType.SSH_MLDSA44_ED25519 -> {
        val line = MlDsa44Ed25519.KEY_TYPE + " " + b64e(MlDsa44Ed25519.publicWire(b64d(publicKeyB64)))
        val c = sshComment?.trim().orEmpty()
        if (c.isEmpty()) line else "$line $c"
    }
    StoredIdentityType.SSH_RSA -> String(b64d(publicKeyB64), Charsets.UTF_8)
    StoredIdentityType.HARDWARE_KEY -> {
        val c = sshComment?.trim().orEmpty()
        if (c.isEmpty()) "ecdsa-sha2-nistp256 $publicKeyB64"
        else "ecdsa-sha2-nistp256 $publicKeyB64 $c"
    }
    StoredIdentityType.SK_ED25519 -> skLine("sk-ssh-ed25519@openssh.com")
    StoredIdentityType.SK_ECDSA_P256 -> skLine("sk-ecdsa-sha2-nistp256@openssh.com")
    StoredIdentityType.HARDWARE_TAG, StoredIdentityType.HARDWARE_TAG_PQ ->
        TagRecipient(b64d(publicKeyB64)).toBech32()
    StoredIdentityType.YUBIKEY_PIV -> yubiKeyRecipientString(b64d(publicKeyB64))
    StoredIdentityType.FIDO2_HMAC -> Fido2Hmac.nativeRecipientString(b64d(publicKeyB64))
    // The one-line form `minisign -P` takes, which is also the second line of a .pub file.
    StoredIdentityType.MINISIGN_ED25519, StoredIdentityType.MINISIGN_SLHDSA -> publicKeyB64
}

fun StoredIdentity.privateDisplayString(context: Context): String = when (type) {
    StoredIdentityType.X25519 -> X25519Identity(b64d(privateKeyB64)).toBech32()
    StoredIdentityType.MLKEM768X25519 -> HybridIdentity(b64d(privateKeyB64)).toBech32()
    StoredIdentityType.SSH_ED25519 -> context.getString(R.string.core_private_ssh_ed25519)
    StoredIdentityType.SSH_MLDSA44_ED25519 -> context.getString(R.string.core_private_ssh_mldsa44_ed25519)
    // The stored decrypted PEM, same as iOS. The vault's encryption is what protects it.
    StoredIdentityType.SSH_RSA -> String(b64d(privateKeyB64), Charsets.UTF_8)
    StoredIdentityType.HARDWARE_KEY -> context.getString(R.string.core_private_hardware)
    StoredIdentityType.SK_ED25519, StoredIdentityType.SK_ECDSA_P256 ->
        context.getString(R.string.core_private_security_key)
    StoredIdentityType.HARDWARE_TAG, StoredIdentityType.HARDWARE_TAG_PQ ->
        context.getString(R.string.core_private_hardware_tag)
    // The age-plugin-yubikey identity line: a pointer to the slot, safe to copy to a computer.
    StoredIdentityType.YUBIKEY_PIV -> YubiKeyStub.fromBytes(b64d(privateKeyB64)).encode()
    // The age-plugin-fido2-hmac identity line: the credential id and salt, no secret. It is
    // needed to open files made for this key, so it is worth keeping a copy.
    StoredIdentityType.FIDO2_HMAC -> Fido2Hmac.encodeIdentity(Fido2Hmac.identityFromBytes(b64d(privateKeyB64)))
    // Leaves the app as a minisign.key file, with a password, not as text to copy.
    StoredIdentityType.MINISIGN_ED25519, StoredIdentityType.MINISIGN_SLHDSA -> context.getString(R.string.core_private_minisign)
}

/**
 * Whether [privateDisplayString] returns real, copyable key material rather than a
 * "not exportable" placeholder note. True only for identities whose private key is stored
 * as text in the vault (age X25519, post-quantum, ssh-rsa); false for keys that live in the
 * Keystore or on a FIDO device.
 */
fun StoredIdentity.isPrivateKeyExportable(): Boolean = when (type) {
    StoredIdentityType.X25519,
    StoredIdentityType.MLKEM768X25519,
    StoredIdentityType.SSH_RSA,
    StoredIdentityType.YUBIKEY_PIV,
    StoredIdentityType.FIDO2_HMAC -> true
    else -> false
}

/** Render an sk authorized-keys line: `<keytype> <base64 wire>`. */
private fun StoredIdentity.skLine(keyType: String): String = "$keyType $publicKeyB64"

// MARK: - Recipient

fun StoredRecipient.toAgeRecipient(): AgeRecipient = when (type) {
    StoredRecipientType.X25519 -> X25519Recipient(b64d(publicKeyB64))
    StoredRecipientType.MLKEM768X25519 -> HybridRecipient(b64d(publicKeyB64))
    StoredRecipientType.SSH_ED25519 -> SSHEd25519Recipient(b64d(publicKeyB64))
    StoredRecipientType.SSH_RSA -> {
        val line = String(b64d(publicKeyB64), Charsets.UTF_8)
        when (val parsed = OpenSSHPublicKey.parse(line)) {
            is OpenSSHPublicKey.RSA -> SSHRSARecipient(parsed)
            else -> throw StoredKeyDamagedException("stored ssh-rsa recipient did not parse as RSA")
        }
    }
    StoredRecipientType.YUBIKEY_P256 -> P256Recipient(b64d(publicKeyB64))
    StoredRecipientType.TAG, StoredRecipientType.TAG_PQ -> TagRecipient(b64d(publicKeyB64))
    StoredRecipientType.FIDO2_HMAC -> Fido2HmacRecipient.fromBytes(b64d(publicKeyB64))
}

fun StoredRecipient.publicDisplayString(): String = when (type) {
    StoredRecipientType.X25519 -> X25519Recipient(b64d(publicKeyB64)).toBech32()
    StoredRecipientType.MLKEM768X25519 -> HybridRecipient(b64d(publicKeyB64)).toBech32()
    StoredRecipientType.SSH_ED25519 -> sshEd25519Line(b64d(publicKeyB64), sshComment)
    StoredRecipientType.SSH_RSA -> String(b64d(publicKeyB64), Charsets.UTF_8)
    StoredRecipientType.YUBIKEY_P256 -> P256Recipient(b64d(publicKeyB64)).toBech32()
    StoredRecipientType.TAG, StoredRecipientType.TAG_PQ -> TagRecipient(b64d(publicKeyB64)).toBech32()
    StoredRecipientType.FIDO2_HMAC -> Fido2HmacRecipient.fromBytes(b64d(publicKeyB64)).toBech32()
}

/**
 * Same rendering as [StoredRecipient.publicDisplayString], for a candidate that has been
 * parsed but not saved yet. Add Recipient shows this so the reviewer can see *which* key
 * they are naming without having to trust the name field to carry that information.
 */
fun RecipientCandidate.publicDisplayString(): String = when (type) {
    StoredRecipientType.X25519 -> X25519Recipient(b64d(publicKeyB64)).toBech32()
    StoredRecipientType.MLKEM768X25519 -> HybridRecipient(b64d(publicKeyB64)).toBech32()
    StoredRecipientType.SSH_ED25519 -> sshEd25519Line(b64d(publicKeyB64), sshComment)
    StoredRecipientType.SSH_RSA -> String(b64d(publicKeyB64), Charsets.UTF_8)
    StoredRecipientType.YUBIKEY_P256 -> P256Recipient(b64d(publicKeyB64)).toBech32()
    StoredRecipientType.TAG, StoredRecipientType.TAG_PQ -> TagRecipient(b64d(publicKeyB64)).toBech32()
    StoredRecipientType.FIDO2_HMAC -> Fido2HmacRecipient.fromBytes(b64d(publicKeyB64)).toBech32()
}
