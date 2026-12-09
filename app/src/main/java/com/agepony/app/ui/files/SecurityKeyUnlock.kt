package com.agepony.app.ui.files

import com.agepony.app.security.Fido2HmacBroker
import com.agepony.app.security.SecurityKeyService
import com.agepony.app.vault.StoredIdentity
import com.agepony.app.vault.StoredIdentityType
import com.agepony.app.vault.b64d
import com.agepony.core.Stanza
import com.agepony.core.recipients.Fido2Hmac
import com.agepony.core.recipients.Fido2HmacUnlocked

//
// Decrypting with a FIDO2 security key when the file doesn't name one (5.3.0,
// age-plugin-fido2-hmac). The decrypt screen offers this as a button; nothing here runs
// until it is pressed.
//

/**
 * What a file that none of the vault's keys opens leaves to try with a FIDO2 security key
 * (5.3.0).
 *
 * [named] is each credential and salt a `fido2-hmac` stanza in the file names, at most
 * [MAX_SECURITY_KEY_TRIES]: those belong to this file, so they are simply tried. [own] is the
 * vault's security-key identities that could be behind the file's native stanzas, which name
 * nobody. Each try is a tap (and a PIN), so with more than one the user picks which key, and
 * nothing is tried in turn. [oldFormat] is true when the file has only the plugin's version 1
 * stanzas, which AgePony doesn't read.
 */
internal class SecurityKeyOffer(
    val named: List<Fido2Hmac.Challenge>,
    val own: List<Owned>,
    val oldFormat: Boolean,
) {
    /** A vault identity: [name] is what the user called it. */
    class Owned(val name: String, val challenge: Fido2Hmac.Challenge)

    val isEmpty: Boolean get() = named.isEmpty() && own.isEmpty()

    companion object {
        val NONE = SecurityKeyOffer(emptyList(), emptyList(), false)
    }
}

internal const val MAX_SECURITY_KEY_TRIES = 4

/**
 * Works out [SecurityKeyOffer] from a file's stanzas and the vault's identities. A `fido2-hmac`
 * stanza names its own credential and salt, so it can be tried with no identity at all. A
 * native `X25519` or `mlkem768x25519` stanza names nobody, so it is worth a tap only when the
 * vault holds a security-key identity that could be behind it. Those are listed with the ones
 * whose stored key is of the stanza's kind first; the others stay in, because one secret serves
 * as either kind and an identity imported from a bare line doesn't know which it is used as.
 */
internal fun securityKeyOffer(stanzas: List<Stanza>, identities: List<StoredIdentity>): SecurityKeyOffer {
    val named = Fido2Hmac.challenges(stanzas).take(MAX_SECURITY_KEY_TRIES)
    val classic = stanzas.any { it.type == "X25519" }
    val quantumSafe = stanzas.any { it.type == "mlkem768x25519" }
    val own = if (classic || quantumSafe) {
        identities.filter { it.type == StoredIdentityType.FIDO2_HMAC }
            .mapNotNull { id ->
                val challenge = runCatching { Fido2Hmac.identityFromBytes(b64d(id.privateKeyB64)) }.getOrNull()
                    ?: return@mapNotNull null
                val keySize = runCatching { b64d(id.publicKeyB64).size }.getOrDefault(0)
                val sameKind = (keySize == 32 && classic) || (keySize == 1216 && quantumSafe)
                sameKind to SecurityKeyOffer.Owned(id.name, challenge)
            }
            .sortedByDescending { it.first }
            .map { it.second }
            .distinctBy { it.challenge }
    } else {
        emptyList()
    }
    val oldFormat = named.isEmpty() && stanzas.any { it.type == Fido2Hmac.PLUGIN_NAME }
    return SecurityKeyOffer(named, own, oldFormat)
}

/**
 * Tap the security key for each of [challenges] in turn until one gives a key that [opens] the
 * file, and return it; null when none does. A key that doesn't hold a credential says so, and
 * the next one is tried; any other failure, a cancelled prompt included, ends it. [readSecret]
 * is the tap.
 */
internal fun unlockWithSecurityKey(
    challenges: List<Fido2Hmac.Challenge>,
    readSecret: (Fido2Hmac.Challenge) -> ByteArray = Fido2HmacBroker::secret,
    opens: (Fido2HmacUnlocked) -> Boolean,
): Fido2HmacUnlocked? {
    for ((index, challenge) in challenges.withIndex()) {
        val secret = try {
            readSecret(challenge)
        } catch (e: SecurityKeyService.SecurityKeyException) {
            if (e.ctapCode == CTAP_NO_CREDENTIALS && index < challenges.lastIndex) continue
            throw e
        }
        val unlocked = try {
            Fido2HmacUnlocked(challenge, secret)
        } finally {
            secret.fill(0)
        }
        if (opens(unlocked)) return unlocked
        unlocked.close()
    }
    return null
}

/** CTAP2_ERR_NO_CREDENTIALS: this key doesn't hold the credential it was asked about. */
private const val CTAP_NO_CREDENTIALS = 0x2E
