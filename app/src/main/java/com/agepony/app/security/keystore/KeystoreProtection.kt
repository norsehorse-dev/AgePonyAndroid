package com.agepony.app.security.keystore

import android.os.Build
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import java.security.KeyFactory
import java.security.KeyStore

/**
 * What a Keystore key asks for before it is used, and what destroys it (5.2.0 item 10, the
 * Android side of iOS 5.2.0 item 1).
 *
 * Unlike the Secure Enclave, the Android Keystore reports this for an existing key, so nothing
 * is stored in the vault and keys made before 5.2.0 show their row too. The values come from
 * [KeyInfo], which reflects what the key is really bound to: a key that accepts the screen lock
 * is tied to the lock, and a new fingerprint or face leaves it alone whatever was asked for when
 * it was made.
 */
enum class KeystoreProtectionKind {
    /** No prompt of its own: usable whenever the vault is open. */
    NO_PROMPT,

    /** Asks for a biometric or the screen lock. Biometric changes leave it alone. */
    EACH_USE,

    /** Biometric only: Android invalidates it when a fingerprint or face is added. */
    CURRENT_BIOMETRICS,

    /** The Keystore no longer holds it (Android deletes auth-bound keys with the screen lock). */
    GONE,

    /** The Keystore wouldn't describe it. */
    UNREADABLE,
}

enum class KeystoreHome { STRONGBOX, TEE, SOFTWARE, UNKNOWN }

data class KeystoreProtection(val kind: KeystoreProtectionKind, val home: KeystoreHome) {

    /** True for the states the identity list flags without opening the key. */
    val needsAttention: Boolean
        get() = kind == KeystoreProtectionKind.CURRENT_BIOMETRICS || kind == KeystoreProtectionKind.GONE

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"

        /** The kind for a key that exists, from what [KeyInfo] reports. */
        fun kindOf(authRequired: Boolean, invalidatedByBiometricEnrollment: Boolean): KeystoreProtectionKind = when {
            !authRequired -> KeystoreProtectionKind.NO_PROMPT
            invalidatedByBiometricEnrollment -> KeystoreProtectionKind.CURRENT_BIOMETRICS
            else -> KeystoreProtectionKind.EACH_USE
        }

        /**
         * Read the protection of the key under [alias]. Talks to the Keystore, so call it off the
         * main thread. Never throws.
         */
        fun read(alias: String?): KeystoreProtection {
            if (alias.isNullOrEmpty()) return KeystoreProtection(KeystoreProtectionKind.UNREADABLE, KeystoreHome.UNKNOWN)
            return try {
                val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
                val priv = (ks.getEntry(alias, null) as? KeyStore.PrivateKeyEntry)?.privateKey
                    ?: return KeystoreProtection(KeystoreProtectionKind.GONE, KeystoreHome.UNKNOWN)
                val info = KeyFactory.getInstance(priv.algorithm, ANDROID_KEYSTORE)
                    .getKeySpec(priv, KeyInfo::class.java) as KeyInfo
                KeystoreProtection(
                    kindOf(info.isUserAuthenticationRequired, info.isInvalidatedByBiometricEnrollment),
                    homeOf(info),
                )
            } catch (_: Exception) {
                KeystoreProtection(KeystoreProtectionKind.UNREADABLE, KeystoreHome.UNKNOWN)
            }
        }

        @Suppress("DEPRECATION")
        private fun homeOf(info: KeyInfo): KeystoreHome =
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                when (info.securityLevel) {
                    KeyProperties.SECURITY_LEVEL_STRONGBOX -> KeystoreHome.STRONGBOX
                    KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> KeystoreHome.TEE
                    KeyProperties.SECURITY_LEVEL_SOFTWARE -> KeystoreHome.SOFTWARE
                    else -> KeystoreHome.UNKNOWN
                }
            } else {
                if (info.isInsideSecureHardware) KeystoreHome.TEE else KeystoreHome.SOFTWARE
            }
    }
}
