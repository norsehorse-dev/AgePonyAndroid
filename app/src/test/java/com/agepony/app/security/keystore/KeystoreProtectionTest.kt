package com.agepony.app.security.keystore

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class KeystoreProtectionTest {

    @Test
    fun aKeyWithNoAuthHasNoPromptWhateverTheEnrollmentFlagSays() {
        assertEquals(KeystoreProtectionKind.NO_PROMPT, KeystoreProtection.kindOf(false, false))
        assertEquals(KeystoreProtectionKind.NO_PROMPT, KeystoreProtection.kindOf(false, true))
    }

    @Test
    fun anAuthKeyThatSurvivesEnrollmentAsksEachUse() {
        assertEquals(KeystoreProtectionKind.EACH_USE, KeystoreProtection.kindOf(true, false))
    }

    @Test
    fun anAuthKeyInvalidatedByEnrollmentIsTiedToCurrentBiometrics() {
        assertEquals(KeystoreProtectionKind.CURRENT_BIOMETRICS, KeystoreProtection.kindOf(true, true))
    }

    @Test
    fun onlyTheRiskyStatesAreFlaggedInTheList() {
        fun flagged(kind: KeystoreProtectionKind) = KeystoreProtection(kind, KeystoreHome.TEE).needsAttention
        assertTrue(flagged(KeystoreProtectionKind.CURRENT_BIOMETRICS))
        assertTrue(flagged(KeystoreProtectionKind.GONE))
        assertFalse(flagged(KeystoreProtectionKind.NO_PROMPT))
        assertFalse(flagged(KeystoreProtectionKind.EACH_USE))
        assertFalse(flagged(KeystoreProtectionKind.UNREADABLE))
    }
}
