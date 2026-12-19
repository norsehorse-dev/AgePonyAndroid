package com.agepony.app.vault

import com.agepony.core.Age
import com.agepony.core.recipients.ScryptRecipient
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Issue #12: a passphrase decrypt must be refused before scrypt allocates, whenever the file's
 * work factor would need more memory than the device has. These cover the pure pieces of that
 * guard, so the decision can be verified without controlling the real heap.
 */
class FileEncryptorScryptGuardTest {

    @Test
    fun readsWorkFactorFromPassphraseFile() {
        val ct = Age.encrypt("hello".toByteArray(), listOf(ScryptRecipient("pw", 16)))
        assertEquals(16, FileEncryptor.scryptWorkFactorOf(ct))
    }

    @Test
    fun readsADifferentWorkFactor() {
        val ct = Age.encrypt("hello".toByteArray(), listOf(ScryptRecipient("pw", 17)))
        assertEquals(17, FileEncryptor.scryptWorkFactorOf(ct))
    }

    @Test
    fun returnsNullForNonAgeInput() {
        assertNull(FileEncryptor.scryptWorkFactorOf("not an age file".toByteArray()))
    }

    @Test
    fun memoryBytesMatchScryptFormula() {
        // 128 * N * r, r = 8: 256 MiB at 2^18, 1 GiB at 2^20.
        assertEquals(256L shl 20, FileEncryptor.scryptMemoryBytes(18))
        assertEquals(1L shl 30, FileEncryptor.scryptMemoryBytes(20))
    }

    @Test
    fun fitPredicateAllowsWhatFits() {
        // 2^16 needs 64 MiB, plus 32 MiB headroom = 96 MiB.
        assertTrue(FileEncryptor.scryptFitsIn(16, 200L * 1024 * 1024))
    }

    @Test
    fun fitPredicateRefusesWhatDoesNot() {
        // 2^20 needs 1 GiB; 200 MiB free is not enough (this is the aesop.age case, rage picked 20).
        assertFalse(FileEncryptor.scryptFitsIn(20, 200L * 1024 * 1024))
        // Even 2^16 is refused when almost nothing is free.
        assertFalse(FileEncryptor.scryptFitsIn(16, 50L * 1024 * 1024))
    }

    @Test
    fun aFirstNoIsCheckedAgainAfterCollecting() {
        // The reported case: 2^18 needs 256 MiB plus headroom, and an earlier scrypt block that
        // nothing uses any more was still counted, leaving about 258 MiB "free".
        var free = 258L shl 20
        var collected = 0
        assertTrue(FileEncryptor.scryptFitsAfterCollecting(18, { free }, { collected++; free = 500L shl 20 }))
        assertEquals(1, collected)
    }

    @Test
    fun nothingIsCollectedWhenItFitsAtOnce() {
        var collected = 0
        assertTrue(FileEncryptor.scryptFitsAfterCollecting(18, { 500L shl 20 }, { collected++ }))
        assertEquals(0, collected)
    }

    @Test
    fun stillRefusedWhenCollectingFreesTooLittle() {
        var collected = 0
        assertFalse(FileEncryptor.scryptFitsAfterCollecting(18, { 258L shl 20 }, { collected++ }))
        assertEquals(2, collected)
    }

    @Test
    fun tellsAFileThisPhoneCanNeverOpenFromOneThatDidNotFitJustNow() {
        // 2^18 in a 512 MiB heap fits when the heap is empty; in a 256 MiB heap it never does.
        assertFalse(FileEncryptor.scryptExceedsLimit(18, 512L shl 20))
        assertTrue(FileEncryptor.scryptExceedsLimit(18, 256L shl 20))
        assertTrue(FileEncryptor.scryptExceedsLimit(20, 512L shl 20))
        val e = ScryptMemoryException(18, FileEncryptor.scryptMemoryBytes(18), 100L shl 20, whileDecrypting = true, heapLimit = 256L shl 20)
        assertTrue(e.exceedsHeapLimit)
    }
}
