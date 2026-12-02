package com.agepony.app.vault

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 5.2.0, iOS PLANNED_FEATURES item 4: Also encrypt to as a list. The stored form round-trips in
 * pick order, a deleted recipient drops out while the others stay, and the encrypt screens tick
 * the chosen keys on top of what they already tick. Pure Kotlin, no prefs.
 */
class AlsoEncryptToTest {

    @Test
    fun nothingStoredIsEmpty() {
        assertTrue(AlsoEncryptTo.decode(null).isEmpty())
        assertTrue(AlsoEncryptTo.decode("").isEmpty())
    }

    @Test
    fun storedListKeepsPickOrderAndDropsDuplicates() {
        val stored = AlsoEncryptTo.encode(listOf("b", "a", "b"))
        assertEquals(listOf("b", "a"), AlsoEncryptTo.decode(stored))
    }

    @Test
    fun blankLinesInStoredValueAreIgnored() {
        assertEquals(listOf("a", "b"), AlsoEncryptTo.decode("a\n\n b \n"))
    }

    @Test
    fun deletedRecipientDropsOutOthersStay() {
        // Both chosen, then b is deleted: only a is still a saved recipient.
        assertEquals(listOf("a"), AlsoEncryptTo.chosen(listOf("a", "b"), listOf("a")))
    }

    @Test
    fun chosenKeepsPickOrderNotVaultOrder() {
        assertEquals(listOf("b", "a"), AlsoEncryptTo.chosen(listOf("b", "a"), listOf("other", "a", "b")))
    }

    @Test
    fun noSavedRecipientsMeansNoneChosen() {
        // A locked vault holds no recipients, so the read is empty rather than stale IDs.
        assertTrue(AlsoEncryptTo.chosen(listOf("a", "b"), emptyList()).isEmpty())
    }

    @Test
    fun toggleAppendsAndRemoves() {
        val one = AlsoEncryptTo.toggle(emptyList(), "a", on = true)
        val two = AlsoEncryptTo.toggle(one, "b", on = true)
        assertEquals(listOf("a", "b"), two)
        assertEquals(listOf("a", "b"), AlsoEncryptTo.toggle(two, "a", on = true))
        assertEquals(listOf("b"), AlsoEncryptTo.toggle(two, "a", on = false))
        assertEquals(listOf("a", "b"), AlsoEncryptTo.toggle(two, "missing", on = false))
    }

    @Test
    fun twoChosenBothPreselected() {
        val ticked = AlsoEncryptTo.preselect(
            alreadyTicked = emptyList(),
            stored = listOf("a", "b"),
            encryptableRecipientIds = listOf("other", "b", "a"),
        )
        assertEquals(listOf("a", "b"), ticked)
    }

    @Test
    fun preselectAddsToWhatIsAlreadyTickedEachOnce() {
        val ticked = AlsoEncryptTo.preselect(
            alreadyTicked = listOf("x", "a"),
            stored = listOf("a", "b"),
            encryptableRecipientIds = listOf("a", "b", "x"),
        )
        assertEquals(listOf("x", "a", "b"), ticked)
    }

    @Test
    fun preselectSkipsKeysThatCantBeEncryptedTo() {
        // b was deleted, or is an ssh-rsa key too small to encrypt to: a is still ticked.
        val ticked = AlsoEncryptTo.preselect(
            alreadyTicked = emptyList(),
            stored = listOf("a", "b"),
            encryptableRecipientIds = listOf("a"),
        )
        assertEquals(listOf("a"), ticked)
    }

    @Test
    fun nothingChosenLeavesSelectionAsItWas() {
        assertEquals(
            listOf("x"),
            AlsoEncryptTo.preselect(listOf("x"), emptyList(), listOf("a", "x")),
        )
    }
}
