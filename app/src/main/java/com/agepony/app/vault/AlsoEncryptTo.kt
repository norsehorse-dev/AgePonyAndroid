package com.agepony.app.vault

/**
 * Settings, Also encrypt to (5.2.0, iOS PLANNED_FEATURES item 4): saved recipients ticked by
 * default on every encrypt, typically keys the user has backed up, so a file encrypted to a
 * hardware key that can't be backed up still opens with each backup key. A list from the start;
 * iOS took one key before 5.2.0.
 *
 * The pure parts, kept free of Android so the host unit tests can run them. [Vault] stores the
 * list in prefs; the encrypt screens preselect from it through rememberRecipientSelection.
 */
internal object AlsoEncryptTo {

    /** Stored as one prefs string, one ID per line, in the order the keys were picked. */
    fun decode(stored: String?): List<String> =
        stored.orEmpty().lineSequence().map { it.trim() }.filter { it.isNotEmpty() }.distinct().toList()

    fun encode(ids: List<String>): String = ids.distinct().joinToString("\n")

    /** [stored] minus anything that is no longer a saved recipient, still in pick order. */
    fun chosen(stored: List<String>, savedRecipientIds: Collection<String>): List<String> {
        val saved = savedRecipientIds.toSet()
        return stored.filter { it in saved }
    }

    /** Tick or untick one key. A newly ticked key goes last, so the list keeps pick order. */
    fun toggle(current: List<String>, id: String, on: Boolean): List<String> = when {
        on && id in current -> current
        on -> current + id
        else -> current.filter { it != id }
    }

    /**
     * The saved-recipient IDs an encrypt screen starts with: whatever it already ticks, then
     * each chosen key that can still be encrypted to, each once. The user can untick any of
     * them for one encrypt; that doesn't change the setting.
     */
    fun preselect(
        alreadyTicked: List<String>,
        stored: List<String>,
        encryptableRecipientIds: Collection<String>,
    ): List<String> {
        val extra = chosen(stored, encryptableRecipientIds).filter { it !in alreadyTicked }
        return alreadyTicked + extra
    }
}
