package com.agepony.core.portability

import com.agepony.core.archive.TarArchive

/**
 * One file that holds everything worth keeping (AgePony 5.3.0, format `agepony.com/backup v1`):
 * the key transfer bundle, the notes and the settings that are safe to carry.
 *
 * The file is an ordinary age file under a passphrase, so `age -d` opens it without AgePony, and
 * what comes out is a tar:
 *
 *   FORMAT           the literal `agepony.com/backup v1`.
 *   identities.txt   as in a key transfer: works with `age -i` as it is.
 *   ssh/<name>       OpenSSH private keys, when there are any.
 *   minisign/<name>.key, .pub
 *                    Minisign keys in minisign's own format, without a password (5.4.0).
 *   agepony.json     as in a key transfer: identities, recipients and trusted signers.
 *   notes.json       the notes, each still an age file under its own passphrase.
 *   settings.json    the settings that are safe to carry.
 *
 * The core treats the three JSON entries as opaque text; the app owns their schema, and it is
 * the same on Android and iOS. Encrypting and decrypting are the app's too (the scrypt work
 * factor and its memory guard live there): this is only what goes inside.
 *
 * Reading is forgiving on purpose. A backup has to open years later, on a newer or an older
 * app: an entry this version doesn't know is ignored, a missing one reads as empty, and a later
 * version of the format is read as far as it is understood, with [Contents.newerFormat] set so
 * the app can say so.
 */
object BackupFile {
    const val VERSION = 1
    const val FORMAT_LINE = "agepony.com/backup v$VERSION"

    private const val FORMAT_PREFIX = "agepony.com/backup v"
    private const val NOTES_FILE = "notes.json"
    private const val SETTINGS_FILE = "settings.json"

    class BackupException(message: String, val reason: Reason, cause: Throwable? = null) : Exception(message, cause) {
        enum class Reason { NOT_A_BACKUP, KEY_TRANSFER, TOO_MANY_ENTRIES }
    }

    class Contents(
        val keys: KeyTransfer.Bundle,
        /** notes.json, or empty when the backup has none. */
        val notesJson: String,
        /** settings.json, or empty when the backup has none. */
        val settingsJson: String,
        /** The file was written by a later version of the format than this one reads. */
        val newerFormat: Boolean = false,
    )

    fun pack(contents: Contents): ByteArray {
        val entries = ArrayList<TarArchive.Entry>()
        entries += KeyTransfer.formatEntry(FORMAT_LINE)
        entries += KeyTransfer.bundleEntries(contents.keys)
        entries += TarArchive.Entry(NOTES_FILE, contents.notesJson.toByteArray(Charsets.UTF_8))
        entries += TarArchive.Entry(SETTINGS_FILE, contents.settingsJson.toByteArray(Charsets.UTF_8))
        return TarArchive.create(entries)
    }

    fun unpack(tar: ByteArray): Contents {
        val entries = try {
            TarArchive.extract(tar)
        } catch (e: Exception) {
            throw BackupException("This isn't an AgePony backup (not a valid archive).", BackupException.Reason.NOT_A_BACKUP, e)
        }
        // Notes are entries of one JSON file, so the count stays small however many there are.
        if (entries.size > KeyTransfer.MAX_ENTRIES + 8) {
            throw BackupException("Backup has too many entries.", BackupException.Reason.TOO_MANY_ENTRIES)
        }
        val format = KeyTransfer.formatLine(entries)
            ?: throw BackupException("This isn't an AgePony backup (no FORMAT entry).", BackupException.Reason.NOT_A_BACKUP)
        if (format == KeyTransfer.FORMAT_LINE) {
            throw BackupException("This is a key transfer, not a backup.", BackupException.Reason.KEY_TRANSFER)
        }
        val version = format.removePrefix(FORMAT_PREFIX).takeIf { format.startsWith(FORMAT_PREFIX) }
            ?.takeWhile { it.isDigit() }?.toIntOrNull()
            ?: throw BackupException("This isn't an AgePony backup: $format", BackupException.Reason.NOT_A_BACKUP)
        if (version < 1) throw BackupException("This isn't an AgePony backup: $format", BackupException.Reason.NOT_A_BACKUP)
        val byName = entries.associateBy { it.name }
        return Contents(
            keys = KeyTransfer.bundleOf(entries),
            notesJson = byName[NOTES_FILE]?.data?.toString(Charsets.UTF_8).orEmpty(),
            settingsJson = byName[SETTINGS_FILE]?.data?.toString(Charsets.UTF_8).orEmpty(),
            newerFormat = version > VERSION,
        )
    }
}
