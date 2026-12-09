package com.agepony.core.portability

import com.agepony.core.Age
import com.agepony.core.archive.TarArchive
import com.agepony.core.recipients.ScryptIdentity
import com.agepony.core.recipients.ScryptRecipient
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/** 5.3.0 item 7: what is inside a full backup file, and how forgiving reading it is. */
class BackupFileTest {

    private fun contents() = BackupFile.Contents(
        keys = KeyTransfer.Bundle(
            identitiesTxt = "# name: laptop\nAGE-SECRET-KEY-1EXAMPLE\n\n",
            sshKeys = mapOf("work key" to "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n"),
            metadataJson = """{"identities":[]}""",
        ),
        notesJson = """{"notes":[{"id":"n1"}]}""",
        settingsJson = """{"armor":true}""",
    )

    private fun text(s: String) = s.toByteArray(Charsets.UTF_8)

    @Test
    fun everythingComesBackAsItWentIn() {
        val back = BackupFile.unpack(BackupFile.pack(contents()))
        assertEquals("# name: laptop\nAGE-SECRET-KEY-1EXAMPLE\n\n", back.keys.identitiesTxt)
        assertEquals(setOf("work_key"), back.keys.sshKeys.keys)
        assertEquals("""{"identities":[]}""", back.keys.metadataJson)
        assertEquals("""{"notes":[{"id":"n1"}]}""", back.notesJson)
        assertEquals("""{"armor":true}""", back.settingsJson)
        assertFalse(back.newerFormat)
    }

    @Test
    fun theArchiveNamesItsFormatFirstAndKeepsTheTransferEntries() {
        val entries = TarArchive.extract(BackupFile.pack(contents()))
        assertEquals("FORMAT", entries.first().name)
        assertEquals("agepony.com/backup v1\n", entries.first().data.toString(Charsets.UTF_8))
        assertEquals(
            listOf("FORMAT", "identities.txt", "ssh/work_key", "agepony.json", "notes.json", "settings.json"),
            entries.map { it.name },
        )
    }

    @Test
    fun itIsAnOrdinaryPassphraseAgeFile() {
        val sealed = Age.encrypt(BackupFile.pack(contents()), listOf(ScryptRecipient("correct horse", 10)))
        val back = BackupFile.unpack(Age.decrypt(sealed, listOf(ScryptIdentity("correct horse"))))
        assertEquals("""{"armor":true}""", back.settingsJson)
    }

    @Test
    fun anEntryThisVersionDoesNotKnowIsIgnored() {
        val tar = TarArchive.create(
            TarArchive.extract(BackupFile.pack(contents())) + TarArchive.Entry("history.json", text("{}")),
        )
        val back = BackupFile.unpack(tar)
        assertEquals("""{"notes":[{"id":"n1"}]}""", back.notesJson)
        assertFalse(back.newerFormat)
    }

    @Test
    fun aMissingEntryReadsAsEmpty() {
        val tar = TarArchive.create(listOf(TarArchive.Entry("FORMAT", text("agepony.com/backup v1\n"))))
        val back = BackupFile.unpack(tar)
        assertEquals("", back.keys.identitiesTxt)
        assertEquals("", back.keys.metadataJson)
        assertTrue(back.keys.sshKeys.isEmpty())
        assertEquals("", back.notesJson)
        assertEquals("", back.settingsJson)
    }

    @Test
    fun aNewerFormatIsReadAsFarAsItIsUnderstood() {
        val entries = TarArchive.extract(BackupFile.pack(contents())).drop(1)
        val tar = TarArchive.create(listOf(TarArchive.Entry("FORMAT", text("agepony.com/backup v2\n"))) + entries)
        val back = BackupFile.unpack(tar)
        assertTrue(back.newerFormat)
        assertEquals("""{"notes":[{"id":"n1"}]}""", back.notesJson)
    }

    @Test
    fun aKeyTransferIsNamedAsOne() {
        val e = assertThrows(BackupFile.BackupException::class.java) { BackupFile.unpack(KeyTransfer.pack(contents().keys)) }
        assertEquals(BackupFile.BackupException.Reason.KEY_TRANSFER, e.reason)
    }

    @Test
    fun otherFilesAreNotBackups() {
        fun reason(bytes: ByteArray) =
            assertThrows(BackupFile.BackupException::class.java) { BackupFile.unpack(bytes) }.reason
        assertEquals(BackupFile.BackupException.Reason.NOT_A_BACKUP, reason(text("hello")))
        assertEquals(
            BackupFile.BackupException.Reason.NOT_A_BACKUP,
            reason(TarArchive.create(listOf(TarArchive.Entry("notes.json", text("{}"))))),
        )
        for (line in listOf("agepony.com/backup", "agepony.com/backup v0", "agepony.com/backup vx", "something else v1")) {
            assertEquals(
                BackupFile.BackupException.Reason.NOT_A_BACKUP,
                reason(TarArchive.create(listOf(TarArchive.Entry("FORMAT", text(line + "\n"))))),
                line,
            )
        }
    }

    @Test
    fun aKeyTransferStillPacksAndUnpacksAsBefore() {
        val back = KeyTransfer.unpack(KeyTransfer.pack(contents().keys))
        assertEquals("# name: laptop\nAGE-SECRET-KEY-1EXAMPLE\n\n", back.identitiesTxt)
        assertEquals(setOf("work_key"), back.sshKeys.keys)
        val names = TarArchive.extract(KeyTransfer.pack(contents().keys)).map { it.name }
        assertEquals(listOf("FORMAT", "identities.txt", "ssh/work_key", "agepony.json"), names)
    }
}
