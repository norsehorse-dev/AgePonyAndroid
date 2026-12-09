package com.agepony.app.vault

import com.agepony.core.Armor
import com.agepony.core.archive.TarArchive
import com.agepony.core.portability.BackupFile
import com.agepony.core.portability.KeyTransfer
import com.agepony.core.recipients.Fido2Hmac
import com.agepony.core.recipients.HybridIdentity
import com.agepony.core.recipients.SSHEd25519Identity
import com.agepony.core.recipients.X25519Identity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.LocalDate

/**
 * 5.3.0 item 7 (#21): what goes into a full backup file and what comes back out. Host tests, so
 * the merge is tested through its pure parts; the vault writes are the transfer's own.
 */
class FullBackupTest {
    private val passphrase = "correct horse battery staple"
    // The lowest the app writes: a smaller one is raised to it.
    private val workFactor = FileEncryptor.MIN_SCRYPT_WORK_FACTOR

    // One sealed body for every note: each is a scrypt run, and the tests are about the list.
    private val noteBody: String by lazy {
        b64e(FileEncryptor.encrypt("a note".toByteArray(), emptyList(), "note pass", armor = true, workFactor = workFactor))
    }

    private fun x25519(name: String): StoredIdentity {
        val id = X25519Identity.generate()
        return StoredIdentity(
            id = "id-$name", name = name, type = StoredIdentityType.X25519,
            publicKeyB64 = b64e(id.publicKey), privateKeyB64 = b64e(id.privateKey), createdAt = 1_000L,
        )
    }

    private fun hybrid(name: String): StoredIdentity {
        val id = HybridIdentity.generate()
        return StoredIdentity(
            id = "id-$name", name = name, type = StoredIdentityType.MLKEM768X25519,
            publicKeyB64 = b64e(id.publicKey), privateKeyB64 = b64e(id.seed), createdAt = 2_000L,
        )
    }

    private fun sshEd25519(name: String): StoredIdentity {
        val id = SSHEd25519Identity.generate()
        return StoredIdentity(
            id = "id-$name", name = name, type = StoredIdentityType.SSH_ED25519,
            publicKeyB64 = b64e(id.edPublicKey), privateKeyB64 = b64e(id.edSeed), createdAt = 3_000L,
        )
    }

    private fun securityKey(name: String): StoredIdentity {
        val challenge = Fido2Hmac.Challenge(ByteArray(64) { it.toByte() }, ByteArray(32) { 9 }, requirePin = false)
        val secret = ByteArray(32) { (it * 7 + 3).toByte() }
        return StoredIdentity(
            id = "id-$name", name = name, type = StoredIdentityType.FIDO2_HMAC,
            publicKeyB64 = b64e(Fido2Hmac.publicKey(secret, postQuantum = false)),
            privateKeyB64 = b64e(Fido2Hmac.identityBytes(challenge)), createdAt = 4_000L,
        )
    }

    private fun deviceBound(name: String) = StoredIdentity(
        id = "id-$name", name = name, type = StoredIdentityType.HARDWARE_TAG,
        publicKeyB64 = b64e(ByteArray(33) { 2 }), privateKeyB64 = "", keystoreAlias = "alias", createdAt = 5_000L,
    )

    private fun recipient(name: String): StoredRecipient = StoredRecipient(
        id = "r-$name", name = name, type = StoredRecipientType.X25519,
        publicKeyB64 = b64e(X25519Identity.generate().publicKey), source = StoredRecipientSource.PASTE_AGE, createdAt = 6_000L,
    )

    private fun note(id: String, title: String = "note $id"): StoredNote = StoredNote(
        id = id, title = title,
        bodyCiphertextB64 = noteBody,
        createdAt = 7_000L, updatedAt = 8_000L,
    )

    private val settings = BackupSettings(
        language = "de", autoLockSeconds = 60, encryptToSelf = false, armor = false, hideFileName = true,
        passphraseMode = true, scryptWorkFactor = 16, proxy = BackupProxy("socks", "127.0.0.1", 9050),
        alsoEncryptTo = listOf(BackupKeyRef("x25519", "AAAA")),
    )

    private fun roundTrip(contents: BackupFile.Contents): FullBackup.Incoming =
        FullBackup.read(FullBackup.open(FullBackup.seal(contents, passphrase, workFactor), passphrase), TestKeyNames)

    // ---- Round trip ----

    @Test
    fun everyKindOfKeyAndTheNotesAndSettingsComeBack() {
        val identities = listOf(x25519("laptop"), hybrid("pq"), sshEd25519("ssh"), securityKey("token"), deviceBound("phone"))
        val recipients = listOf(recipient("alice"), recipient("bob"))
        val notes = listOf(note("n1"), note("n2"))
        val back = roundTrip(FullBackup.contents(identities, recipients, emptyList(), notes, settings))

        assertEquals(listOf("laptop", "pq", "ssh", "token"), back.keys.identities.map { it.name })
        assertEquals(identities.take(4).map { it.publicKeyB64 }, back.keys.identities.map { it.publicKeyB64 })
        assertEquals(identities.take(4).map { it.privateKeyB64 }, back.keys.identities.map { it.privateKeyB64 })
        assertEquals(recipients, back.keys.recipients)
        assertEquals(notes, back.notes)
        assertEquals(settings, back.settings)
        assertFalse(back.newerFormat)
    }

    @Test
    fun keysBoundToThisDeviceStayBehindAndAreListed() {
        val identities = listOf(x25519("laptop"), deviceBound("phone"))
        assertEquals(listOf("phone"), FullBackup.notIncluded(identities).map { it.name })
        val back = roundTrip(FullBackup.contents(identities, emptyList(), emptyList(), emptyList(), BackupSettings()))
        assertEquals(listOf("laptop"), back.keys.identities.map { it.name })
    }

    @Test
    fun theFileIsABinaryPassphraseAgeFileWithAStandardIdentityFileInside() {
        val laptop = x25519("laptop")
        val sealed = FullBackup.seal(
            FullBackup.contents(listOf(laptop), emptyList(), emptyList(), listOf(note("n1")), settings), passphrase, workFactor,
        )
        assertTrue(String(sealed, 0, 22, Charsets.US_ASCII).startsWith("age-encryption.org/v1\n"))
        assertEquals(workFactor, FileEncryptor.scryptWorkFactorOf(sealed))
        // What `age -d` gives is the tar, and its identities.txt works with `age -i` as it is.
        val entries = TarArchive.extract(FileEncryptor.decryptWithPassphrase(sealed, passphrase)).associateBy { it.name }
        assertEquals("agepony.com/backup v1\n", entries.getValue("FORMAT").data.toString(Charsets.UTF_8))
        val secret = X25519Identity(b64d(laptop.privateKeyB64)).toBech32()
        assertTrue(entries.getValue("identities.txt").data.toString(Charsets.UTF_8).contains(secret))
        assertTrue(entries.containsKey("notes.json"))
        assertTrue(entries.containsKey("settings.json"))
    }

    @Test
    fun anArmoredCopyOpensToo() {
        val sealed = FullBackup.seal(FullBackup.contents(emptyList(), emptyList(), emptyList(), listOf(note("n1")), settings), passphrase, workFactor)
        val armored = Armor.encode(sealed).toByteArray(Charsets.UTF_8)
        assertEquals(listOf("n1"), FullBackup.read(FullBackup.open(armored, passphrase), TestKeyNames).notes.map { it.id })
    }

    @Test
    fun theFileNameCarriesTheDate() {
        assertEquals("AgePony-backup-2026-12-08.age", FullBackup.fileName(LocalDate.of(2026, 12, 8)))
    }

    // ---- Refusals ----

    @Test
    fun aWrongPassphraseIsRefused() {
        val sealed = FullBackup.seal(FullBackup.contents(emptyList(), emptyList(), emptyList(), emptyList(), settings), passphrase, workFactor)
        assertThrows(WrongPassphraseException::class.java) { FullBackup.open(sealed, "not it") }
    }

    @Test
    fun aKeyTransferOrAnyOtherPassphraseFileIsNotABackup() {
        val transfer = FileEncryptor.encrypt(
            KeyTransfer.pack(KeyPortability.buildBundle(listOf(x25519("a")), emptyList(), emptyList())),
            emptyList(), passphrase, armor = false, workFactor = workFactor,
        )
        val e = assertThrows(BackupFile.BackupException::class.java) { FullBackup.open(transfer, passphrase) }
        assertEquals(BackupFile.BackupException.Reason.KEY_TRANSFER, e.reason)
        val other = FileEncryptor.encrypt("just a file".toByteArray(), emptyList(), passphrase, armor = false, workFactor = workFactor)
        val e2 = assertThrows(BackupFile.BackupException::class.java) { FullBackup.open(other, passphrase) }
        assertEquals(BackupFile.BackupException.Reason.NOT_A_BACKUP, e2.reason)
    }

    @Test
    fun aKeyWhosePublicHalfWasSwappedIsDropped() {
        val good = x25519("good")
        val swapped = x25519("swapped").copy(publicKeyB64 = good.publicKeyB64)
        val back = roundTrip(FullBackup.contents(listOf(good, swapped), emptyList(), emptyList(), emptyList(), BackupSettings()))
        assertEquals(listOf("good"), back.keys.identities.map { it.name })
    }

    // ---- Forgiving reads ----

    @Test
    fun aRecordThisVersionCannotReadIsSkippedAndTheRestKept() {
        val good = note("n1")
        val notesJson = """{"notes":[{"id":"x","title":7},{"id":"","title":"blank id","bodyCiphertextB64":"${good.bodyCiphertextB64}","createdAt":1,"updatedAt":1},""" +
            """{"id":"plain","title":"not an age file","bodyCiphertextB64":"${b64e("hello".toByteArray())}","createdAt":1,"updatedAt":1},""" +
            """{"id":"n1","title":"${good.title}","bodyCiphertextB64":"${good.bodyCiphertextB64}","createdAt":7000,"updatedAt":8000,"colour":"red"},""" +
            """{"id":"N1","title":"same id again","bodyCiphertextB64":"${good.bodyCiphertextB64}","createdAt":1,"updatedAt":1}]}"""
        assertEquals(listOf(good), FullBackup.readNotes(notesJson))
        assertEquals(emptyList<StoredNote>(), FullBackup.readNotes(""))
        assertEquals(emptyList<StoredNote>(), FullBackup.readNotes("[]"))
        assertEquals(emptyList<StoredNote>(), FullBackup.readNotes("""{"notes":"none"}"""))
    }

    @Test
    fun settingsAreReadFieldByField() {
        val s = FullBackup.readSettings(
            """{"language":"fr","theme":"dark","clipboardClearSeconds":30,"autoLockSeconds":"soon","armor":true,
               "encryptToSelf":"yes","scryptWorkFactor":17,"proxy":{"type":"http","host":"proxy.example","port":8080,"password":"x"},
               "alsoEncryptTo":[{"type":"x25519","publicKeyB64":"AAAA"},{"type":"x25519"},"junk"],"somethingNew":{"a":1}}""",
        )
        assertEquals("fr", s.language)
        assertNull(s.autoLockSeconds)
        assertNull(s.encryptToSelf)
        assertEquals(true, s.armor)
        assertNull(s.hideFileName)
        assertEquals(17, s.scryptWorkFactor)
        assertEquals(BackupProxy("http", "proxy.example", 8080), s.proxy)
        assertEquals(listOf(BackupKeyRef("x25519", "AAAA")), s.alsoEncryptTo)
    }

    @Test
    fun aBackupWithNoSettingsThisAppKnowsChangesNothing() {
        assertTrue(FullBackup.readSettings("").isEmpty)
        assertTrue(FullBackup.readSettings("not json").isEmpty)
        assertTrue(FullBackup.readSettings("""{"theme":"dark","clipboardClearSeconds":30}""").isEmpty)
        assertFalse(FullBackup.readSettings("""{"armor":false}""").isEmpty)
    }

    @Test
    fun settingsLeaveOutWhatIsNotSetAndNeverCarryProxyCredentials() {
        assertEquals("{}", FullBackup.settingsJson(BackupSettings()))
        val text = FullBackup.settingsJson(settings)
        assertEquals(settings, FullBackup.readSettings(text))
        assertFalse(text.contains("username"))
        assertFalse(text.contains("password"))
        assertFalse(text.contains("lockMode"))
    }

    @Test
    fun aBackupWithoutAgeponyJsonFallsBackToTheIdentityFile() {
        val laptop = x25519("laptop")
        val built = FullBackup.contents(listOf(laptop), emptyList(), emptyList(), listOf(note("n1")), settings)
        val bare = BackupFile.Contents(KeyTransfer.Bundle(built.keys.identitiesTxt, emptyMap(), ""), built.notesJson, "")
        val back = roundTrip(bare)
        assertEquals(listOf(laptop.publicKeyB64), back.keys.identities.map { it.publicKeyB64 })
        assertEquals(listOf("laptop"), back.keys.identities.map { it.name })
        assertEquals(listOf("n1"), back.notes.map { it.id })
        assertTrue(back.settings.isEmpty)
    }

    @Test
    fun theWorkFactorIsOnlyRestoredFromABackupThisPlatformMade() {
        val built = FullBackup.contents(listOf(x25519("laptop")), emptyList(), emptyList(), emptyList(), settings)
        assertEquals("AgePony Android", FullBackup.writer(built.keys.metadataJson))
        assertEquals(16, FullBackup.read(built, TestKeyNames).settings.scryptWorkFactor)
        val fromIos = BackupFile.Contents(
            KeyTransfer.Bundle(built.keys.identitiesTxt, emptyMap(), built.keys.metadataJson.replace("AgePony Android", "AgePony iOS")),
            built.notesJson, built.settingsJson,
        )
        val read = FullBackup.read(fromIos, TestKeyNames)
        assertNull(read.settings.scryptWorkFactor)
        assertEquals(settings.copy(scryptWorkFactor = null), read.settings)
        assertEquals(listOf("laptop"), read.keys.identities.map { it.name })
        assertNull(FullBackup.writer(""))
        assertNull(FullBackup.writer("""{"app":7}"""))
    }

    // ---- Merge ----

    @Test
    fun notesAlreadyHeldAreSkippedById() {
        val held = listOf(note("n1", "mine"))
        val incoming = listOf(note("N1", "theirs"), note("n2"), note("n3"))
        assertEquals(listOf("n2", "n3"), FullBackup.newNotes(held, incoming).map { it.id })
        assertEquals(incoming.map { it.id }, FullBackup.newNotes(emptyList(), incoming).map { it.id })
        assertEquals(emptyList<StoredNote>(), FullBackup.newNotes(held, emptyList()))
    }

    @Test
    fun alsoEncryptToIsFoundAgainByKeyAndAddedToWhatWasChosen() {
        val alice = recipient("alice")
        val bob = recipient("bob")
        val carol = recipient("carol")
        val refs = listOf(FullBackup.keyRef(bob), FullBackup.keyRef(alice), BackupKeyRef("x25519", "gone"))
        assertEquals("x25519", FullBackup.keyRef(alice).type)
        assertEquals(listOf("r-carol", "r-alice", "r-bob"), FullBackup.mergedAlsoEncryptTo(listOf("r-carol"), listOf(alice, bob, carol), refs))
        assertEquals(listOf("r-alice"), FullBackup.mergedAlsoEncryptTo(listOf("r-alice"), listOf(alice, bob), listOf(FullBackup.keyRef(alice))))
        assertEquals(listOf("r-carol"), FullBackup.mergedAlsoEncryptTo(listOf("r-carol"), listOf(alice), emptyList()))
    }
}
