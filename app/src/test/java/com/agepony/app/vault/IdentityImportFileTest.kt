package com.agepony.app.vault

import com.agepony.core.Age
import com.agepony.core.Armor
import com.agepony.core.recipients.HybridIdentity
import com.agepony.core.recipients.ScryptRecipient
import com.agepony.core.recipients.X25519Identity
import com.agepony.core.recipients.X25519Recipient
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 5.3.0 item 5 (#18): importing an identity from a file, including one wrapped with a
 * passphrase the way `age -p -o key.age key.txt` does it.
 */
class IdentityImportFileTest {

    private fun keyFile(vararg secrets: String): String =
        "# created: 2026-12-08T10:00:00Z\n# public key: age1example\n" + secrets.joinToString("\n") + "\n"

    private fun sealed(text: String, passphrase: String = "correct horse"): ByteArray =
        Age.encrypt(text.toByteArray(), listOf(ScryptRecipient(passphrase, 10)))

    @Test
    fun aBinaryPassphraseFileOpensAndGivesItsKey() {
        val id = X25519Identity.generate()
        val file = sealed(keyFile(id.toBech32()))
        assertEquals(IdentityImport.FileKind.PASSPHRASE_FILE, IdentityImport.fileKind(file))
        val found = IdentityImport.allFrom(IdentityImport.openPassphraseFile(file, "correct horse"), "Laptop", null, TestKeyNames)
        assertEquals(1, found.size)
        assertEquals(StoredIdentityType.X25519, found[0].type)
        assertEquals("Laptop", found[0].name)
        assertEquals(b64e(id.publicKey), found[0].publicKeyB64)
    }

    @Test
    fun anArmoredPassphraseFileOpensTheSame() {
        val id = HybridIdentity.generate()
        val armored = Armor.encode(sealed(keyFile(id.toBech32()))).toByteArray()
        assertEquals(IdentityImport.FileKind.PASSPHRASE_FILE, IdentityImport.fileKind(armored))
        val found = IdentityImport.allFrom(IdentityImport.openPassphraseFile(armored, "correct horse"), "", null, TestKeyNames)
        assertEquals(1, found.size)
        assertEquals(StoredIdentityType.MLKEM768X25519, found[0].type)
        assertEquals("unnamed MLKEM768X25519", found[0].name)
    }

    @Test
    fun everyKeyInTheFileIsOffered() {
        val a = X25519Identity.generate()
        val b = HybridIdentity.generate()
        val text = IdentityImport.openPassphraseFile(sealed(keyFile(a.toBech32(), b.toBech32())), "correct horse")
        val named = IdentityImport.allFrom(text, "Work", null, TestKeyNames)
        assertEquals(listOf("Work 1", "Work 2"), named.map { it.name })
        assertEquals(listOf(StoredIdentityType.X25519, StoredIdentityType.MLKEM768X25519), named.map { it.type })
        val unnamed = IdentityImport.allFrom(text, "  ", null, TestKeyNames)
        assertEquals(listOf("unnamed X25519", "unnamed MLKEM768X25519"), unnamed.map { it.name })
    }

    @Test
    fun commentsAndBlankLinesAreNotKeys() {
        val id = X25519Identity.generate()
        val text = "\n# AGE-SECRET-KEY-1 is how a key starts\n\n  ${id.toBech32().lowercase()}  \n"
        assertEquals(listOf(id.toBech32().lowercase()), IdentityImport.ageSecretKeyLines(text))
        assertTrue(IdentityImport.ageSecretKeyLines("# nothing here\nssh-ed25519 AAAA").isEmpty())
    }

    @Test
    fun aWrongPassphraseSaysSo() {
        val file = sealed(keyFile(X25519Identity.generate().toBech32()))
        assertThrows(WrongPassphraseException::class.java) { IdentityImport.openPassphraseFile(file, "wrong") }
    }

    @Test
    fun aWorkFactorTheDeviceCannotHoldIsRefusedBeforeThePassphraseIsTried() {
        // The header's work factor rewritten from 10 to 40, which no device can hold. The
        // guard reads it and stops; scrypt never runs, so the broken MAC is never reached.
        val file = sealed("x")
        val text = String(file, Charsets.ISO_8859_1)
        val at = text.indexOf(" 10\n")
        assertTrue(at > 0)
        val heavy = (text.substring(0, at) + " 40\n" + text.substring(at + 4)).toByteArray(Charsets.ISO_8859_1)
        assertEquals(IdentityImport.FileKind.PASSPHRASE_FILE, IdentityImport.fileKind(heavy))
        assertThrows(ScryptMemoryException::class.java) { IdentityImport.openPassphraseFile(heavy, "correct horse") }
    }

    @Test
    fun otherFilesAreToldApart() {
        val x = X25519Identity.generate()
        val toAKey = Age.encrypt("x".toByteArray(), listOf(X25519Recipient(x.publicKey)))
        assertEquals(IdentityImport.FileKind.KEY_ENCRYPTED_FILE, IdentityImport.fileKind(toAKey))
        assertEquals(IdentityImport.FileKind.TEXT, IdentityImport.fileKind(keyFile(x.toBech32()).toByteArray()))
        assertEquals(IdentityImport.FileKind.TEXT, IdentityImport.fileKind(ByteArray(0)))
        assertEquals(IdentityImport.FileKind.TEXT, IdentityImport.fileKind(ByteArray(300) { it.toByte() }))
    }

    @Test
    fun aFileTooLargeToBeAKeyFileIsRefused() {
        val ok = ByteArray(IdentityImport.MAX_FILE_BYTES) { 0x41 }
        assertEquals(ok.size, IdentityImport.readFile(ok.inputStream()).size)
        val e = assertThrows(IdentityImportException::class.java) {
            IdentityImport.readFile(ByteArray(IdentityImport.MAX_FILE_BYTES + 1).inputStream())
        }
        assertEquals(IdentityImportException.Kind.FILE_TOO_LARGE, e.kind)
    }

    @Test
    fun aFileThatIsNotAKeyFailsAsTheImportAlwaysHas() {
        val e = assertThrows(IdentityImportException::class.java) {
            IdentityImport.allFrom("just some notes", "", null, TestKeyNames)
        }
        assertEquals(IdentityImportException.Kind.MALFORMED, e.kind)
    }
}
