package com.agepony.core.signing

import com.agepony.core.ssh.OpenSSHPrivateKey
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.util.Base64

/**
 * `ssh-mldsa44-ed25519` keys (5.4.0 RC3, #23) against files from `ssh-keygen` 10.6p2
 * (`src/test/resources/sshmldsa`): two keys (one under the passphrase `agepony-test`) and
 * SSHSIG signatures of `msg.txt` in the `agepony` namespace and of `msg-file.txt` in `file`.
 */
class MlDsa44Ed25519Test {
    private fun bytes(name: String): ByteArray =
        checkNotNull(javaClass.getResourceAsStream("/sshmldsa/$name")) { "missing fixture $name" }.use { it.readBytes() }

    private fun text(name: String): String = String(bytes(name), Charsets.UTF_8)

    private fun publicKey(name: String): ByteArray {
        val wire = Base64.getDecoder().decode(text(name).trim().split(" ")[1])
        val buf = SSHSig.reader(wire)
        assertEquals(MlDsa44Ed25519.KEY_TYPE, String(SSHSig.readString(buf, "type"), Charsets.US_ASCII))
        return SSHSig.readString(buf, "key")
    }

    @Test
    fun readsSshKeygensKeyAndItsSeedsGiveThePublicKey() {
        val key = OpenSSHPrivateKey.parse(text("id_mldsa44_ed25519")) as OpenSSHPrivateKey.MlDsa44Ed25519
        assertEquals("agepony-test", key.comment)
        assertEquals(MlDsa44Ed25519.PUBLIC_KEY_BYTES, key.publicKey.size)
        assertArrayEquals(publicKey("id_mldsa44_ed25519.pub"), key.publicKey)
        assertArrayEquals(key.publicKey, MlDsa44Ed25519.publicKey(key.privateKey))
    }

    @Test
    fun readsAPassphraseKey() {
        val key = OpenSSHPrivateKey.parse(text("id_mldsa44_ed25519_pw"), "agepony-test") as OpenSSHPrivateKey.MlDsa44Ed25519
        assertArrayEquals(publicKey("id_mldsa44_ed25519_pw.pub"), key.publicKey)
        assertThrows(Exception::class.java) { OpenSSHPrivateKey.parse(text("id_mldsa44_ed25519_pw"), "wrong") }
    }

    @Test
    fun verifiesSshKeygensSignatures() {
        val agepony = SSHSigVerifier.verify(bytes("msg.txt.sig"), bytes("msg.txt"), SSHSig.NAMESPACE_AGEPONY)
        assertTrue(agepony.valid, agepony.reason)
        assertEquals(MlDsa44Ed25519.KEY_TYPE, agepony.keyType)
        assertArrayEquals(MlDsa44Ed25519.publicWire(publicKey("id_mldsa44_ed25519.pub")), agepony.signerPublicWire)
        val file = SSHSigVerifier.verify(bytes("msg-file.txt.sig"), bytes("msg-file.txt"), "file")
        assertTrue(file.valid, file.reason)
        // The wrong message, and the right one under the wrong namespace.
        assertFalse(SSHSigVerifier.verify(bytes("msg.txt.sig"), "other".toByteArray(), SSHSig.NAMESPACE_AGEPONY).valid)
        assertFalse(SSHSigVerifier.verify(bytes("msg-file.txt.sig"), bytes("msg-file.txt"), SSHSig.NAMESPACE_AGEPONY).valid)
    }

    @Test
    fun signsWhatTheVerifierAccepts() {
        val key = OpenSSHPrivateKey.parse(text("id_mldsa44_ed25519"))
        val message = "signed here".toByteArray()
        val armored = SSHSigner.sign(key, message)
        assertTrue(SSHSigVerifier.verify(armored.toByteArray(), message).valid)
        assertFalse(SSHSigVerifier.verify(armored.toByteArray(), "signed there".toByteArray()).valid)
    }

    @Test
    fun bothHalvesHaveToBeGood() {
        val seeds = MlDsa44Ed25519.generate()
        val pub = MlDsa44Ed25519.publicKey(seeds)
        val message = "both".toByteArray()
        val sig = MlDsa44Ed25519.sign(seeds, message)
        assertEquals(MlDsa44Ed25519.SIGNATURE_BYTES, sig.size)
        assertTrue(MlDsa44Ed25519.verify(pub, message, sig))
        for (at in listOf(10, 2420 + 10)) {
            val bad = sig.copyOf().also { it[at] = (it[at].toInt() xor 1).toByte() }
            assertFalse(MlDsa44Ed25519.verify(pub, message, bad), "flipped byte $at")
        }
        // Another key's Ed25519 half under this key's ML-DSA half.
        val other = MlDsa44Ed25519.publicKey(MlDsa44Ed25519.generate())
        val mixed = pub.copyOfRange(0, 1312) + other.copyOfRange(1312, 1344)
        assertFalse(MlDsa44Ed25519.verify(mixed, message, sig))
    }

    @Test
    fun aKeyAgePonyWritesReadsBackWithAndWithoutAPassphrase() {
        val seeds = MlDsa44Ed25519.generate()
        val pub = MlDsa44Ed25519.publicKey(seeds)
        for (passphrase in listOf<String?>(null, "correct horse")) {
            val pem = com.agepony.core.ssh.OpenSSHKeyWriter.mlDsa44Ed25519(pub, seeds, "made here", passphrase, rounds = 4)
            if (passphrase != null) {
                assertTrue(pem.lines().drop(1).first().isNotEmpty())
                assertThrows(Exception::class.java) { OpenSSHPrivateKey.parse(pem) }
            }
            val back = OpenSSHPrivateKey.parse(pem, passphrase) as OpenSSHPrivateKey.MlDsa44Ed25519
            assertArrayEquals(pub, back.publicKey)
            assertArrayEquals(seeds, back.privateKey)
            assertEquals("made here", back.comment)
        }
        val line = com.agepony.core.ssh.OpenSSHKeyWriter.mlDsa44Ed25519PublicLine(pub, "made here")
        assertTrue(line.startsWith("ssh-mldsa44-ed25519 AAAAE3NzaC1tbGRzYTQ0LWVkMjU1MTk"))
        assertTrue(line.endsWith(" made here"))
    }

    @Test
    fun sshKeygensKeyWrittenAgainKeepsItsPublicLine() {
        val key = OpenSSHPrivateKey.parse(text("id_mldsa44_ed25519")) as OpenSSHPrivateKey.MlDsa44Ed25519
        assertEquals(
            text("id_mldsa44_ed25519.pub").trim(),
            com.agepony.core.ssh.OpenSSHKeyWriter.mlDsa44Ed25519PublicLine(key.publicKey, key.comment),
        )
    }

    // 5.4.1 (#23): the key type in an allowed_signers file and in a pasted public key line.

    @Test
    fun anAllowedSignersLineWithTheKeyParsesAndAcceptsSshKeygensSignatures() {
        val pub = text("id_mldsa44_ed25519.pub").trim().split(" ")
        val file = "# from a computer\n" +
            "alice@example.com namespaces=\"agepony,file\" ${pub[0]} ${pub[1]} agepony-test\n" +
            "bob@example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILr/NVvNaGxfkVp8Ni/Z3ubM8/k89JoVOg8oMJeid1tU\n"
        val entries = com.agepony.core.ssh.AllowedSigners.parse(file)
        assertEquals(2, entries.size)
        val entry = entries[0]
        assertEquals(MlDsa44Ed25519.KEY_TYPE, entry.keyType)
        assertEquals("namespaces=\"agepony,file\"", entry.options)
        assertEquals("agepony-test", entry.comment)
        val wire = MlDsa44Ed25519.publicWire(publicKey("id_mldsa44_ed25519.pub"))
        assertArrayEquals(wire, entry.publicKeyWire)
        assertTrue(entry.matches("alice@example.com", wire))

        val agepony = SSHSigVerifier.verify(bytes("msg.txt.sig"), bytes("msg.txt"), SSHSig.NAMESPACE_AGEPONY)
        assertTrue(entry.accepts(agepony))
        val inFile = SSHSigVerifier.verify(bytes("msg-file.txt.sig"), bytes("msg-file.txt"), "file")
        assertTrue(entry.accepts(inFile))
        // Outside the entry's namespaces the same good signature is not accepted.
        val narrow = com.agepony.core.ssh.AllowedSigners.parseLine(
            "alice@example.com namespaces=\"agepony\" ${pub[0]} ${pub[1]}"
        )!!
        assertFalse(narrow.accepts(inFile))

        // Written back out, it reads in the same.
        val again = com.agepony.core.ssh.AllowedSigners.parse(com.agepony.core.ssh.AllowedSigners.serialize(entries))
        assertEquals(entries, again)
    }

    @Test
    fun aPastedPublicLineMakesASigner() {
        val line = text("id_mldsa44_ed25519.pub").trim()
        val signer = com.agepony.core.ssh.AllowedSigners.makeSigner(listOf("alice"), line)
        assertTrue(signer != null)
        assertEquals(MlDsa44Ed25519.KEY_TYPE, signer!!.keyType)
        assertArrayEquals(MlDsa44Ed25519.publicWire(publicKey("id_mldsa44_ed25519.pub")), signer.publicKeyWire)
    }
}
