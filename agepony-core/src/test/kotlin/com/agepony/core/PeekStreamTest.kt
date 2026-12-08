package com.agepony.core

import com.agepony.core.naming.NameStanza
import com.agepony.core.recipients.AgeIdentity
import com.agepony.core.recipients.HardwareIdentity
import com.agepony.core.recipients.ScryptIdentity
import com.agepony.core.recipients.ScryptRecipient
import com.agepony.core.recipients.X25519Identity
import com.agepony.core.recipients.X25519Recipient
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream

/** Age.peekStream (5.2.0): header extras and the first chunk, read before the save picker. */
class PeekStreamTest {

    private fun pattern(n: Int) = ByteArray(n) { (it * 31 + 7).toByte() }

    private fun encrypt(plaintext: ByteArray, to: List<com.agepony.core.recipients.AgeRecipient>, name: String? = null): ByteArray {
        val out = ByteArrayOutputStream()
        Age.encryptStream(ByteArrayInputStream(plaintext), to, out, name)
        return out.toByteArray()
    }

    private fun peek(ct: ByteArray, ids: List<AgeIdentity>, n: Int = 4096) =
        Age.peekStream(ByteArrayInputStream(ct), ids, n)

    @Test
    fun prefixMatchesPlaintextAcrossChunkBoundaries() {
        val id = X25519Identity.generate()
        val chunk = AgePayload.CHUNK_SIZE
        for (size in listOf(0, 1, 1000, chunk - 1, chunk, chunk + 1, 3 * chunk + 5)) {
            val plaintext = pattern(size)
            val ct = encrypt(plaintext, listOf(X25519Recipient(id.publicKey)))
            val p = requireNotNull(peek(ct, listOf(id)))
            assertArrayEquals(plaintext.copyOf(minOf(size, 4096)), p.prefix, "size $size")
            assertEquals(NameStanza.Opening.Absent, p.extras.name)
            val whole = requireNotNull(peek(ct, listOf(id), chunk))
            assertArrayEquals(plaintext.copyOf(minOf(size, chunk)), whole.prefix, "size $size, whole chunk")
        }
    }

    @Test
    fun readsTheNameStanza() {
        val id = X25519Identity.generate()
        val ct = encrypt(pattern(70_000), listOf(X25519Recipient(id.publicKey)), "tax-return-2025.pdf")
        assertEquals(NameStanza.Opening.Opened("tax-return-2025.pdf"), peek(ct, listOf(id))!!.extras.name)
    }

    @Test
    fun nullWhenNothingOpensIt() {
        val ct = encrypt(pattern(10), listOf(X25519Recipient(X25519Identity.generate().publicKey)))
        assertNull(peek(ct, listOf(X25519Identity.generate())))
        assertNull(peek(ct, emptyList()))
        val pass = encrypt(pattern(10), listOf(ScryptRecipient("right", workFactor = 10)))
        assertNull(peek(pass, listOf(ScryptIdentity("wrong"))))
        assertArrayEquals(pattern(10), peek(pass, listOf(ScryptIdentity("right")))!!.prefix)
    }

    @Test
    fun neverAsksHardware() {
        val id = X25519Identity.generate()
        val ct = encrypt(pattern(10), listOf(X25519Recipient(id.publicKey)))
        var asked = false
        val hardware = object : HardwareIdentity {
            override fun matches(stanza: Stanza) = true
            override fun unwrap(stanza: Stanza): ByteArray? { asked = true; return id.unwrap(stanza) }
        }
        assertNull(peek(ct, listOf(hardware)))
        assertFalse(asked)
    }

    /** A key in the phone's own hardware with no per-use unlock costs nothing to use (5.3.0). */
    @Test
    fun usesHardwareThatOpensSilently() {
        val id = X25519Identity.generate()
        val ct = encrypt(pattern(10), listOf(X25519Recipient(id.publicKey)))
        var asked = false
        val hardware = object : HardwareIdentity {
            override val opensSilently: Boolean get() = true
            override fun matches(stanza: Stanza) = true
            override fun unwrap(stanza: Stanza): ByteArray? { asked = true; return id.unwrap(stanza) }
        }
        assertArrayEquals(pattern(10), requireNotNull(peek(ct, listOf(hardware))).prefix)
        assertTrue(asked)
    }

    @Test
    fun aTamperedFirstChunkFails() {
        val id = X25519Identity.generate()
        val ct = encrypt(pattern(1000), listOf(X25519Recipient(id.publicKey)))
        ct[ct.size - 20] = (ct[ct.size - 20].toInt() xor 1).toByte()
        assertThrows<Exception> { peek(ct, listOf(id)) }
    }
}
