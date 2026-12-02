package com.agepony.core.archive

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test
import java.io.ByteArrayOutputStream
import kotlin.random.Random

/**
 * Plaintext that opens with a zero block is an ordinary file, not a damaged bundle (5.2.0).
 * Before the fix, the decrypt sinks read the first all-zero 512 bytes as a tar end marker,
 * took the file for a bundle and failed it as damaged, so disk images (32 KiB of zeros up
 * front) and similar files could not be decrypted.
 */
class LeadingZeroBlockTest {

    private fun plaintext(zeros: Int, tail: Int): ByteArray =
        ByteArray(zeros) + Random(7).nextBytes(tail)

    /** Writes in uneven chunks, as the decrypt stream does, so block edges fall mid-write. */
    private fun feed(sink: java.io.OutputStream, data: ByteArray) {
        var off = 0
        var step = 1
        while (off < data.size) {
            val n = minOf(step, data.size - off)
            sink.write(data, off, n)
            off += n
            step = step * 3 % 4093 + 1
        }
    }

    @Test
    fun signedBundleSinkPassesThroughOneZeroBlock() {
        val data = plaintext(512, 2000)
        val out = ByteArrayOutputStream()
        val sink = SignedBundle.UnwrappingSink(out)
        feed(sink, data)
        sink.finish()
        assertNull(sink.result())
        assertArrayEquals(data, out.toByteArray())
    }

    @Test
    fun signedBundleSinkPassesThroughAnIsoStyleHeader() {
        val data = plaintext(32 * 1024, 70_000)
        val out = ByteArrayOutputStream()
        val sink = SignedBundle.UnwrappingSink(out)
        feed(sink, data)
        sink.finish()
        assertNull(sink.result())
        assertArrayEquals(data, out.toByteArray())
    }

    @Test
    fun signedBundleSinkPassesThroughAllZeros() {
        val data = ByteArray(4096)
        val out = ByteArrayOutputStream()
        val sink = SignedBundle.UnwrappingSink(out)
        feed(sink, data)
        sink.finish()
        assertNull(sink.result())
        assertArrayEquals(data, out.toByteArray())
    }

    @Test
    fun chainedSinksPassThroughAZeroBlock() {
        val data = plaintext(1024, 5000)
        val out = ByteArrayOutputStream()
        val named = NamedBundle.UnwrappingSink(out)
        val signed = SignedBundle.UnwrappingSink(named)
        named.staysOut = { signed.isUnwrapping }
        feed(signed, data)
        signed.finish()
        named.finish()
        assertNull(signed.result())
        assertNull(named.result())
        assertArrayEquals(data, out.toByteArray())
    }

    @Test
    fun inMemoryParseIgnoresAZeroBlock() {
        assertNull(SignedBundle.parse(plaintext(512, 100)))
    }
}
