package com.agepony.core.archive

import com.agepony.core.Age
import com.agepony.core.recipients.ScryptIdentity
import com.agepony.core.recipients.ScryptRecipient
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.security.MessageDigest

/** The passphrase file name wrapper (5.2.0, AgePonyiOS #4). Mirrors iOS NamedBundleTests. */
class NamedBundleTest {

    private fun pattern(n: Int) = ByteArray(n) { (it * 31 + 7).toByte() }

    private fun sha256Hex(b: ByteArray) =
        MessageDigest.getInstance("SHA-256").digest(b).joinToString("") { "%02x".format(it.toInt() and 0xff) }

    /** Push [plaintext] through the unwrapping sink in [chunk]-sized writes. */
    private fun unwrap(plaintext: ByteArray, chunk: Int = 4096): Pair<ByteArray, String?> {
        val out = ByteArrayOutputStream()
        val sink = NamedBundle.UnwrappingSink(out)
        var i = 0
        while (i < plaintext.size) {
            val end = minOf(i + chunk, plaintext.size)
            sink.write(plaintext, i, end - i)
            i = end
        }
        sink.finish()
        val name = sink.result()
        return out.toByteArray() to name
    }

    @Test
    fun layout() {
        val bundle = NamedBundle.build("notes.txt", "hi".toByteArray())
        val entries = TarArchive.extract(bundle)
        assertEquals(listOf(".agepony-name", "notes.txt"), entries.map { it.name })
        assertArrayEquals("agepony-name/1\nname=notes.txt\n".toByteArray(), entries[0].data)
        assertArrayEquals("hi".toByteArray(), entries[1].data)
    }

    /** SHA-256 of the whole bundle, computed independently in Python from the USTAR layout both apps write. */
    @Test
    fun layoutVector() {
        val bundle = NamedBundle.build("notes.txt", "hi".toByteArray())
        assertEquals(3072, bundle.size)
        assertEquals("f2c0e81e9c83437e5f0a6126434c6455e14a14727c2f52decfc423f036029e67", sha256Hex(bundle))
    }

    @Test
    fun peekNameFromPrefix() {
        val bundle = NamedBundle.build("a b.bin", pattern(10_000))
        assertEquals("a b.bin", NamedBundle.peekName(bundle.copyOf(NamedBundle.PEEK_BYTES)))
        assertEquals("a b.bin", NamedBundle.peekName(bundle))
        // Too short to hold the manifest, or not a named bundle at all.
        assertNull(NamedBundle.peekName(bundle.copyOf(TarArchive.BLOCK_SIZE)))
        assertNull(NamedBundle.peekName(pattern(3_000)))
        assertNull(NamedBundle.peekName(ByteArray(2048)))
        assertNull(NamedBundle.peekName(TarArchive.create(listOf(TarArchive.Entry("one.txt", "1".toByteArray())))))
    }

    @Test
    fun parseRoundTrip() {
        val payload = pattern(10_000)
        val parsed = NamedBundle.parse(NamedBundle.build("a b.bin", payload))
        assertEquals(NamedBundle.Parsed("a b.bin", payload), parsed)
    }

    @Test
    fun parseIgnoresOtherData() {
        assertNull(NamedBundle.parse(pattern(3_000)))
        assertNull(NamedBundle.parse(TarArchive.create(listOf(TarArchive.Entry("one.txt", "1".toByteArray())))))
    }

    @Test
    fun sourceMatchesBuildAndSize() {
        val payload = pattern(70_001)
        val built = NamedBundle.build("x.dat", payload)
        val streamed = NamedBundle.source("x.dat", payload.size.toLong(), ByteArrayInputStream(payload)).readBytes()
        assertArrayEquals(built, streamed)
        assertEquals(built.size.toLong(), NamedBundle.sizeOf("x.dat", payload.size.toLong()))
    }

    @Test
    fun longNameKeptInManifestAndCutInTar() {
        val long = "n".repeat(180) + ".pdf"
        val bundle = NamedBundle.build(long, byteArrayOf(1))
        val entries = TarArchive.extract(bundle)
        assertTrue(entries[1].name.toByteArray(Charsets.UTF_8).size <= 100)
        assertTrue(entries[1].name.endsWith(".pdf"))
        assertEquals(long, NamedBundle.parse(bundle)?.name)
    }

    @Test
    fun sinkUnwrapsAtEveryChunkSize() {
        val payload = pattern(5_000)
        val bundle = NamedBundle.build("song.flac", payload)
        for (chunk in listOf(1, 7, 511, 512, 513, 4096, 100_000)) {
            val (out, name) = unwrap(bundle, chunk)
            assertArrayEquals(payload, out, "chunk $chunk")
            assertEquals("song.flac", name, "chunk $chunk")
        }
    }

    @Test
    fun sinkPassesThroughPlainDataAndOtherArchives() {
        val plain = pattern(3_000)
        assertArrayEquals(plain, unwrap(plain).first)
        assertNull(unwrap(plain).second)

        val tiny = "short".toByteArray()
        assertArrayEquals(tiny, unwrap(tiny).first)

        val tar = TarArchive.create(listOf(TarArchive.Entry("one.txt", "1".toByteArray())))
        val (out, name) = unwrap(tar)
        assertArrayEquals(tar, out)
        assertNull(name)

        val signed = SignedBundle.buildV2("s.txt", "s".toByteArray(), "sig")
        assertArrayEquals(signed, unwrap(signed).first)
    }

    /** A plaintext that opens with a zero block (an ISO image, say) is not a bundle. */
    @Test
    fun sinkPassesThroughLeadingZeroBlock() {
        val data = ByteArray(2_048) + pattern(1_000)
        for (chunk in listOf(1, 512, 4096)) {
            val (out, name) = unwrap(data, chunk)
            assertArrayEquals(data, out, "chunk $chunk")
            assertNull(name)
        }
    }

    @Test
    fun sinkReportsDamage() {
        val bundle = NamedBundle.build("a.txt", pattern(2_000))
        assertThrows<NamedBundle.BundleException.Damaged> { unwrap(bundle.copyOf(1_200)) }

        val extra = TarArchive.create(
            listOf(
                TarArchive.Entry(".agepony-name", "agepony-name/1\nname=a\n".toByteArray()),
                TarArchive.Entry("a", byteArrayOf(1)),
                TarArchive.Entry("b", byteArrayOf(2)),
            )
        )
        assertThrows<NamedBundle.BundleException> { unwrap(extra) }
        assertThrows<NamedBundle.BundleException> { NamedBundle.parse(extra) }

        val future = TarArchive.create(
            listOf(
                TarArchive.Entry(".agepony-name", "agepony-name/2\nname=a\n".toByteArray()),
                TarArchive.Entry("a", byteArrayOf(1)),
            )
        )
        val e = assertThrows<NamedBundle.BundleException.UnsupportedVersion> { unwrap(future) }
        assertEquals("agepony-name/2", e.versionLine)

        val noPayload = TarArchive.create(
            listOf(TarArchive.Entry(".agepony-name", "agepony-name/1\nname=a\n".toByteArray()))
        )
        assertThrows<NamedBundle.BundleException.MissingPayload> { unwrap(noPayload) }
        assertThrows<NamedBundle.BundleException.MissingPayload> { NamedBundle.parse(noPayload) }
    }

    @Test
    fun staysOutPassesBundleThrough() {
        val bundle = NamedBundle.build("a.txt", "a".toByteArray())
        val out = ByteArrayOutputStream()
        val sink = NamedBundle.UnwrappingSink(out)
        sink.staysOut = { true }
        sink.write(bundle)
        sink.finish()
        assertNull(sink.result())
        assertArrayEquals(bundle, out.toByteArray())
    }

    /**
     * A signed bundle whose payload happens to be a named bundle: the chained sinks must hand
     * back the payload as signed, wrapper and all.
     */
    @Test
    fun signedBundlePayloadIsNotUnwrapped() {
        val inner = NamedBundle.build("a.txt", "a".toByteArray())
        val signed = SignedBundle.buildV2("inner.tar", inner, "sig")
        val out = ByteArrayOutputStream()
        val named = NamedBundle.UnwrappingSink(out)
        val signedSink = SignedBundle.UnwrappingSink(named)
        named.staysOut = { signedSink.isUnwrapping }
        signedSink.write(signed)
        signedSink.finish()
        named.finish()
        assertNotNull(signedSink.result())
        assertNull(named.result())
        assertArrayEquals(inner, out.toByteArray())
    }

    /** The chain on an unsigned named bundle: the signed sink passes it on and the named sink unwraps it. */
    @Test
    fun chainedSinksUnwrapAnUnsignedNamedBundle() {
        val payload = pattern(9_000)
        val bundle = NamedBundle.build("report.pdf", payload)
        val out = ByteArrayOutputStream()
        val named = NamedBundle.UnwrappingSink(out)
        val signedSink = SignedBundle.UnwrappingSink(named)
        named.staysOut = { signedSink.isUnwrapping }
        signedSink.write(bundle)
        signedSink.finish()
        named.finish()
        assertNull(signedSink.result())
        assertEquals("report.pdf", named.result())
        assertArrayEquals(payload, out.toByteArray())
    }

    @Test
    fun passphraseFileRoundTrip() {
        val payload = pattern(40_000)
        val bundle = NamedBundle.build("diary.md", payload)
        val file = Age.encrypt(bundle, listOf(ScryptRecipient("pw", 10)))
        val plain = Age.decrypt(file, listOf(ScryptIdentity("pw")))
        val (out, name) = unwrap(plain)
        assertArrayEquals(payload, out)
        assertEquals("diary.md", name)
    }

    @Test
    fun passphraseFileStreamingRoundTrip() {
        val payload = pattern(150_000)
        val src = NamedBundle.source("clip.mp4", payload.size.toLong(), ByteArrayInputStream(payload))
        val file = ByteArrayOutputStream()
        Age.encryptStream(src, listOf(ScryptRecipient("pw", 10)), file)
        val out = ByteArrayOutputStream()
        val sink = NamedBundle.UnwrappingSink(out)
        Age.decryptStream(ByteArrayInputStream(file.toByteArray()), listOf(ScryptIdentity("pw")), sink)
        sink.finish()
        assertEquals("clip.mp4", sink.result())
        assertArrayEquals(payload, out.toByteArray())
    }

    // --- safeFileName ---

    @Test
    fun safeFileNameKeepsAnOrdinaryName() {
        assertEquals("report.pdf", SignedBundle.safeFileName("report.pdf"))
        assertEquals("a b, c.tar.gz", SignedBundle.safeFileName("a b, c.tar.gz"))
    }

    @Test
    fun safeFileNameStripsPathTraversal() {
        assertEquals("passwd", SignedBundle.safeFileName("../../etc/passwd"))
        assertEquals("passwd", SignedBundle.safeFileName("/etc/passwd"))
        assertEquals("report.pdf", SignedBundle.safeFileName("a/b/c/report.pdf"))
    }

    @Test
    fun safeFileNameRefusesNamesThatAreOnlyTraversal() {
        for (name in listOf("..", ".", "../..", "/", "", "   ", "a/..")) {
            assertEquals("file", SignedBundle.safeFileName(name), "for '$name'")
        }
        assertEquals("payload.bin", SignedBundle.safeFileName("..", fallback = "payload.bin"))
    }

    @Test
    fun safeFileNameCapsLengthAndCleans() {
        assertEquals(200, SignedBundle.safeFileName("x".repeat(3000)).length)
        assertEquals("report.pdf", SignedBundle.safeFileName("  report.pdf  "))
        assertEquals("report.pdf", SignedBundle.safeFileName("re\u0000port.pdf"))
    }
}
