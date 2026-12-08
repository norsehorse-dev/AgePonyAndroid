package com.agepony.app.batch

import com.agepony.core.archive.TarArchive
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream

/** Extract an archive into a folder as it decrypts (5.3.0): path rules, wrapper detection, the pipe. */
class FolderUnpackTest {

    /** Records what the sink asked for, in order. */
    private class Recorder(private val failOn: String? = null) : FolderUnpack.Target {
        val dirs = ArrayList<String>()
        val files = LinkedHashMap<String, ByteArray>()

        override fun directory(dirs: List<String>) {
            this.dirs.add(dirs.joinToString("/"))
        }

        override fun file(dirs: List<String>, name: String, data: InputStream) {
            val path = (dirs + name).joinToString("/")
            if (path == failOn) throw IOException("no space left")
            files[path] = data.readBytes()
        }
    }

    private val fixtures = File("../agepony-core/src/test/resources/fixtures/tar")

    private fun feed(sink: FolderUnpack.Sink, archive: ByteArray, chunk: Int = 1000) {
        var off = 0
        while (off < archive.size) {
            val n = minOf(chunk, archive.size - off)
            sink.write(archive, off, n)
            off += n
        }
    }

    private fun tree(): ByteArray {
        val entries = listOf(
            TarArchive.StreamEntry.directory("Top"),
            TarArchive.StreamEntry("Top/a.txt", 5L) { ByteArrayInputStream("alpha".toByteArray()) },
            TarArchive.StreamEntry.directory("Top/empty"),
            TarArchive.StreamEntry.directory("Top/sub"),
            TarArchive.StreamEntry("Top/sub/" + "n".repeat(150) + ".bin", 3L) { ByteArrayInputStream(byteArrayOf(1, 2, 3)) },
        )
        return TarArchive.source(entries).use { it.readBytes() }
    }

    // ---- path rules ----

    @Test
    fun ordinaryPathsBecomeFolderNames() {
        assertEquals(listOf("a", "b", "c.txt"), FolderUnpack.components("a/b/c.txt"))
        assertEquals(listOf("top"), FolderUnpack.components("top/"))
        assertEquals(listOf("a", "b"), FolderUnpack.components("./a//b/."))
        assertEquals(listOf("名前.txt"), FolderUnpack.components("名前.txt"))
        assertEquals(listOf("..a", "b.."), FolderUnpack.components("..a/b.."))
    }

    @Test
    fun pathsThatLeaveTheFolderAreRefused() {
        for (path in listOf("../x", "a/../../x", "a/..", "/etc/passwd", "\\\\server\\share", "", "/", "./", "a\u0000b")) {
            try {
                FolderUnpack.components(path)
                fail("expected a refusal for '$path'")
            } catch (e: FolderUnpack.Refused) {
                assertEquals(path, e.path)
            }
        }
    }

    // ---- the pipe ----

    @Test
    fun aFolderArchiveIsHandedOverEntryByEntry() {
        val recorder = Recorder()
        val sink = FolderUnpack.Sink(recorder)
        feed(sink, tree())
        sink.close() // a caller's `use` closing the stream must not end the archive early
        assertEquals(2, sink.finish())
        assertEquals(listOf("Top", "Top/empty", "Top/sub"), recorder.dirs)
        assertArrayEquals("alpha".toByteArray(), recorder.files.getValue("Top/a.txt"))
        assertArrayEquals(byteArrayOf(1, 2, 3), recorder.files.getValue("Top/sub/" + "n".repeat(150) + ".bin"))
    }

    @Test
    fun aLargeEntryStreamsThroughThePipe() {
        val big = ByteArray(3 * 1024 * 1024) { (it % 251).toByte() }
        val archive = TarArchive.source(
            listOf(TarArchive.StreamEntry("Top/big.bin", big.size.toLong()) { ByteArrayInputStream(big) }),
        ).use { it.readBytes() }
        val recorder = Recorder()
        val sink = FolderUnpack.Sink(recorder)
        feed(sink, archive, chunk = 64 * 1024)
        assertEquals(1, sink.finish())
        assertArrayEquals(big, recorder.files.getValue("Top/big.bin"))
    }

    @Test
    fun aFlatBundleLandsAtTheTop() {
        val archive = TarArchive.create(listOf(TarArchive.Entry("a.txt", "one".toByteArray()), TarArchive.Entry("b.txt", ByteArray(0))))
        val recorder = Recorder()
        val sink = FolderUnpack.Sink(recorder)
        feed(sink, archive)
        assertEquals(2, sink.finish())
        assertEquals(listOf("a.txt", "b.txt"), recorder.files.keys.toList())
        assertTrue(recorder.dirs.isEmpty())
    }

    private fun assertHostile(name: String, written: List<String>, check: (Throwable) -> Unit) {
        val recorder = Recorder()
        val sink = FolderUnpack.Sink(recorder)
        try {
            feed(sink, File(fixtures, name).readBytes())
            sink.finish()
            fail("expected $name to be refused")
        } catch (t: Throwable) {
            if (t is AssertionError) throw t
            check(t)
        }
        // Entries ahead of the bad one were handed over; the caller removes them. Nothing after.
        assertEquals(written, recorder.files.keys.toList())
    }

    @Test
    fun dotDotEntryStopsTheRun() = assertHostile("hostile-dotdot.tar", listOf("top/ok.txt")) {
        assertEquals("top/../../escape.txt", (it as FolderUnpack.Refused).path)
    }

    @Test
    fun absoluteEntryStopsTheRun() = assertHostile("hostile-absolute.tar", listOf("ok.txt")) {
        assertEquals("/tmp/absolute.txt", (it as FolderUnpack.Refused).path)
    }

    @Test
    fun linkEntryStopsTheRun() = assertHostile("hostile-symlink.tar", listOf("top/ok.txt")) {
        assertTrue(it is TarArchive.TarException)
    }

    @Test
    fun notATarIsReported() {
        val sink = FolderUnpack.Sink(Recorder())
        try {
            feed(sink, ByteArray(4096) { 0x41 })
            sink.finish()
            fail("expected a failure")
        } catch (e: TarArchive.TarException) {
            // expected
        }
    }

    @Test
    fun aTruncatedArchiveIsReported() {
        val archive = tree()
        val sink = FolderUnpack.Sink(Recorder())
        try {
            feed(sink, archive.copyOfRange(0, 512 + 512 + 3))
            sink.finish()
            fail("expected a failure")
        } catch (e: TarArchive.TarException) {
            // expected
        }
    }

    @Test
    fun aFailedWriteStopsTheDecryptInsteadOfHangingIt() {
        // The destination fails on the first file. The writer has megabytes still to push: it
        // must get the destination's error, not block on a pipe nobody reads.
        val big = ByteArray(4 * 1024 * 1024)
        val archive = TarArchive.source(
            listOf(
                TarArchive.StreamEntry("Top/a.txt", 1L) { ByteArrayInputStream(byteArrayOf(7)) },
                TarArchive.StreamEntry("Top/big.bin", big.size.toLong()) { ByteArrayInputStream(big) },
            ),
        ).use { it.readBytes() }
        val sink = FolderUnpack.Sink(Recorder(failOn = "Top/a.txt"))
        try {
            feed(sink, archive, chunk = 64 * 1024)
            sink.finish()
            fail("expected a failure")
        } catch (e: IOException) {
            assertEquals("no space left", e.message)
        }
        assertEquals("no space left", sink.abort()?.message)
    }

    @Test
    fun abortAfterAFailedDecryptLeavesNoThreadWaiting() {
        val recorder = Recorder()
        val sink = FolderUnpack.Sink(recorder)
        feed(sink, tree().copyOfRange(0, 700))
        assertEquals(null, sink.abort()) // the reader itself had no complaint yet
    }

    // ---- is it an archive? ----

    private fun wrapped(marker: String, manifest: ByteArray, payload: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        TarArchive.writeEntry(out, marker, manifest)
        TarArchive.writeEntry(out, "payload", payload)
        TarArchive.finish(out)
        return out.toByteArray()
    }

    @Test
    fun bareArchivesAreRecognised() {
        assertTrue(FolderUnpack.startsArchive(tree(), passphraseFile = false))
        val flat = TarArchive.create(listOf(TarArchive.Entry("a.txt", "one".toByteArray())))
        assertTrue(FolderUnpack.startsArchive(flat, passphraseFile = true))
        assertTrue(FolderUnpack.startsArchive(File(fixtures, "bsdtar-pax.tar").readBytes().copyOf(FolderUnpack.PEEK_BYTES), passphraseFile = false))
    }

    @Test
    fun ordinaryFilesAreNot() {
        assertFalse(FolderUnpack.startsArchive("just some text".toByteArray(), passphraseFile = false))
        assertFalse(FolderUnpack.startsArchive(ByteArray(4096) { 0x41 }, passphraseFile = false))
        assertFalse(FolderUnpack.startsArchive(ByteArray(4096), passphraseFile = false))
    }

    @Test
    fun anArchiveInsideASignedBundleIsRecognised() {
        val manifest = "agepony-signed/2\nname=Top.tar\n".toByteArray()
        assertTrue(FolderUnpack.startsArchive(wrapped(".agepony-signed", manifest, tree()), passphraseFile = false))
        assertFalse(FolderUnpack.startsArchive(wrapped(".agepony-signed", manifest, "a document".toByteArray()), passphraseFile = false))
        // A manifest that fills several blocks moves the payload, and the peek still finds it.
        val long = ("agepony-signed/2\nname=" + "x".repeat(900) + "\n").toByteArray()
        assertTrue(FolderUnpack.startsArchive(wrapped(".agepony-signed", long, tree()), passphraseFile = false))
    }

    @Test
    fun aNamedBundleIsLookedIntoOnlyForPassphraseFiles() {
        val manifest = "agepony-name/1\nname=Top.tar\n".toByteArray()
        val bundle = wrapped(".agepony-name", manifest, "a document".toByteArray())
        // Passphrase file: the wrapper is stripped on decrypt, and its payload is not an archive.
        assertFalse(FolderUnpack.startsArchive(bundle, passphraseFile = true))
        assertTrue(FolderUnpack.startsArchive(wrapped(".agepony-name", manifest, tree()), passphraseFile = true))
        // Key file: nothing strips it, so it is what it looks like, a small tar of two files.
        assertTrue(FolderUnpack.startsArchive(bundle, passphraseFile = false))
    }

    @Test
    fun aShortPeekIsNotMistakenForAnArchive() {
        val manifest = "agepony-signed/2\nname=Top.tar\n".toByteArray()
        val bundle = wrapped(".agepony-signed", manifest, tree())
        assertFalse(FolderUnpack.startsArchive(bundle.copyOf(1024), passphraseFile = false))
        assertFalse(FolderUnpack.startsArchive(tree().copyOf(100), passphraseFile = false))
    }
}
