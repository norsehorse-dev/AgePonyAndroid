package com.agepony.core.archive

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.security.MessageDigest

/**
 * Folder archives (5.3.0): long paths and directory entries in the tar writer, and the path
 * reader that takes them back along with archives made by tar on a computer.
 *
 * The fixtures in `src/test/resources/fixtures/tar` are shared with the iOS app. One tree,
 * listed in `tar-tree-manifest.txt`, archived by GNU tar, by macOS tar and by AgePony itself.
 * `tools/make-tar-fixtures.sh` makes the tar ones.
 */
class TarPathArchiveTest {

    private val dir = File("src/test/resources/fixtures/tar")

    /** Folders that only fit in a pax record, so the ustar fixtures leave them out. */
    private val paxOnly = listOf("tree/p300", "tree/leaf", "tree/longdir")

    private class Expected(val dirs: Set<String>, val files: Map<String, Pair<String, Long>>)

    private fun manifest(includePaxOnly: Boolean): Expected {
        val dirs = HashSet<String>()
        val files = HashMap<String, Pair<String, Long>>()
        for (line in File(dir, "tar-tree-manifest.txt").readLines(Charsets.UTF_8)) {
            if (line.isBlank()) continue
            val path = if (line.startsWith("D ")) line.substring(2) else line.split(" ", limit = 4)[3]
            if (!includePaxOnly && paxOnly.any { path == it || path.startsWith("$it/") }) continue
            if (line.startsWith("D ")) {
                dirs.add(path)
            } else {
                val parts = line.split(" ", limit = 4)
                files[path] = parts[1] to parts[2].toLong()
            }
        }
        return Expected(dirs, files)
    }

    private fun sha256(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    private fun assertReadsToManifest(archive: ByteArray, includePaxOnly: Boolean) {
        val expected = manifest(includePaxOnly)
        val dirs = HashSet<String>()
        val files = HashMap<String, Pair<String, Long>>()
        for ((entry, data) in TarArchive.extractPaths(archive)) {
            if (entry.isDirectory) {
                assertTrue(dirs.add(entry.path.trimEnd('/')), "folder listed twice: ${entry.path}")
                assertEquals(0, data.size)
            } else {
                assertEquals(entry.size, data.size.toLong(), entry.path)
                assertTrue(files.put(entry.path, sha256(data) to entry.size) == null, "file listed twice: ${entry.path}")
            }
        }
        assertEquals(expected.dirs, dirs)
        assertEquals(expected.files, files)
    }

    private fun fixture(name: String): ByteArray {
        val file = File(dir, name)
        assertTrue(file.isFile, "missing fixture $name: run tools/make-tar-fixtures.sh on a Mac for the bsdtar ones")
        return file.readBytes()
    }

    // --- Archives made by tar ---

    @Test
    fun readsGnuTarUstar() = assertReadsToManifest(fixture("gnutar-ustar.tar"), includePaxOnly = false)

    @Test
    fun readsGnuTarPax() = assertReadsToManifest(fixture("gnutar-pax.tar"), includePaxOnly = true)

    @Test
    fun readsGnuTarLongNames() = assertReadsToManifest(fixture("gnutar-gnu.tar"), includePaxOnly = true)

    @Test
    fun readsMacTarUstar() = assertReadsToManifest(fixture("bsdtar-ustar.tar"), includePaxOnly = false)

    @Test
    fun readsMacTarPax() = assertReadsToManifest(fixture("bsdtar-pax.tar"), includePaxOnly = true)

    // --- Archives made by AgePony ---

    /** The fixture tree as the app writes it: folders before their contents, names in byte order. */
    private fun treeEntries(): List<TarArchive.StreamEntry> {
        val contents = HashMap<String, ByteArray>()
        val paths = ArrayList<Pair<String, Boolean>>()
        for ((entry, data) in TarArchive.extractPaths(fixture("gnutar-pax.tar"))) {
            val path = entry.path.trimEnd('/')
            paths.add(path to entry.isDirectory)
            if (!entry.isDirectory) contents[path] = data
        }
        val ordered = paths.sortedWith { a, b -> compareComponents(a.first, b.first) }
        return ordered.map { (path, isDirectory) ->
            if (isDirectory) {
                TarArchive.StreamEntry.directory(path)
            } else {
                val bytes = contents.getValue(path)
                TarArchive.StreamEntry(path, bytes.size.toLong()) { ByteArrayInputStream(bytes) }
            }
        }
    }

    private fun compareComponents(a: String, b: String): Int {
        val x = a.split("/")
        val y = b.split("/")
        for (i in 0 until minOf(x.size, y.size)) {
            val c = compareBytes(x[i].toByteArray(Charsets.UTF_8), y[i].toByteArray(Charsets.UTF_8))
            if (c != 0) return c
        }
        return x.size - y.size
    }

    private fun compareBytes(a: ByteArray, b: ByteArray): Int {
        for (i in 0 until minOf(a.size, b.size)) {
            val c = (a[i].toInt() and 0xff) - (b[i].toInt() and 0xff)
            if (c != 0) return c
        }
        return a.size - b.size
    }

    private fun streamed(entries: List<TarArchive.StreamEntry>): ByteArray =
        TarArchive.source(entries).use { it.readBytes() }

    private fun pushed(entries: List<TarArchive.StreamEntry>): ByteArray {
        val out = ByteArrayOutputStream()
        for (e in entries) {
            if (e.isDirectory) TarArchive.writeDirectory(out, e.name) else TarArchive.writeEntry(out, e.name, e.size, e.open())
        }
        TarArchive.finish(out)
        return out.toByteArray()
    }

    @Test
    fun writesTheTreeAndReadsItBack() {
        val archive = streamed(treeEntries())
        assertReadsToManifest(archive, includePaxOnly = true)
    }

    @Test
    fun streamingAndPushWritersAgree_andSizeOfIsExact() {
        val entries = treeEntries()
        val archive = streamed(entries)
        assertArrayEquals(archive, pushed(entries))
        assertEquals(archive.size.toLong(), TarArchive.sizeOf(entries))
        assertEquals(0, archive.size % 512)
    }

    /** The committed archive is what this writer makes, byte for byte, and what iOS has to read. */
    @Test
    fun matchesTheCommittedAndroidFixture() {
        assertArrayEquals(fixture("android-folder.tar"), streamed(treeEntries()))
    }

    @Test
    fun readsTheCommittedAndroidFixture() = assertReadsToManifest(fixture("android-folder.tar"), includePaxOnly = true)

    // --- Where a path goes in the header ---

    private fun field(block: ByteArray, offset: Int, length: Int): String {
        var end = offset
        while (end < offset + length && block[end].toInt() != 0) end++
        return String(block, offset, end - offset, Charsets.UTF_8)
    }

    private fun archiveOf(path: String, directory: Boolean = false): ByteArray {
        val out = ByteArrayOutputStream()
        if (directory) TarArchive.writeDirectory(out, path) else TarArchive.writeEntry(out, path, "x".toByteArray())
        TarArchive.finish(out)
        return out.toByteArray()
    }

    @Test
    fun hundredBytePathUsesTheNameFieldAlone() {
        val path = "d/" + "n".repeat(98)
        val archive = archiveOf(path)
        assertEquals(512 + 512 + 1024, archive.size)
        assertEquals(path, field(archive, 0, 100))
        assertEquals("", field(archive, 345, 155))
        assertEquals('0'.code, archive[156].toInt())
        // The strict reader still takes it: short-name archives did not change.
        assertEquals(path, TarArchive.extract(archive).single().name)
    }

    @Test
    fun hundredAndOneBytePathSplitsIntoPrefixAndName() {
        val path = "d/" + "n".repeat(99)
        val archive = archiveOf(path)
        assertEquals(512 + 512 + 1024, archive.size)
        assertEquals("d", field(archive, 345, 155))
        assertEquals("n".repeat(99), field(archive, 0, 100))
        assertEquals(path, TarArchive.extractPaths(archive).single().first.path)
    }

    @Test
    fun splitTakesTheLongestPrefixThatFits() {
        // Slashes at 50 and 101: both leave a name of 100 bytes or less, the later one wins.
        val path = "a".repeat(50) + "/" + "b".repeat(50) + "/" + "c".repeat(60)
        val archive = archiveOf(path)
        assertEquals("a".repeat(50) + "/" + "b".repeat(50), field(archive, 345, 155))
        assertEquals("c".repeat(60), field(archive, 0, 100))
    }

    @Test
    fun longestSplitIs155Plus100() {
        val path = "p".repeat(155) + "/" + "n".repeat(100)
        val archive = archiveOf(path)
        assertEquals(512 + 512 + 1024, archive.size)
        assertEquals("p".repeat(155), field(archive, 345, 155))
        assertEquals("n".repeat(100), field(archive, 0, 100))
        assertEquals(path, TarArchive.extractPaths(archive).single().first.path)
    }

    @Test
    fun pathThatCannotSplitGetsAPaxRecord() {
        for (path in listOf("a".repeat(101), "p".repeat(156) + "/n", "d/" + "n".repeat(101), "d".repeat(200) + "/" + "n".repeat(200))) {
            val archive = archiveOf(path)
            assertEquals('x'.code, archive[156].toInt(), path)
            assertEquals("PaxHeader", field(archive, 0, 100))
            val record = String(archive, 512, 512 * ((path.length + 20 + 511) / 512), Charsets.UTF_8).substringBefore('\n')
            assertEquals("${record.length + 1} path=$path", record)
            val parsed = TarArchive.extractPaths(archive).single()
            assertEquals(path, parsed.first.path)
            assertArrayEquals("x".toByteArray(), parsed.second)
        }
    }

    @Test
    fun paxNameIsCutOnACharacterBoundary() {
        val path = "名".repeat(40) // 120 bytes, three per character
        val archive = archiveOf(path)
        val header = archive.copyOfRange(1024, 1536)
        assertEquals("名".repeat(33), field(header, 0, 100))
        assertEquals(path, TarArchive.extractPaths(archive).single().first.path)
    }

    @Test
    fun directoryEntry() {
        val archive = archiveOf("top/inner", directory = true)
        assertEquals(512 + 1024, archive.size)
        assertEquals("top/inner/", field(archive, 0, 100))
        assertEquals('5'.code, archive[156].toInt())
        assertEquals("0000755", field(archive, 100, 8))
        val entry = TarArchive.extractPaths(archive).single().first
        assertTrue(entry.isDirectory)
        assertEquals("top/inner/", entry.path)
        // Already slash-terminated: no second slash.
        assertArrayEquals(archive, archiveOf("top/inner/", directory = true))
    }

    @Test
    fun longDirectoryPaths() {
        val split = "p".repeat(120) + "/" + "d".repeat(60)
        assertEquals("$split/", TarArchive.extractPaths(archiveOf(split, directory = true)).single().first.path)
        val pax = "p".repeat(10) + "/" + "d".repeat(120)
        val archive = archiveOf(pax, directory = true)
        assertEquals('x'.code, archive[156].toInt())
        val entry = TarArchive.extractPaths(archive).single().first
        assertTrue(entry.isDirectory)
        assertEquals("$pax/", entry.path)
    }

    // --- The two readers stay apart ---

    @Test
    fun strictReaderDoesNotTakeAFolderArchive() {
        val archive = streamed(treeEntries())
        val first = archive.copyOfRange(0, 512)
        assertFalse(TarArchive.looksLikeTar(first))
        assertTrue(TarArchive.startsPathArchive(first))
        assertThrows<TarArchive.TarException> { TarArchive.extract(archive) }
        assertThrows<TarArchive.TarException> {
            TarArchive.forEachEntry(ByteArrayInputStream(archive)) { _, _, _ -> }
        }
    }

    @Test
    fun pathReaderTakesAFlatBundle() {
        val archive = TarArchive.create(listOf(TarArchive.Entry("a.txt", "one".toByteArray()), TarArchive.Entry("b.txt", ByteArray(0))))
        assertTrue(TarArchive.startsPathArchive(archive.copyOfRange(0, 512)))
        val entries = TarArchive.extractPaths(archive)
        assertEquals(listOf("a.txt", "b.txt"), entries.map { it.first.path })
        assertArrayEquals("one".toByteArray(), entries[0].second)
    }

    @Test
    fun startsPathArchiveRejectsNonTar() {
        assertFalse(TarArchive.startsPathArchive(ByteArray(512)))
        assertFalse(TarArchive.startsPathArchive(ByteArray(512) { 0x41 }))
        assertFalse(TarArchive.startsPathArchive(ByteArray(100)))
    }

    // --- Refusals ---

    /** Rewrite the typeflag of the header at [offset] and fix its checksum. */
    private fun retype(archive: ByteArray, offset: Int, typeflag: Char): ByteArray {
        val out = archive.copyOf()
        out[offset + 156] = typeflag.code.toByte()
        for (i in 148..155) out[offset + i] = ' '.code.toByte()
        var sum = 0
        for (i in 0 until 512) sum += out[offset + i].toInt() and 0xff
        val text = Integer.toOctalString(sum).padStart(6, '0')
        for (i in 0 until 6) out[offset + 148 + i] = text[i].code.toByte()
        out[offset + 154] = 0
        out[offset + 155] = ' '.code.toByte()
        return out
    }

    @Test
    fun linksAndDevicesStopTheRead() {
        val archive = archiveOf("a.txt")
        for (typeflag in listOf('1', '2', '3', '4', '6', '7', 'K', 'S')) {
            assertThrows<TarArchive.TarException> { TarArchive.extractPaths(retype(archive, 0, typeflag)) }
        }
    }

    @Test
    fun extendedHeaderWithNoEntryIsAnError() {
        val archive = archiveOf("a".repeat(101))
        // Keep the pax header and its record, drop the entry they describe.
        val cut = archive.copyOfRange(0, 1024) + ByteArray(1024)
        assertThrows<TarArchive.TarException> { TarArchive.extractPaths(cut) }
    }

    @Test
    fun malformedPaxRecordIsAnError() {
        val archive = archiveOf("a".repeat(101))
        archive[512] = '9'.code.toByte() // the record now claims a length it does not have
        assertThrows<TarArchive.TarException> { TarArchive.extractPaths(archive) }
    }

    @Test
    fun truncatedEntryIsAnError() {
        val archive = archiveOf("d/" + "n".repeat(99))
        assertThrows<TarArchive.TarException> { TarArchive.extractPaths(archive.copyOfRange(0, 512)) }
    }

    @Test
    fun checksumIsVerified() {
        val archive = archiveOf("top", directory = true)
        archive[1] = (archive[1] + 1).toByte()
        assertThrows<TarArchive.TarException> { TarArchive.extractPaths(archive) }
        assertFalse(TarArchive.startsPathArchive(archive.copyOfRange(0, 512)))
    }

    @Test
    fun emptyNameIsRefusedOnWrite() {
        assertThrows<TarArchive.TarException> { TarArchive.writeEntry(ByteArrayOutputStream(), "", ByteArray(0)) }
    }
}
