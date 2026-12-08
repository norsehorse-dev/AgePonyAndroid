package com.agepony.app.batch

import com.agepony.core.archive.TarArchive
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.IOException

/** Encrypt a whole folder (5.3.0): the walk that turns a folder into tar entries. */
class FolderArchiveTest {

    /** A folder tree in memory. A handle is the folder's own path; files carry their bytes by path. */
    private class Tree {
        val folders = HashMap<String, MutableList<FolderArchive.Node<String>>>()
        val bytes = HashMap<String, ByteArray>()

        init { folders["/"] = ArrayList() }

        fun dir(parent: String, name: String): String {
            val handle = if (parent == "/") "/$name" else "$parent/$name"
            folders.getValue(parent).add(FolderArchive.Node(handle, name, null, isDirectory = true))
            folders[handle] = ArrayList()
            return handle
        }

        fun file(parent: String, name: String, content: String, reportSize: Boolean = true, virtual: Boolean = false): String {
            val handle = "$parent/#$name#${folders.getValue(parent).size}"
            val data = content.toByteArray()
            bytes[handle] = data
            folders.getValue(parent).add(
                FolderArchive.Node(handle, name, if (reportSize) data.size.toLong() else null, isDirectory = false, isVirtual = virtual),
            )
            return handle
        }

        val source = FolderArchive.Source<String> { dir -> folders[dir] ?: throw IOException("no such folder") }
    }

    private fun paths(plan: FolderArchive.Plan<String>): List<String> =
        plan.items.map { if (it.isDirectory) it.path + "/" else it.path }

    @Test
    fun nestedFoldersKeepTheirLayout_foldersBeforeContents_namesInOrder() {
        val t = Tree()
        t.file("/", "b.txt", "b")
        val docs = t.dir("/", "docs")
        t.file(docs, "z.txt", "z")
        val inner = t.dir(docs, "inner")
        t.file(inner, "deep.txt", "deep")
        t.file("/", "a.txt", "a")

        val plan = FolderArchive.plan("Top", "/", t.source)
        assertEquals(
            listOf("Top/", "Top/a.txt", "Top/b.txt", "Top/docs/", "Top/docs/inner/", "Top/docs/inner/deep.txt", "Top/docs/z.txt"),
            paths(plan),
        )
        assertEquals("Top", plan.rootName)
        assertEquals("Top.tar", plan.archiveName)
        assertEquals(4, plan.fileCount)
        assertEquals(7L, plan.knownBytes)
        assertTrue(plan.skipped.isEmpty())
    }

    @Test
    fun emptyFoldersGetEntries() {
        val t = Tree()
        t.file("/", "a.txt", "a")
        t.dir("/", "empty")
        val outer = t.dir("/", "outer")
        t.dir(outer, "also-empty")
        assertEquals(
            listOf("Top/", "Top/a.txt", "Top/empty/", "Top/outer/", "Top/outer/also-empty/"),
            paths(FolderArchive.plan("Top", "/", t.source)),
        )
    }

    @Test
    fun sameNamedFilesInDifferentFoldersBothSurvive() {
        val t = Tree()
        val one = t.dir("/", "one")
        val two = t.dir("/", "two")
        t.file(one, "same.txt", "1")
        t.file(two, "same.txt", "2")
        assertEquals(
            listOf("Top/", "Top/one/", "Top/one/same.txt", "Top/two/", "Top/two/same.txt"),
            paths(FolderArchive.plan("Top", "/", t.source)),
        )
    }

    @Test
    fun sameNameTwiceInOneFolderIsNumbered() {
        val t = Tree()
        t.file("/", "report.pdf", "first")
        t.file("/", "report.pdf", "second")
        t.dir("/", "report.pdf")
        val plan = FolderArchive.plan("Top", "/", t.source)
        assertEquals(setOf("Top/", "Top/report.pdf", "Top/report-1.pdf", "Top/report-2.pdf/"), paths(plan).toSet())
        assertEquals(paths(plan).size, paths(plan).toSet().size)
    }

    @Test
    fun hiddenEntriesAreSkipped() {
        val t = Tree()
        t.file("/", ".DS_Store", "x")
        t.file("/", "seen.txt", "y")
        val hidden = t.dir("/", ".git")
        t.file(hidden, "config", "z")
        assertEquals(listOf("Top/", "Top/seen.txt"), paths(FolderArchive.plan("Top", "/", t.source)))
    }

    @Test
    fun aFolderReachableTwiceIsListedOnce() {
        val t = Tree()
        t.file("/", "a.txt", "a")
        val loop = t.dir("/", "loop")
        // The provider hands the same folder back from inside itself.
        t.folders.getValue(loop).add(FolderArchive.Node(loop, "again", null, isDirectory = true))
        t.file(loop, "b.txt", "b")
        assertEquals(
            listOf("Top/", "Top/a.txt", "Top/loop/", "Top/loop/again/", "Top/loop/b.txt"),
            paths(FolderArchive.plan("Top", "/", t.source)),
        )
    }

    @Test
    fun aFolderThatNeverEndsIsRefusedByDepth() {
        // Every folder contains one more, each with a new handle, so the visited set never helps.
        val source = FolderArchive.Source<Int> { dir ->
            listOf(
                FolderArchive.Node(dir + 1, "d", null, isDirectory = true),
                FolderArchive.Node(-dir - 1, "f.txt", 1L, isDirectory = false),
            )
        }
        try {
            FolderArchive.plan("Top", 0, source)
            fail("expected a refusal")
        } catch (e: FolderArchive.Refused.TooDeep) {
            assertEquals(FolderArchive.MAX_DEPTH, e.limit)
        }
    }

    @Test
    fun exactlyTheDepthLimitIsTaken() {
        val t = Tree()
        var dir = "/"
        repeat(FolderArchive.MAX_DEPTH) { dir = t.dir(dir, "d") }
        t.file(dir, "bottom.txt", "x")
        val plan = FolderArchive.plan("Top", "/", t.source)
        assertEquals(1, plan.fileCount)
        assertEquals(FolderArchive.MAX_DEPTH + 1, plan.items.count { it.isDirectory })
    }

    @Test
    fun overTheFileLimitIsRefused_notCutShort() {
        val many = (0..FolderArchive.MAX_FILES).map { FolderArchive.Node("f$it", "f$it", 1L, isDirectory = false) }
        val source = FolderArchive.Source<String> { dir -> if (dir == "/") many else emptyList() }
        try {
            FolderArchive.plan("Top", "/", source)
            fail("expected a refusal")
        } catch (e: FolderArchive.Refused.TooManyFiles) {
            assertEquals(FolderArchive.MAX_FILES, e.limit)
        }
        val atLimit = FolderArchive.Source<String> { dir -> if (dir == "/") many.dropLast(1) else emptyList() }
        assertEquals(FolderArchive.MAX_FILES, FolderArchive.plan("Top", "/", atLimit).fileCount)
    }

    @Test
    fun aFolderThatWillNotListStopsTheWalk() {
        val t = Tree()
        t.file("/", "a.txt", "a")
        val broken = t.dir("/", "broken")
        t.folders.remove(broken)
        try {
            FolderArchive.plan("Top", "/", t.source)
            fail("expected a refusal")
        } catch (e: FolderArchive.Refused.Unreadable) {
            assertEquals("Top/broken", e.path)
        }
    }

    @Test
    fun aFolderWithNoFilesIsRefused() {
        val t = Tree()
        t.dir("/", "empty")
        t.file("/", ".hidden", "x")
        try {
            FolderArchive.plan("Top", "/", t.source)
            fail("expected a refusal")
        } catch (_: FolderArchive.Refused.Empty) {
        }
    }

    @Test
    fun aFileOverTheTarEntryLimitIsRefusedByName() {
        val source = FolderArchive.Source<String> { dir ->
            if (dir == "/") listOf(FolderArchive.Node("big", "big.img", FolderArchive.MAX_ENTRY_SIZE + 1, isDirectory = false)) else emptyList()
        }
        try {
            FolderArchive.plan("Top", "/", source)
            fail("expected a refusal")
        } catch (e: FolderArchive.Refused.FileTooLarge) {
            assertEquals("Top/big.img", e.path)
        }
    }

    @Test
    fun documentsWithNoBytesAreLeftOutAndNamed() {
        val t = Tree()
        t.file("/", "real.txt", "r")
        val sub = t.dir("/", "sub")
        t.file(sub, "Budget", "", virtual = true)
        val plan = FolderArchive.plan("Top", "/", t.source)
        assertEquals(listOf("Top/", "Top/real.txt", "Top/sub/"), paths(plan))
        assertEquals(listOf("Top/sub/Budget"), plan.skipped)
    }

    @Test
    fun filesWithNoReportedSizeOrSizeZeroAreMarkedForCopying() {
        val t = Tree()
        t.file("/", "known.txt", "abc")
        t.file("/", "unknown.txt", "abcd", reportSize = false)
        t.file("/", "zero.txt", "")
        val plan = FolderArchive.plan("Top", "/", t.source)
        val sizes = plan.items.filter { !it.isDirectory }.associate { it.path to it.size }
        assertEquals(3L, sizes["Top/known.txt"])
        assertNull(sizes["Top/unknown.txt"])
        assertNull(sizes["Top/zero.txt"])
        assertEquals(3L, plan.knownBytes)
    }

    @Test
    fun namesAreMadeSafeAsPathComponents() {
        assertEquals("a_b", FolderArchive.cleanName("a/b"))
        assertEquals("a_b", FolderArchive.cleanName("a\\b"))
        assertEquals("a_b", FolderArchive.cleanName("a\u0000b"))
        assertEquals("", FolderArchive.cleanName(".."))
        assertEquals("", FolderArchive.cleanName(" . "))
        assertEquals("名前.txt", FolderArchive.cleanName("名前.txt"))
        // A picked folder whose name is unusable still gets a top level.
        val t = Tree()
        t.file("/", "a.txt", "a")
        assertEquals("folder", FolderArchive.plan("..", "/", t.source).rootName)
        assertEquals("My_Files", FolderArchive.plan("My/Files", "/", t.source).rootName)
    }

    @Test
    fun namesSortByUtf8Bytes() {
        val t = Tree()
        for (name in listOf("b", "a", "B", "é", "名", "a-", "a.txt", "a0")) t.file("/", name, "x")
        assertEquals(
            listOf("Top/", "Top/B", "Top/a", "Top/a-", "Top/a.txt", "Top/a0", "Top/b", "Top/é", "Top/名"),
            paths(FolderArchive.plan("Top", "/", t.source)),
        )
    }

    /** The plan written as a tar and read back: the layout, the bytes and long paths all survive. */
    @Test
    fun aPlanRoundTripsThroughTheTarWriterAndThePathReader() {
        val t = Tree()
        t.file("/", "a.txt", "alpha")
        t.dir("/", "empty")
        var dir = "/"
        repeat(12) { dir = t.dir(dir, "a-folder-with-a-long-name-$it") }
        t.file(dir, "n".repeat(120) + ".txt", "deep")

        val plan = FolderArchive.plan("Top", "/", t.source)
        val entries = plan.items.map { item ->
            if (item.isDirectory) {
                TarArchive.StreamEntry.directory(item.path)
            } else {
                val data = t.bytes.getValue(item.handle!!)
                TarArchive.StreamEntry(item.path, data.size.toLong()) {
                    FolderArchive.SizeChecked(ByteArrayInputStream(data), data.size.toLong(), item.path)
                }
            }
        }
        val archive = TarArchive.source(entries).use { it.readBytes() }
        assertEquals(TarArchive.sizeOf(entries), archive.size.toLong())

        val back = TarArchive.extractPaths(archive)
        assertEquals(paths(plan), back.map { it.first.path })
        val deep = back.first { it.first.path.endsWith(".txt") && it.first.path != "Top/a.txt" }
        assertTrue(deep.first.path.toByteArray().size > 255)
        assertArrayEquals("deep".toByteArray(), deep.second)
        assertArrayEquals("alpha".toByteArray(), back.first { it.first.path == "Top/a.txt" }.second)
    }

    // ---- a file that changes under the read ----

    @Test
    fun aFileThatGrewFailsTheArchive() {
        val entries = listOf(
            TarArchive.StreamEntry("Top/grew.txt", 3L) {
                FolderArchive.SizeChecked(ByteArrayInputStream("abcdef".toByteArray()), 3L, "Top/grew.txt")
            },
            TarArchive.StreamEntry("Top/next.txt", 1L) { ByteArrayInputStream("x".toByteArray()) },
        )
        try {
            TarArchive.source(entries).use { it.readBytes() }
            fail("expected the read to fail")
        } catch (e: FolderArchive.ChangedWhileReading) {
            assertEquals("Top/grew.txt", e.path)
        }
    }

    @Test
    fun aFileThatShrankFailsTheArchive() {
        val entries = listOf(
            TarArchive.StreamEntry("Top/shrank.txt", 10L) {
                FolderArchive.SizeChecked(ByteArrayInputStream("abc".toByteArray()), 10L, "Top/shrank.txt")
            },
        )
        try {
            TarArchive.source(entries).use { it.readBytes() }
            fail("expected the read to fail")
        } catch (_: TarArchive.TarException) {
        }
    }

    @Test
    fun anUnchangedFileReadsClean_andAnEarlyCloseDoesNotComplain() {
        val whole = FolderArchive.SizeChecked(ByteArrayInputStream("abc".toByteArray()), 3L, "p")
        assertArrayEquals("abc".toByteArray(), whole.readBytes())
        whole.close()
        whole.close()
        val early = FolderArchive.SizeChecked(ByteArrayInputStream("abcdef".toByteArray()), 6L, "p")
        assertEquals('a'.code, early.read())
        early.close()
    }
}
