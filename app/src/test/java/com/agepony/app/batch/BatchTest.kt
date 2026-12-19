package com.agepony.app.batch

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class BatchTest {

    // ---- runner ----

    @Test
    fun everyItemRunsInOrder() = runBlocking {
        val seen = ArrayList<Int>()
        val results = BatchRunner.run(listOf(1, 2, 3), onStart = { i, _ -> seen.add(i) }) { it * 10 }
        assertEquals(listOf(10, 20, 30), results)
        assertEquals(listOf(0, 1, 2), seen)
    }

    @Test
    fun aFailedItemDoesNotStopTheRest() = runBlocking {
        val results = BatchRunner.run(listOf("a", "bad", "c")) { item ->
            if (item == "bad") BatchStatus.FAILED else BatchStatus.DONE
        }
        assertEquals(listOf(BatchStatus.DONE, BatchStatus.FAILED, BatchStatus.DONE), results)
    }

    @Test
    fun aStopRequestLetsTheCurrentItemFinishAndLeavesTheRest() = runBlocking {
        var stop = false
        val worked = ArrayList<String>()
        val results = BatchRunner.run(listOf("a", "b", "c", "d"), shouldStop = { stop }) { item ->
            worked.add(item)
            if (item == "b") stop = true
            item
        }
        assertEquals(listOf("a", "b"), results)
        assertEquals(listOf("a", "b"), worked)
    }

    @Test
    fun resultsAreReportedAsTheyArrive() = runBlocking {
        val reported = ArrayList<Int>()
        BatchRunner.run(listOf(1, 2), onResult = { r: Int -> reported.add(r) }) { it + 1 }
        assertEquals(listOf(2, 3), reported)
    }

    // ---- folder walk ----

    private class Tree(val dirs: Map<String, List<BatchWalk.Node<String>>>) : BatchWalk.Source<String> {
        override fun children(dir: String): List<BatchWalk.Node<String>> = dirs[dir] ?: emptyList()
    }

    private fun file(path: String, size: Long = 1) = BatchWalk.Node(path, path.substringAfterLast('/'), size, false)
    private fun dir(path: String) = BatchWalk.Node(path, path.substringAfterLast('/'), 0, true)

    @Test
    fun nestedFoldersAreWalkedAndOnlyAgeFilesAreTaken() {
        val tree = Tree(
            mapOf(
                "root" to listOf(file("root/b.age"), file("root/notes.txt"), dir("root/sub")),
                "root/sub" to listOf(file("root/sub/a.AGE"), dir("root/sub/deep")),
                "root/sub/deep" to listOf(file("root/sub/deep/c.age", 7)),
            ),
        )
        val result = BatchWalk.walk("root", tree, BatchWalk::isAgeFile)
        assertFalse(result.truncated)
        assertEquals(listOf("b.age", "sub/a.AGE", "sub/deep/c.age"), result.files.map { it.displayPath })
        assertEquals(listOf("sub", "deep"), result.files.last().dirs)
        assertEquals(7L, result.files.last().size)
    }

    @Test
    fun hiddenFilesAndFoldersAreSkipped() {
        val tree = Tree(
            mapOf(
                "root" to listOf(file("root/.secret.age"), dir("root/.git"), file("root/ok.age")),
                "root/.git" to listOf(file("root/.git/x.age")),
            ),
        )
        val result = BatchWalk.walk("root", tree, BatchWalk::isAgeFile)
        assertEquals(listOf("ok.age"), result.files.map { it.displayPath })
    }

    @Test
    fun aFolderThatLoopsBackIsEnteredOnce() {
        val loop = BatchWalk.Node("root", "again", 0, true)
        val tree = Tree(mapOf("root" to listOf(file("root/a.age"), loop)))
        val result = BatchWalk.walk("root", tree, BatchWalk::isAgeFile)
        assertEquals(listOf("a.age"), result.files.map { it.displayPath })
    }

    @Test
    fun aProviderThatNeverEndsStopsAtTheDepthLimit() {
        val endless = BatchWalk.Source<Int> { depth ->
            listOf(BatchWalk.Node(depth + 1, "d", 0, true), BatchWalk.Node(-depth - 1, "f.age", 1, false))
        }
        val result = BatchWalk.walk(0, endless, BatchWalk::isAgeFile)
        assertEquals(BatchWalk.MAX_DEPTH + 1, result.files.size)
    }

    @Test
    fun aFolderWithTooManyFilesIsCutAndSaysSo() {
        val many = (0..BatchWalk.MAX_FILES + 10).map { file("root/%05d.age".format(it)) }
        val result = BatchWalk.walk("root", Tree(mapOf("root" to many)), BatchWalk::isAgeFile)
        assertTrue(result.truncated)
        assertEquals(BatchWalk.MAX_FILES, result.files.size)
    }

    // ---- pairing ----

    private fun e(name: String, vararg dirs: String) = BatchEntry(name, name, 1, dirs.toList())

    private fun describe(pairs: List<VerifyPair<String>>): List<String> = pairs.map {
        when (it) {
            is VerifyPair.Signed -> "${it.entry.displayPath}+${it.signature.name}"
            is VerifyPair.NoSignature -> "${it.entry.displayPath}:none"
            is VerifyPair.OrphanSignature -> "${it.entry.displayPath}:orphan"
        }
    }

    @Test
    fun aFileGoesWithItsSig() {
        assertEquals(listOf("a.txt+a.txt.sig"), describe(BatchPairing.pair(listOf(e("a.txt"), e("a.txt.sig")))))
    }

    @Test
    fun aSigWithNoFileAndAFileWithNoSigGetTheirOwnRows() {
        val pairs = BatchPairing.pair(listOf(e("a.txt"), e("b.txt.sig")))
        assertEquals(listOf("a.txt:none", "b.txt.sig:orphan"), describe(pairs))
    }

    @Test
    fun twoFilesAndOneSignaturePairOnlyTheNamedOne() {
        val pairs = BatchPairing.pair(listOf(e("a.txt"), e("a.txt.sig"), e("a.md")))
        assertEquals(listOf("a.md:none", "a.txt+a.txt.sig"), describe(pairs))
    }

    @Test
    fun anExactNameWinsOverOneThatDiffersByCase() {
        val pairs = BatchPairing.pair(listOf(e("A.txt"), e("a.txt"), e("a.txt.sig")))
        assertEquals(listOf("A.txt:none", "a.txt+a.txt.sig"), describe(pairs))
    }

    @Test
    fun aSingleCaseOnlyMatchIsTaken() {
        val pairs = BatchPairing.pair(listOf(e("Report.PDF"), e("report.pdf.SIG")))
        assertEquals(listOf("Report.PDF+report.pdf.SIG"), describe(pairs))
    }

    @Test
    fun twoCaseOnlyMatchesAreAmbiguousSoTheSignatureStaysUnplaced() {
        val pairs = BatchPairing.pair(listOf(e("A.TXT"), e("a.Txt"), e("a.txt.sig")))
        assertEquals(listOf("A.TXT:none", "a.Txt:none", "a.txt.sig:orphan"), describe(pairs))
    }

    @Test
    fun pairingStaysInsideAFolder() {
        val pairs = BatchPairing.pair(listOf(e("a.txt", "one"), e("a.txt.sig", "two")))
        assertEquals(listOf("one/a.txt:none", "two/a.txt.sig:orphan"), describe(pairs))
    }

    @Test
    fun minisignSignaturesPairLikeSshOnes() {
        val pairs = BatchPairing.pair(listOf(e("a.txt"), e("a.txt.minisig"), e("b.bin"), e("b.bin.minisig2"), e("c.minisig")))
        assertEquals(listOf("a.txt+a.txt.minisig", "b.bin+b.bin.minisig2", "c.minisig:orphan"), describe(pairs))
    }

    @Test
    fun aFileWithSeveralKindsOfSignatureGetsARowForEach() {
        val pairs = BatchPairing.pair(listOf(e("a.txt"), e("a.txt.minisig2"), e("a.txt.sig"), e("a.txt.minisig")))
        assertEquals(listOf("a.txt+a.txt.sig", "a.txt+a.txt.minisig", "a.txt+a.txt.minisig2"), describe(pairs))
    }

    @Test
    fun aFileNamedDotSigAloneIsNotASignature() {
        assertEquals(listOf(".sig:none"), describe(BatchPairing.pair(listOf(e(".sig")))))
    }
}
