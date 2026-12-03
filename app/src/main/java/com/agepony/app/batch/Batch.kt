package com.agepony.app.batch

//
// Batch runs (5.2.0 items 8 and 9): many files, or a whole folder, through one operation, with a
// result per file. Everything here is plain Kotlin over a handle type T (a document uri in the
// app, a string in tests), so the walk, the pairing and the runner are host-testable.
//

enum class BatchStatus { DONE, FAILED, SKIPPED }

/** One file of a run. [dirs] is its folder path below the folder the user picked, empty for a plain pick. */
class BatchEntry<T>(
    val handle: T,
    val name: String,
    val size: Long,
    val dirs: List<String> = emptyList(),
) {
    /** The name with its folders, as the results list shows it. */
    val displayPath: String get() = (dirs + name).joinToString("/")
}

object BatchRunner {
    /**
     * Run [work] over [items] one at a time, in order. One at a time on purpose: a re-encrypt
     * holds a file's plaintext while it works, and there should never be more than one.
     * [shouldStop] is asked before each item, so a stop request lets the current file finish and
     * leaves the rest untouched. A [work] that throws stops the run; per-file failures are meant
     * to come back as results.
     */
    suspend fun <I, R> run(
        items: List<I>,
        shouldStop: () -> Boolean = { false },
        onStart: (index: Int, item: I) -> Unit = { _, _ -> },
        onResult: (R) -> Unit = {},
        work: suspend (I) -> R,
    ): List<R> {
        val results = ArrayList<R>(items.size)
        for ((index, item) in items.withIndex()) {
            if (shouldStop()) break
            onStart(index, item)
            val result = work(item)
            results.add(result)
            onResult(result)
        }
        return results
    }
}

object BatchWalk {
    /** How deep a folder is followed. Also what ends a provider that loops back on itself. */
    const val MAX_DEPTH = 32

    /** The most files one run takes. A folder with more is cut here and the screen says so. */
    const val MAX_FILES = 5000

    class Node<T>(val handle: T, val name: String, val size: Long, val isDirectory: Boolean)

    fun interface Source<T> {
        /** The entries directly inside [dir]. An unreadable folder is an empty list. */
        fun children(dir: T): List<Node<T>>
    }

    class Result<T>(val files: List<BatchEntry<T>>, val truncated: Boolean)

    /**
     * Every file under [root] whose name [accept]s, subfolders included, in path order. Hidden
     * entries (a name starting with a dot) are skipped, files and folders alike. A folder already
     * visited is not entered twice, and nothing below [MAX_DEPTH] is read.
     */
    fun <T> walk(root: T, source: Source<T>, accept: (String) -> Boolean): Result<T> {
        val files = ArrayList<BatchEntry<T>>()
        val visited = HashSet<T>()
        var truncated = false

        fun visit(dir: T, dirs: List<String>) {
            if (truncated || dirs.size > MAX_DEPTH || !visited.add(dir)) return
            val children = source.children(dir).sortedBy { it.name }
            for (child in children) {
                if (child.name.isEmpty() || child.name.startsWith(".")) continue
                if (child.isDirectory) {
                    visit(child.handle, dirs + child.name)
                } else if (accept(child.name)) {
                    if (files.size >= MAX_FILES) {
                        truncated = true
                        return
                    }
                    files.add(BatchEntry(child.handle, child.name, child.size, dirs))
                }
                if (truncated) return
            }
        }

        visit(root, emptyList())
        return Result(files, truncated)
    }

    fun isAgeFile(name: String): Boolean = name.endsWith(".age", ignoreCase = true)
}

/** How Verify places the files of a run: a file with its signature, or what couldn't be placed. */
sealed class VerifyPair<T> {
    abstract val entry: BatchEntry<T>

    class Signed<T>(override val entry: BatchEntry<T>, val signature: BatchEntry<T>) : VerifyPair<T>()
    class NoSignature<T>(override val entry: BatchEntry<T>) : VerifyPair<T>()
    class OrphanSignature<T>(override val entry: BatchEntry<T>) : VerifyPair<T>()
}

object BatchPairing {
    private const val SIG = ".sig"

    private fun isSignatureName(name: String): Boolean =
        name.length > SIG.length && name.endsWith(SIG, ignoreCase = true)

    /**
     * Pair by name inside each folder: `X` goes with `X.sig`. An exact name match wins; failing
     * that, a single file whose name differs only by case is taken (two such files are ambiguous,
     * so the signature stays unplaced). A file with no signature and a signature with no file
     * each get their own row. The result is in path order of the file (or lone signature).
     */
    fun <T> pair(entries: List<BatchEntry<T>>): List<VerifyPair<T>> {
        val out = ArrayList<VerifyPair<T>>()
        for ((_, folder) in entries.groupBy { it.dirs }) {
            val signatureOf = HashMap<BatchEntry<T>, BatchEntry<T>>()
            val usedAsSignature = HashSet<BatchEntry<T>>()
            val orphans = ArrayList<BatchEntry<T>>()

            for (sig in folder.filter { isSignatureName(it.name) }) {
                val stem = sig.name.dropLast(SIG.length)
                val exact = folder.firstOrNull { it !== sig && it.name == stem && it !in signatureOf }
                val target = exact ?: folder
                    .filter { it !== sig && it.name.equals(stem, ignoreCase = true) && it !in signatureOf }
                    .singleOrNull()
                if (target != null) {
                    signatureOf[target] = sig
                    usedAsSignature.add(sig)
                } else {
                    orphans.add(sig)
                }
            }

            for (entry in folder) {
                val sig = signatureOf[entry]
                when {
                    sig != null -> out.add(VerifyPair.Signed(entry, sig))
                    entry in usedAsSignature -> Unit
                    entry in orphans -> out.add(VerifyPair.OrphanSignature(entry))
                    else -> out.add(VerifyPair.NoSignature(entry))
                }
            }
        }
        return out.sortedBy { it.entry.displayPath }
    }
}
