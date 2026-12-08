package com.agepony.app.batch

import java.io.FilterInputStream
import java.io.IOException
import java.io.InputStream

//
// Encrypt a whole folder (5.3.0): turn a picked folder into the ordered list of tar entries
// that keeps its layout. Plain Kotlin over a handle type T, like the rest of this package, so
// the walk and its refusals are host-testable.
//
// Unlike a batch run, a folder archive is all or nothing. A batch can skip a file and say so;
// an archive that quietly left out a subfolder would look complete and not be. So everything
// that would make the archive partial (a limit reached, a folder that will not list, a file too
// large for a tar entry) fails the walk before a byte is written. The one thing left out on
// purpose is a document with no bytes of its own, and those are handed back by name.
//

object FolderArchive {

    /** The most files one folder archive takes. More than this fails the walk. */
    const val MAX_FILES = 50_000

    /** How deep the folder is followed, the same as a batch walk. Deeper fails the walk. */
    const val MAX_DEPTH = BatchWalk.MAX_DEPTH

    /** Largest file a tar entry can hold: 8^11 - 1 bytes, just under 8 GiB. */
    const val MAX_ENTRY_SIZE = 8589934591L

    /**
     * One thing inside a folder. [size] is null when the provider reports none. [isVirtual]
     * marks a document that has no bytes of its own to read (a cloud document that only
     * exists as an export).
     */
    class Node<T>(
        val handle: T,
        val name: String,
        val size: Long?,
        val isDirectory: Boolean,
        val isVirtual: Boolean = false,
    )

    fun interface Source<T> {
        /** The entries directly inside [dir]. Throws when the folder cannot be listed. */
        fun children(dir: T): List<Node<T>>
    }

    /**
     * One tar entry to write. [path] starts with the picked folder's own name. A directory has
     * no [handle]. [size] is null for a file whose size has to be found by copying it first.
     */
    class Item<T>(val path: String, val isDirectory: Boolean, val handle: T?, val size: Long?)

    class Plan<T>(
        /** The picked folder's name, cleaned up: the archive's top level. */
        val rootName: String,
        /** Entries in the order they are written: a folder, then what is in it, names in byte order. */
        val items: List<Item<T>>,
        /** Paths of documents left out because they have no bytes of their own. */
        val skipped: List<String>,
    ) {
        val fileCount: Int = items.count { !it.isDirectory }

        /** Bytes the walk knows about. Files with no reported size count as nothing here. */
        val knownBytes: Long = items.sumOf { it.size ?: 0L }

        /** The payload's name: what a decrypt gives back. */
        val archiveName: String get() = "$rootName.tar"
    }

    sealed class Refused(message: String) : Exception(message) {
        class TooManyFiles(val limit: Int) : Refused("more than $limit files")
        class TooDeep(val limit: Int) : Refused("nested more than $limit folders deep")
        class FileTooLarge(val path: String) : Refused("a file is too large for a tar entry")
        class Unreadable(val path: String, cause: Throwable) : Refused("a folder could not be listed") {
            init { initCause(cause) }
        }
        class Empty : Refused("no files in the folder")
    }

    /**
     * Walk the folder at [root]. Hidden entries (a name starting with a dot) are skipped, files
     * and folders alike, as in a batch walk. Every folder gets an entry, so empty ones survive
     * the round trip. Two things with the same name in one folder (providers allow it) get
     * `name-1`, `name-2`.
     */
    fun <T> plan(rootName: String, root: T, source: Source<T>): Plan<T> {
        val top = cleanName(rootName).ifEmpty { "folder" }
        val items = ArrayList<Item<T>>()
        val skipped = ArrayList<String>()
        val visited = HashSet<T>()
        var files = 0

        fun visit(dir: T, path: String, depth: Int) {
            if (depth > MAX_DEPTH) throw Refused.TooDeep(MAX_DEPTH)
            items.add(Item(path, isDirectory = true, handle = null, size = null))
            // A folder reached a second time is a provider looping back on itself: listed once.
            if (!visited.add(dir)) return
            val children = try {
                source.children(dir)
            } catch (e: Refused) {
                throw e
            } catch (e: Exception) {
                throw Refused.Unreadable(path, e)
            }
            val used = HashSet<String>()
            val named = children
                .filter { it.name.isNotEmpty() && !it.name.startsWith(".") }
                .map { it to cleanName(it.name) }
                .filter { it.second.isNotEmpty() && !it.second.startsWith(".") }
                .sortedWith { a, b -> compareUtf8(a.second, b.second) }
            for ((child, cleaned) in named) {
                if (child.isVirtual && !child.isDirectory) {
                    skipped.add("$path/$cleaned")
                    continue
                }
                val name = unique(cleaned, used)
                val childPath = "$path/$name"
                if (child.isDirectory) {
                    visit(child.handle, childPath, depth + 1)
                } else {
                    if (++files > MAX_FILES) throw Refused.TooManyFiles(MAX_FILES)
                    val size = child.size?.takeIf { it > 0 }
                    if (size != null && size > MAX_ENTRY_SIZE) throw Refused.FileTooLarge(childPath)
                    items.add(Item(childPath, isDirectory = false, handle = child.handle, size = size))
                }
            }
        }

        visit(root, top, 0)
        if (files == 0) throw Refused.Empty()
        return Plan(top, items, skipped)
    }

    /**
     * A name as one path component: no separators or control characters, and never `.` or `..`.
     * Display names come from a provider, so none of that is taken on trust.
     */
    internal fun cleanName(name: String): String {
        val cleaned = buildString(name.length) {
            for (c in name) append(if (c == '/' || c == '\\' || c.code < 0x20 || c.code == 0x7f) '_' else c)
        }.trim()
        return if (cleaned == "." || cleaned == "..") "" else cleaned
    }

    /** Byte order of the UTF-8 forms, so both platforms write a folder's entries in one order. */
    internal fun compareUtf8(a: String, b: String): Int {
        val x = a.toByteArray(Charsets.UTF_8)
        val y = b.toByteArray(Charsets.UTF_8)
        for (i in 0 until minOf(x.size, y.size)) {
            val c = (x[i].toInt() and 0xff) - (y[i].toInt() and 0xff)
            if (c != 0) return c
        }
        return x.size - y.size
    }

    /** `report.pdf` -> `report-1.pdf` when the name is already taken in this folder. */
    private fun unique(name: String, used: MutableSet<String>): String {
        if (used.add(name)) return name
        val dot = name.lastIndexOf('.')
        val base = if (dot > 0) name.substring(0, dot) else name
        val ext = if (dot > 0) name.substring(dot) else ""
        var i = 1
        while (true) {
            val candidate = "$base-$i$ext"
            if (used.add(candidate)) return candidate
            i++
        }
    }

    /** Thrown while streaming when a file is no longer the size the walk recorded. */
    class ChangedWhileReading(val path: String) : IOException("a file changed while it was being read")

    /**
     * Guards one file of a folder archive against having grown since the walk. The tar reader
     * of an entry stops at the size its header declared, so a longer file would be cut short
     * without a word. When this stream is closed after exactly [size] bytes were read, it looks
     * for one more byte and fails if there is one. A file that shrank is caught by the tar
     * writer itself.
     */
    class SizeChecked(source: InputStream, private val size: Long, private val path: String) : FilterInputStream(source) {
        private var read = 0L
        private var closed = false

        override fun read(): Int {
            val b = super.read()
            if (b >= 0) read++
            return b
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            val r = super.read(b, off, len)
            if (r > 0) read += r
            return r
        }

        override fun skip(n: Long): Long {
            val s = super.skip(n)
            if (s > 0) read += s
            return s
        }

        override fun close() {
            if (closed) return
            closed = true
            val grew = try {
                read == size && super.read() >= 0
            } catch (_: IOException) {
                false
            }
            super.close()
            if (grew) throw ChangedWhileReading(path)
        }
    }
}
