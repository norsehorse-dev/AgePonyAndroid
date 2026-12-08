package com.agepony.app.batch

import com.agepony.core.archive.NamedBundle
import com.agepony.core.archive.SignedBundle
import com.agepony.core.archive.TarArchive
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.io.PipedInputStream
import java.io.PipedOutputStream

//
// Extract an archive into a folder as it decrypts (5.3.0). The decrypt pushes plaintext into
// an OutputStream; a tar reader pulls from an InputStream. [Sink] joins the two with a pipe and
// a reader thread, so entries land in the destination while the file is still being decrypted
// and no .tar is ever written to storage.
//
// Plain Kotlin: where entries go is behind [Target], so the path rules and the pipe are
// host-testable.
//

object FolderUnpack {

    /**
     * Plaintext the probe needs to see whether a file is an archive: one block for a bare tar,
     * and past a wrapper's marker entry (its manifest is at most 4096 bytes) for a wrapped one.
     */
    const val PEEK_BYTES = 8192

    /** An entry whose path would land outside the destination, or names nothing. */
    class Refused(val path: String) : IOException("archive entry is not allowed: $path")

    /** Where entries go. [dirs] is the folder path inside the archive, already checked. */
    interface Target {
        fun directory(dirs: List<String>)
        fun file(dirs: List<String>, name: String, data: InputStream)
    }

    /**
     * An entry's path as folder names to create under the destination. Refuses an absolute
     * path and any `..`, so nothing is ever written outside the folder the user picked. `.`
     * and doubled slashes are dropped.
     */
    fun components(path: String): List<String> {
        if (path.startsWith("/") || path.startsWith("\\") || path.contains('\u0000')) throw Refused(path)
        val out = ArrayList<String>()
        for (part in path.split('/')) {
            if (part.isEmpty() || part == ".") continue
            if (part == "..") throw Refused(path)
            out.add(part)
        }
        if (out.isEmpty()) throw Refused(path)
        return out
    }

    /**
     * True when a plaintext starting with [prefix] is an archive [Sink] can extract: a folder
     * archive or a flat multi-file bundle, bare or as the payload of a signed bundle, or of a
     * named bundle when [passphraseFile] (the only files that carry one). The decrypt strips
     * those wrappers on the way past, so what reaches the sink is the archive itself.
     */
    fun startsArchive(prefix: ByteArray, passphraseFile: Boolean): Boolean {
        val block = TarArchive.BLOCK_SIZE
        if (prefix.size < block) return false
        val first = try {
            TarArchive.parseHeaderBlock(prefix.copyOf(block))
        } catch (_: TarArchive.TarException) {
            null
        }
        val wrapped = first != null &&
            (first.name == SignedBundle.MARKER || (passphraseFile && first.name == NamedBundle.MARKER))
        if (first == null || !wrapped) return TarArchive.startsPathArchive(prefix.copyOf(block))
        // Marker header, its manifest padded to a block, the payload's header, then the payload.
        val manifest = first.size
        if (manifest < 0 || manifest > PEEK_BYTES) return false
        val start = block + manifest.toInt() + ((block - manifest.toInt() % block) % block) + block
        if (prefix.size < start + block) return false
        return TarArchive.startsPathArchive(prefix.copyOfRange(start, start + block))
    }

    /**
     * The stream a decrypt writes its plaintext into. A reader thread takes the same bytes as a
     * tar and hands each entry to [target]. Call [finish] once the decrypt is done; it waits for
     * the reader and rethrows whatever stopped it. After a failed decrypt call [abort] instead.
     * Closing the stream does nothing, so a caller's `use` can't cut the archive short.
     */
    class Sink(private val target: Target) : OutputStream() {
        private val pipeIn = PipedInputStream(PIPE_BUFFER)
        private val pipeOut = PipedOutputStream(pipeIn)

        @Volatile
        private var failure: Throwable? = null

        @Volatile
        private var files = 0

        private val reader = Thread({
            try {
                TarArchive.forEachPathEntry(pipeIn) { entry, data ->
                    val parts = components(entry.path)
                    if (entry.isDirectory) {
                        target.directory(parts)
                    } else {
                        target.file(parts.dropLast(1), parts.last(), data)
                        files++
                    }
                }
                // Whatever follows the end-of-archive blocks is read and dropped, so the decrypt
                // never blocks on a full pipe.
                val scratch = ByteArray(8192)
                while (pipeIn.read(scratch) >= 0) { /* drop */ }
            } catch (t: Throwable) {
                failure = t
                try { pipeIn.close() } catch (_: IOException) { }
            }
        }, "agepony-unpack").apply {
            isDaemon = true
            start()
        }

        override fun write(b: Int) = write(byteArrayOf(b.toByte()), 0, 1)

        override fun write(b: ByteArray, off: Int, len: Int) {
            try {
                pipeOut.write(b, off, len)
            } catch (e: IOException) {
                // The reader closed its end: report why it stopped, not that the pipe broke.
                throw failure ?: e
            }
        }

        override fun flush() {
            // Nothing to do: the reader takes bytes as they arrive. PipedOutputStream.flush
            // only wakes it, and a reader that has already stopped would make it throw.
        }

        /** The decrypt is done: let the reader see the end, wait for it, and report. */
        fun finish(): Int {
            try { pipeOut.close() } catch (_: IOException) { }
            reader.join()
            failure?.let { throw it }
            return files
        }

        /**
         * Stop the reader after a failed decrypt. Returns what had already stopped the reader
         * by then, if anything: that is the real cause when the decrypt only failed because its
         * writes were refused. What the reader makes of being cut off here is not reported.
         */
        fun abort(): Throwable? {
            val before = failure
            try { pipeOut.close() } catch (_: IOException) { }
            try { pipeIn.close() } catch (_: IOException) { }
            reader.join(JOIN_MILLIS)
            return before
        }

        private companion object {
            const val PIPE_BUFFER = 256 * 1024
            const val JOIN_MILLIS = 5000L
        }
    }
}
