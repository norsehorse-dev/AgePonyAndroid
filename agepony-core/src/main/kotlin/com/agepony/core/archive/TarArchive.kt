package com.agepony.core.archive

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.io.SequenceInputStream
import java.util.Enumeration

/**
 * Compact USTAR tar, used to bundle multiple files into a single payload before age
 * encryption (so a multi-file encrypt produces one `.tar.age`).
 *
 * "Compact" means the archive is exactly the entry blocks followed by the two zero blocks
 * that mark end-of-archive, with no padding out to a 10240-byte record. Headers use fixed
 * fields (mode 0644, uid/gid 0, empty uname/gname, mtime defaulting to 0) so the same set
 * of files always produces the same bytes, matching the iOS reference archive. Standard
 * tar tools extract it normally.
 *
 * [create] / [extract] hold the whole archive in memory. [writeEntry] / [finish] and
 * [forEachEntry] are the bounded-memory equivalents for files: they copy one 64 KiB buffer at
 * a time and produce byte-identical archives for the same entries.
 *
 * Folder archives (5.3.0) add paths and directories. The writer follows one set of rules shared
 * with the iOS app:
 *   - a path of 100 bytes or less goes in the `name` field alone, exactly as before;
 *   - a longer path is split at a `/` into `prefix` (at most 155 bytes) and `name` (at most
 *     100), at the last `/` where both halves fit;
 *   - a path that cannot be split that way gets a pax extended header (typeflag `x`, one
 *     `path` record) ahead of its entry, whose own header carries a cut-down name;
 *   - a directory is its own entry: typeflag `5`, path ending in `/`, size 0, mode 0755.
 *
 * There are two readers. [parseHeaderBlock], [extract], [forEachEntry] and [looksLikeTar] are
 * the strict ones: regular files with short names only. AgePony's own wrappers (the signed
 * bundle, the named bundle, the key transfer bundle) and the flat multi-file bundle use them.
 * [forEachPathEntry], [extractPaths] and [startsPathArchive] read folder archives: prefix
 * paths, pax `path` records, GNU long names and directory entries. Neither reader accepts
 * links or devices, and neither decides where an entry may be written: a path is handed over
 * as the archive states it.
 */
object TarArchive {
    class TarException(message: String, cause: Throwable? = null) : Exception(message, cause)

    class Entry(val name: String, val data: ByteArray)

    private const val BLOCK = 512
    private const val NAME_MAX = 100
    private const val PREFIX_MAX = 155
    private const val MODE_0644 = 420L // 0o644
    private const val MODE_0755 = 493L // 0o755
    private const val PAX_HEADER_NAME = "PaxHeader"

    /** Longest pax or GNU long-name block the path reader will hold in memory. */
    private const val MAX_EXTENSION_BYTES = 1 shl 20
    private const val COPY_BUFFER = 64 * 1024

    /** USTAR block size. Public because streaming readers have to buffer exactly one header. */
    const val BLOCK_SIZE = BLOCK

    /** Largest entry a USTAR 12-byte octal size field can express: 8^11 - 1, just under 8 GiB. */
    const val MAX_ENTRY_SIZE = 8589934591L

    fun create(entries: List<Entry>, mtime: Long = 0L): ByteArray {
        val out = ByteArrayOutputStream()
        for (e in entries) writeEntry(out, e.name, e.data, mtime)
        finish(out)
        return out.toByteArray()
    }

    // --- Streaming write ---

    /** Append one whole-buffer entry to [out]. Same bytes as the matching [create] entry. */
    fun writeEntry(out: OutputStream, name: String, data: ByteArray, mtime: Long = 0L) {
        out.write(headers(name, data.size.toLong(), mtime, directory = false))
        out.write(data)
        writePadding(out, data.size.toLong())
    }

    /**
     * Append one entry whose contents are streamed from [data], without ever holding the entry
     * in memory. [size] must be the exact byte count: USTAR writes the size into the header
     * before the data, so it cannot be discovered while copying.
     *
     * Throws [TarException] if [data] ends early. When [strict] is true (the default) it also
     * reads one byte past the entry to catch a stream that holds more than [size] bytes, which
     * would silently truncate the archived file; pass false when [data] carries further entries
     * and its position must be preserved.
     */
    fun writeEntry(
        out: OutputStream,
        name: String,
        size: Long,
        data: InputStream,
        mtime: Long = 0L,
        strict: Boolean = true,
    ) {
        if (size < 0) throw TarException("entry '$name' has negative size $size")
        if (size > MAX_ENTRY_SIZE) throw TarException("entry '$name' is too large for USTAR: $size bytes")
        out.write(headers(name, size, mtime, directory = false))
        val buf = ByteArray(COPY_BUFFER)
        var written = 0L
        while (written < size) {
            val want = minOf(buf.size.toLong(), size - written).toInt()
            val r = data.read(buf, 0, want)
            if (r < 0) {
                throw TarException("entry '$name' ended after $written bytes, header declared $size")
            }
            out.write(buf, 0, r)
            written += r
        }
        if (strict && data.read() >= 0) {
            throw TarException("entry '$name' has more than the declared $size bytes")
        }
        writePadding(out, size)
    }

    /** Append a directory entry for [path] (a trailing `/` is added when missing). */
    fun writeDirectory(out: OutputStream, path: String, mtime: Long = 0L) {
        out.write(headers(directoryPath(path), 0L, mtime, directory = true))
    }

    /** Write the two zero blocks that end an archive. Call once, after the last entry. */
    fun finish(out: OutputStream) {
        out.write(ByteArray(BLOCK * 2))
    }

    // --- Streaming source ---

    /**
     * One entry of a streamed archive. [open] is called only when the entry is reached, so a
     * hundred-file archive never has a hundred files open at once, and [size] must be that
     * entry's exact byte count.
     */
    class StreamEntry private constructor(
        val name: String,
        val size: Long,
        val isDirectory: Boolean,
        val open: () -> InputStream,
    ) {
        constructor(name: String, size: Long, open: () -> InputStream) : this(name, size, false, open)

        companion object {
            /** A directory entry (5.3.0). [path] gets a trailing `/` when it has none. */
            fun directory(path: String): StreamEntry =
                StreamEntry(directoryPath(path), 0L, true) { ByteArrayInputStream(ByteArray(0)) }
        }
    }

    /**
     * Present [entries] as a single readable archive, without building it anywhere. This is the
     * pull-shaped counterpart of [writeEntry]: `Age.encryptStream` reads its plaintext from an
     * `InputStream`, so a multi-file encrypt needs the tar to be readable rather than writable.
     * Produces exactly the bytes [create] would for the same entries.
     */
    fun source(entries: List<StreamEntry>, mtime: Long = 0L): InputStream {
        for (e in entries) {
            if (e.size < 0) throw TarException("entry '${e.name}' has negative size ${e.size}")
            if (e.size > MAX_ENTRY_SIZE) throw TarException("entry '${e.name}' is too large for USTAR: ${e.size} bytes")
        }
        return SequenceInputStream(TarPartEnumeration(entries, mtime))
    }

    /**
     * Exact length of the archive [source] will produce for [entries], without producing it.
     * Sign-and-encrypt of a multi-file bundle needs this: the signed bundle's tar header has to
     * declare the inner archive's size before the inner archive exists.
     */
    fun sizeOf(entries: List<StreamEntry>): Long {
        var total = 0L
        for (e in entries) {
            total += headerLength(e.name) + e.size + ((BLOCK - e.size % BLOCK) % BLOCK)
        }
        return total + BLOCK * 2
    }

    /** Header, payload, padding for each entry in turn, then the end-of-archive blocks. */
    private class TarPartEnumeration(
        private val entries: List<StreamEntry>,
        private val mtime: Long,
    ) : Enumeration<InputStream> {
        private var index = 0
        private var part = 0 // 0 header, 1 payload, 2 padding
        private var exhausted = false

        override fun hasMoreElements(): Boolean = !exhausted

        override fun nextElement(): InputStream {
            if (index >= entries.size) {
                exhausted = true
                return ByteArrayInputStream(ByteArray(BLOCK * 2))
            }
            val e = entries[index]
            return when (part) {
                0 -> {
                    part = 1
                    ByteArrayInputStream(TarArchive.headers(e.name, e.size, mtime, e.isDirectory))
                }
                1 -> {
                    part = 2
                    ExactSizeInputStream(e.open(), e.size, e.name)
                }
                else -> {
                    part = 0
                    index++
                    ByteArrayInputStream(ByteArray(((BLOCK - e.size % BLOCK) % BLOCK).toInt()))
                }
            }
        }
    }

    /**
     * Reads exactly [size] bytes from [src] and refuses to silently do otherwise: a file that
     * shrank between the size query and the read would otherwise produce a corrupt archive.
     */
    private class ExactSizeInputStream(
        private val src: InputStream,
        private val size: Long,
        private val name: String,
    ) : InputStream() {
        private var read = 0L

        override fun read(): Int {
            if (read >= size) return endOfEntry()
            val b = src.read()
            if (b < 0) return endOfEntry()
            read++
            return b
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (read >= size) return endOfEntry()
            val want = minOf(len.toLong(), size - read).toInt()
            if (want == 0) return 0
            val r = src.read(b, off, want)
            if (r < 0) return endOfEntry()
            read += r
            return r
        }

        override fun close() = src.close()

        private fun endOfEntry(): Int {
            if (read != size) {
                throw TarException("entry '$name' ended after $read bytes, header declared $size")
            }
            return -1
        }
    }

    fun extract(archive: ByteArray): List<Entry> {
        if (archive.size % BLOCK != 0) throw TarException("tar size is not a multiple of 512")
        val entries = ArrayList<Entry>()
        var off = 0
        while (off + BLOCK <= archive.size) {
            val headerBlock = archive.copyOfRange(off, off + BLOCK)
            if (headerBlock.all { it.toInt() == 0 }) break // end-of-archive marker
            val info = parseHeaderBlock(headerBlock) ?: break
            val name = info.name
            off += BLOCK
            // Compare as Long: an entry over 2 GiB used to be truncated by toInt() into a
            // small or negative size, so a header could claim one size and extract another.
            if (info.size > (archive.size - off).toLong()) throw TarException("entry '$name' size exceeds archive")
            val size = info.size.toInt()
            entries.add(Entry(name, archive.copyOfRange(off, off + size)))
            off += ((size + BLOCK - 1) / BLOCK) * BLOCK
        }
        return entries
    }

    // --- Streaming read ---

    /** What a header block declares. */
    class HeaderInfo(val name: String, val size: Long)

    /**
     * Read one 512-byte header block. Returns null for the all-zero end-of-archive marker, and
     * throws [TarException] for anything that is not a valid USTAR header, which is how a reader
     * decides that a stream is not a tar at all.
     *
     * Only regular-file entries are accepted (typeflag '0', or NUL from pre-POSIX tars), and only
     * the 100-byte name field is read. That is all AgePony's wrappers and its flat multi-file
     * bundle hold. Directories, links, devices and pax or GNU extension headers would otherwise
     * be extracted as if their header data were file contents. Folder archives go through
     * [forEachPathEntry] instead.
     */
    fun parseHeaderBlock(block: ByteArray): HeaderInfo? {
        if (block.size != BLOCK) throw TarException("header block must be $BLOCK bytes, got ${block.size}")
        if (block.all { it.toInt() == 0 }) return null
        verifyChecksum(block)
        val name = readString(block, 0, NAME_MAX)
        val typeflag = block[156].toInt() and 0xff
        if (typeflag != '0'.code && typeflag != 0) {
            throw TarException("entry '$name' is not a regular file (typeflag '${typeflag.toChar()}')")
        }
        val size = readOctal(block, 124, 12)
        if (size < 0) throw TarException("entry '$name' has negative size")
        return HeaderInfo(name, size)
    }

    /**
     * True if [firstBlock] begins with a valid USTAR header. A cheap way to tell whether a
     * decrypted payload is a tar bundle worth offering to extract, without reading the whole
     * archive. Needs at least [BLOCK_SIZE] bytes; fewer, the all-zero marker, or a non-tar
     * payload all return false.
     */
    fun looksLikeTar(firstBlock: ByteArray): Boolean {
        if (firstBlock.size < BLOCK) return false
        return try {
            parseHeaderBlock(firstBlock.copyOfRange(0, BLOCK)) != null
        } catch (_: TarException) {
            false
        }
    }

    /**
     * Walk [input] entry by entry without materializing the archive. [handler] receives each
     * entry's name, size, and a stream bounded to that entry's bytes; whatever the handler
     * leaves unread is skipped before the next entry. The handler must not close the stream it
     * is given, and must not use it after returning.
     *
     * Stops at the end-of-archive marker, or at end of input for an archive that was truncated
     * after a complete entry (which [extract] also tolerates).
     */
    fun forEachEntry(input: InputStream, handler: (name: String, size: Long, data: InputStream) -> Unit) {
        while (true) {
            val headerBlock = ByteArray(BLOCK)
            val got = readFully(input, headerBlock, BLOCK)
            if (got == 0) return                      // clean end of input
            if (got < BLOCK) throw TarException("truncated tar header (got $got of $BLOCK bytes)")
            val info = parseHeaderBlock(headerBlock) ?: return   // end-of-archive marker

            val bounded = BoundedInputStream(input, info.size)
            handler(info.name, info.size, bounded)
            bounded.drain(info.name)
            skipFully(input, (BLOCK - info.size % BLOCK) % BLOCK, info.name)
        }
    }

    /** Reads one entry's bytes and no more; unread bytes are skipped by [forEachEntry]. */
    private class BoundedInputStream(private val src: InputStream, private var remaining: Long) : InputStream() {
        override fun read(): Int {
            if (remaining <= 0) return -1
            val b = src.read()
            if (b >= 0) remaining--
            return b
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (remaining <= 0) return -1
            val want = minOf(len.toLong(), remaining).toInt()
            val r = src.read(b, off, want)
            if (r > 0) remaining -= r
            return r
        }

        // What can be read without blocking, never the declared entry size: readBytes() sizes
        // its first buffer from available(), so reporting a hostile 4 GiB size here allocated
        // it up front and ran out of memory.
        override fun available(): Int = minOf(remaining, src.available().toLong()).toInt()

        /** Consume whatever the handler left behind, so the next header lines up. */
        fun drain(name: String) {
            if (remaining > 0) TarArchive.skipFully(src, remaining, name)
            remaining = 0
        }

        override fun close() { /* the underlying archive stream outlives this entry */ }
    }

    // --- Folder archives: the path reader (5.3.0) ---

    /** One entry of a folder archive, with its path as the archive states it. */
    class PathEntry(val path: String, val isDirectory: Boolean, val size: Long)

    /**
     * Walk a folder archive entry by entry. Unlike [forEachEntry] this reads USTAR prefix paths,
     * pax `path` and `size` records, GNU long names and directory entries, so it takes archives
     * made by tar on a computer as well as by AgePony on either platform. A directory arrives
     * with size 0 and an empty stream. Links, devices and anything else stop the read.
     *
     * Paths are not checked here. An archive can name `../x` or `/etc/x`, and whoever writes
     * entries to storage has to refuse those.
     */
    fun forEachPathEntry(input: InputStream, handler: (entry: PathEntry, data: InputStream) -> Unit) {
        var pendingPath: String? = null
        var pendingSize: Long? = null
        while (true) {
            val block = ByteArray(BLOCK)
            val got = readFully(input, block, BLOCK)
            if (got == 0) break
            if (got < BLOCK) throw TarException("truncated tar header (got $got of $BLOCK bytes)")
            if (block.all { it.toInt() == 0 }) break
            verifyChecksum(block)
            val headerName = readString(block, 0, NAME_MAX)
            val headerSize = readOctal(block, 124, 12)
            if (headerSize < 0) throw TarException("entry '$headerName' has negative size")
            when (val typeflag = (block[156].toInt() and 0xff).toChar()) {
                'x' -> {
                    val records = paxRecords(readExtension(input, headerSize, headerName))
                    records["path"]?.let { pendingPath = it }
                    records["size"]?.let {
                        pendingSize = it.toLongOrNull() ?: throw TarException("pax size record is not a number")
                    }
                }
                'g' -> {
                    skipFully(input, headerSize, headerName)
                    skipFully(input, (BLOCK - headerSize % BLOCK) % BLOCK, headerName)
                }
                'L' -> {
                    val raw = readExtension(input, headerSize, headerName)
                    var end = raw.size
                    while (end > 0 && raw[end - 1].toInt() == 0) end--
                    pendingPath = String(raw, 0, end, Charsets.UTF_8)
                }
                '0', '\u0000', '5' -> {
                    val path = pendingPath ?: headerPath(block, headerName)
                    val size = pendingSize ?: headerSize
                    pendingPath = null
                    pendingSize = null
                    if (path.isEmpty()) throw TarException("entry has an empty name")
                    if (size < 0) throw TarException("entry '$path' has negative size")
                    val directory = typeflag == '5' || path.endsWith("/")
                    if (directory) {
                        handler(PathEntry(path, true, 0L), ByteArrayInputStream(ByteArray(0)))
                        // A directory has no data, but skip any a careless writer declared.
                        skipFully(input, size, path)
                    } else {
                        val bounded = BoundedInputStream(input, size)
                        handler(PathEntry(path, false, size), bounded)
                        bounded.drain(path)
                    }
                    skipFully(input, (BLOCK - size % BLOCK) % BLOCK, path)
                }
                else -> throw TarException("entry '$headerName' is not a file or a folder (typeflag '$typeflag')")
            }
        }
        if (pendingPath != null || pendingSize != null) {
            throw TarException("tar ends after an extended header with no entry")
        }
    }

    /** [forEachPathEntry] over an archive held in memory. Each entry comes with its bytes. */
    fun extractPaths(archive: ByteArray): List<Pair<PathEntry, ByteArray>> {
        val out = ArrayList<Pair<PathEntry, ByteArray>>()
        forEachPathEntry(ByteArrayInputStream(archive)) { entry, data -> out.add(entry to data.readBytes()) }
        return out
    }

    /**
     * True if [firstBlock] opens an archive [forEachPathEntry] can read: a valid header for a
     * file, a directory, or a pax or GNU long-name block. [looksLikeTar] stays the test for the
     * strict reader.
     */
    fun startsPathArchive(firstBlock: ByteArray): Boolean {
        if (firstBlock.size < BLOCK) return false
        val block = firstBlock.copyOfRange(0, BLOCK)
        if (block.all { it.toInt() == 0 }) return false
        return try {
            verifyChecksum(block)
            readOctal(block, 124, 12) >= 0 &&
                (block[156].toInt() and 0xff).toChar() in setOf('0', '\u0000', '5', 'x', 'g', 'L')
        } catch (_: TarException) {
            false
        }
    }

    /** The path a header states by itself: `prefix/name` for POSIX ustar, else the name. */
    private fun headerPath(block: ByteArray, name: String): String {
        val posix = String(block, 257, 6, Charsets.ISO_8859_1) == "ustar\u0000"
        if (!posix) return name
        val prefix = readString(block, 345, PREFIX_MAX)
        return if (prefix.isEmpty()) name else "$prefix/$name"
    }

    /** Read a pax or GNU long-name block whole, with its padding. */
    private fun readExtension(input: InputStream, size: Long, name: String): ByteArray {
        if (size > MAX_EXTENSION_BYTES) throw TarException("extended header '$name' is too large: $size bytes")
        val data = ByteArray(size.toInt())
        if (readFully(input, data, data.size) < data.size) throw TarException("truncated tar: extended header '$name' ended early")
        skipFully(input, (BLOCK - size % BLOCK) % BLOCK, name)
        return data
    }

    /** Parse pax records (`<length> <key>=<value>\n`). A later record for a key wins. */
    private fun paxRecords(data: ByteArray): Map<String, String> {
        val out = HashMap<String, String>()
        var pos = 0
        while (pos < data.size) {
            if (data[pos].toInt() == 0) break // padding inside the declared size
            var space = pos
            while (space < data.size && data[space] != ' '.code.toByte()) space++
            if (space >= data.size || space == pos || space - pos > 9) throw TarException("malformed pax record")
            val length = String(data, pos, space - pos, Charsets.US_ASCII).toIntOrNull()
                ?: throw TarException("malformed pax record length")
            val end = pos + length
            if (length < space - pos + 3 || end > data.size || data[end - 1] != '\n'.code.toByte()) {
                throw TarException("malformed pax record")
            }
            var eq = space + 1
            while (eq < end - 1 && data[eq] != '='.code.toByte()) eq++
            if (eq >= end - 1) throw TarException("malformed pax record")
            val key = String(data, space + 1, eq - space - 1, Charsets.UTF_8)
            out[key] = String(data, eq + 1, end - 1 - eq - 1, Charsets.UTF_8)
            pos = end
        }
        return out
    }

    // --- Internals ---

    private fun writePadding(out: OutputStream, size: Long) {
        val pad = ((BLOCK - size % BLOCK) % BLOCK).toInt()
        if (pad > 0) out.write(ByteArray(pad))
    }

    private fun readFully(input: InputStream, buf: ByteArray, n: Int): Int {
        var off = 0
        while (off < n) {
            val r = input.read(buf, off, n - off)
            if (r < 0) break
            off += r
        }
        return off
    }

    private fun skipFully(input: InputStream, count: Long, name: String) {
        var left = count
        val scratch = ByteArray(minOf(count, COPY_BUFFER.toLong()).coerceAtLeast(1L).toInt())
        while (left > 0) {
            val skipped = input.skip(left)
            if (skipped > 0) { left -= skipped; continue }
            val want = minOf(left, scratch.size.toLong()).toInt()
            val r = input.read(scratch, 0, want)
            if (r < 0) throw TarException("truncated tar: entry '$name' ended early")
            left -= r
        }
    }

    /** [path] with exactly one trailing `/`. */
    private fun directoryPath(path: String): String = path.trimEnd('/') + "/"

    /**
     * Everything that goes ahead of an entry's data: one header block, or for a path that fits
     * neither the name field nor a prefix split, a pax header, its record and then the header.
     */
    private fun headers(path: String, size: Long, mtime: Long, directory: Boolean): ByteArray {
        val bytes = path.toByteArray(Charsets.UTF_8)
        if (bytes.isEmpty()) throw TarException("entry has an empty name")
        if (size > MAX_ENTRY_SIZE) throw TarException("entry '$path' is too large for USTAR: $size bytes")
        if (bytes.size <= NAME_MAX) return headerBlock(bytes, null, size, mtime, typeflagFor(directory))
        val split = prefixSplit(bytes)
        if (split >= 0) {
            return headerBlock(
                bytes.copyOfRange(split + 1, bytes.size),
                bytes.copyOfRange(0, split),
                size,
                mtime,
                typeflagFor(directory),
            )
        }
        val record = paxRecord("path", path)
        val out = ByteArrayOutputStream()
        out.write(headerBlock(PAX_HEADER_NAME.toByteArray(Charsets.US_ASCII), null, record.size.toLong(), mtime, 'x'))
        out.write(record)
        writePadding(out, record.size.toLong())
        out.write(headerBlock(shortName(path, directory), null, size, mtime, typeflagFor(directory)))
        return out.toByteArray()
    }

    /** Length of what [headers] writes for [path], without building it. */
    private fun headerLength(path: String): Long {
        val bytes = path.toByteArray(Charsets.UTF_8)
        if (bytes.size <= NAME_MAX || prefixSplit(bytes) >= 0) return BLOCK.toLong()
        val record = paxRecord("path", path).size.toLong()
        return BLOCK + record + ((BLOCK - record % BLOCK) % BLOCK) + BLOCK
    }

    private fun typeflagFor(directory: Boolean): Char = if (directory) '5' else '0'

    /**
     * Where to cut a path longer than the name field: the index of the last `/` that leaves at
     * most 155 bytes before it and between 1 and 100 after it. -1 when no `/` does.
     */
    private fun prefixSplit(path: ByteArray): Int {
        var i = minOf(PREFIX_MAX, path.size - 2)
        while (i >= 1) {
            if (path[i] == '/'.code.toByte() && path.size - i - 1 <= NAME_MAX) return i
            i--
        }
        return -1
    }

    /** One pax record: `<length> <key>=<value>\n`, where length counts the whole record. */
    private fun paxRecord(key: String, value: String): ByteArray {
        val body = " $key=$value\n".toByteArray(Charsets.UTF_8)
        var length = body.size + 1
        while (length.toString().length + body.size != length) length = length.toString().length + body.size
        return length.toString().toByteArray(Charsets.US_ASCII) + body
    }

    /**
     * The name an entry's own header carries when its real path travels in a pax record: the
     * last path component, cut to fit on a character boundary. Readers that follow pax never
     * look at it.
     */
    private fun shortName(path: String, directory: Boolean): ByteArray {
        val leaf = path.trimEnd('/').substringAfterLast('/').ifEmpty { "entry" }
        val room = if (directory) NAME_MAX - 1 else NAME_MAX
        var bytes = leaf.toByteArray(Charsets.UTF_8)
        if (bytes.size > room) {
            var end = room
            while (end > 0 && (bytes[end].toInt() and 0xC0) == 0x80) end--
            bytes = bytes.copyOfRange(0, end)
        }
        return if (directory) bytes + '/'.code.toByte() else bytes
    }

    private fun headerBlock(name: ByteArray, prefix: ByteArray?, size: Long, mtime: Long, typeflag: Char): ByteArray {
        if (name.size > NAME_MAX) throw TarException("name too long for USTAR (max 100)")
        val h = ByteArray(BLOCK)
        System.arraycopy(name, 0, h, 0, name.size)
        writeOctal(h, 100, 8, if (typeflag == '5') MODE_0755 else MODE_0644) // mode
        writeOctal(h, 108, 8, 0)               // uid
        writeOctal(h, 116, 8, 0)               // gid
        writeOctal(h, 124, 12, size)           // size
        writeOctal(h, 136, 12, mtime)          // mtime
        for (i in 148..155) h[i] = ' '.code.toByte() // checksum field as spaces for summing
        h[156] = typeflag.code.toByte()        // typeflag
        val magic = "ustar".toByteArray(Charsets.US_ASCII)
        System.arraycopy(magic, 0, h, 257, magic.size) // "ustar\0"
        h[263] = '0'.code.toByte()             // version "00"
        h[264] = '0'.code.toByte()
        if (prefix != null) System.arraycopy(prefix, 0, h, 345, prefix.size)
        writeChecksum(h)
        return h
    }

    private fun writeChecksum(h: ByteArray) {
        var sum = 0
        for (b in h) sum += b.toInt() and 0xff
        val cs = Integer.toOctalString(sum).padStart(6, '0')
        if (cs.length > 6) throw TarException("checksum overflow")
        for (i in 0 until 6) h[148 + i] = cs[i].code.toByte()
        h[154] = 0                              // null
        h[155] = ' '.code.toByte()              // space
    }

    private fun verifyChecksum(header: ByteArray) {
        val stored = readOctal(header, 148, 8)
        val calc = header.copyOf()
        for (i in 148..155) calc[i] = ' '.code.toByte()
        var sum = 0L
        for (b in calc) sum += (b.toInt() and 0xff)
        if (sum != stored) throw TarException("tar header checksum mismatch")
    }

    private fun writeOctal(buf: ByteArray, off: Int, fieldLen: Int, value: Long) {
        val digits = fieldLen - 1
        val s = java.lang.Long.toOctalString(value).padStart(digits, '0')
        if (s.length > digits) throw TarException("octal field overflow for value $value")
        for (i in 0 until digits) buf[off + i] = s[i].code.toByte()
        buf[off + digits] = 0
    }

    private fun readOctal(buf: ByteArray, off: Int, len: Int): Long {
        val sb = StringBuilder()
        for (i in off until off + len) {
            val c = buf[i].toInt() and 0xff
            if (c == 0 || c == ' '.code) {
                if (sb.isNotEmpty()) break else continue
            }
            sb.append(c.toChar())
        }
        if (sb.isEmpty()) return 0
        return sb.toString().toLongOrNull(8)
            ?: throw TarException("tar header has a non-octal numeric field at offset $off")
    }

    private fun readString(buf: ByteArray, off: Int, len: Int): String {
        var end = off
        while (end < off + len && buf[end].toInt() != 0) end++
        return String(buf, off, end - off, Charsets.UTF_8)
    }
}
