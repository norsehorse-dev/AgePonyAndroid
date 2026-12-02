package com.agepony.core.archive

import com.agepony.core.naming.HiddenName
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream

/**
 * AgePony's "named bundle" (5.2.0, AgePonyiOS #4): how a passphrase file hides its name. age
 * requires an scrypt stanza to stand alone, so a passphrase file can't carry
 * [com.agepony.core.naming.NameStanza]; the name goes inside the encryption in a small USTAR
 * archive instead, and the outer file gets a random name.
 *
 * Entry order:
 *   `.agepony-name`  manifest, exactly `agepony-name/1\nname=<name>\n`
 *   `<name>`         the file itself, under its name cut to the 100-byte USTAR field
 *
 * The manifest is the name AgePony restores. The payload entry's name is only there so
 * `age -d f.age | tar -x` writes the file under its name too.
 *
 * Signed passphrase files don't use this: [SignedBundle] already keeps the name.
 *
 * Byte-for-byte mirror of iOS AgePonyCore `Archive/NamedBundle.swift`.
 */
object NamedBundle {
    const val MARKER = ".agepony-name"
    internal const val VERSION_LINE = "agepony-name/1"
    private const val MANIFEST_PREFIX = "agepony-name/"
    internal const val MAX_MANIFEST = 1024
    private const val TAR_NAME_BYTES = 100

    /** A bundle that identified itself with the marker entry but is wrong after it. */
    sealed class BundleException(message: String) : Exception(message) {
        class Damaged(val reason: String) : BundleException("named bundle is damaged: $reason")
        class UnsupportedVersion(val versionLine: String) : BundleException("unsupported named bundle version '$versionLine'")
        class MissingPayload : BundleException("named bundle has no payload entry")
    }

    /** The manifest for [originalName] (normalized first). */
    fun manifest(originalName: String): ByteArray =
        "$VERSION_LINE\nname=${HiddenName.normalize(originalName)}\n".toByteArray(Charsets.UTF_8)

    /** The payload entry's name inside the tar: the normalized name, cut to fit. */
    fun payloadEntryName(originalName: String): String =
        HiddenName.fit(HiddenName.normalize(originalName), TAR_NAME_BYTES)

    // --- Write ---

    /**
     * The bundle for [payload] as something readable, built lazily as it is read: the pull shape
     * `Age.encryptStream` takes. [payloadSize] must be the payload's exact byte count.
     */
    fun source(originalName: String, payloadSize: Long, payload: InputStream): InputStream =
        TarArchive.source(entries(originalName, payloadSize) { payload })

    /** Bytes [source] will yield. */
    fun sizeOf(originalName: String, payloadSize: Long): Long =
        TarArchive.sizeOf(entries(originalName, payloadSize) { ByteArrayInputStream(ByteArray(0)) })

    /** The whole bundle in memory. For tests and small inputs. */
    fun build(originalName: String, payload: ByteArray): ByteArray =
        TarArchive.create(
            listOf(
                TarArchive.Entry(MARKER, manifest(originalName)),
                TarArchive.Entry(payloadEntryName(originalName), payload),
            )
        )

    private fun entries(originalName: String, payloadSize: Long, payload: () -> InputStream): List<TarArchive.StreamEntry> {
        val m = manifest(originalName)
        return listOf(
            TarArchive.StreamEntry(MARKER, m.size.toLong()) { ByteArrayInputStream(m) },
            TarArchive.StreamEntry(payloadEntryName(originalName), payloadSize, payload),
        )
    }

    // --- Read ---

    /** A parsed bundle. [name] is the manifest name, as sealed: pass it through [SignedBundle.safeFileName]. */
    class Parsed(val name: String, val payload: ByteArray) {
        override fun equals(other: Any?): Boolean =
            other is Parsed && name == other.name && payload.contentEquals(other.payload)

        override fun hashCode(): Int = 31 * name.hashCode() + payload.contentHashCode()

        override fun toString(): String = "Parsed(name=$name, payload[${payload.size}B])"
    }

    /**
     * The bundle read whole, or null if [bytes] isn't a named bundle at all. Throws
     * [BundleException] if the marker is there but the rest is wrong.
     */
    fun parse(bytes: ByteArray): Parsed? {
        val entries = try {
            TarArchive.extract(bytes)
        } catch (_: Exception) {
            return null
        }
        val first = entries.firstOrNull() ?: return null
        if (first.name != MARKER) return null
        if (first.data.size > MAX_MANIFEST) throw BundleException.Damaged("manifest is too large")
        val name = nameFromManifest(first.data)
        if (entries.size < 2) throw BundleException.MissingPayload()
        if (entries.size != 2) throw BundleException.Damaged("more than one payload entry")
        return Parsed(name, entries[1].data)
    }

    /** The name a manifest records. Throws for anything but a well-formed v1 manifest. */
    internal fun nameFromManifest(data: ByteArray): String {
        val text = HiddenName.decodeUtf8(data) ?: throw BundleException.Damaged("manifest is not valid UTF-8")
        val lines = text.split("\n").toMutableList()
        if (lines.lastOrNull() == "") lines.removeAt(lines.size - 1)
        val first = lines.firstOrNull()
        if (first == null || !first.startsWith(MANIFEST_PREFIX)) {
            throw BundleException.Damaged("manifest has no version line")
        }
        if (first != VERSION_LINE) throw BundleException.UnsupportedVersion(first)
        val line = lines.drop(1).firstOrNull { it.startsWith("name=") }
            ?: throw BundleException.Damaged("manifest has no name")
        return line.removePrefix("name=")
    }

    /** Plaintext bytes [peekName] needs: the marker's header block and the largest manifest. */
    const val PEEK_BYTES = TarArchive.BLOCK_SIZE + MAX_MANIFEST

    /**
     * The manifest name from the first bytes of a plaintext, or null when they don't start a
     * named bundle or the manifest can't be read. A damaged bundle is reported by the full
     * decrypt ([UnwrappingSink]), not here: this only lets the save picker offer the real name.
     */
    fun peekName(prefix: ByteArray): String? {
        if (prefix.size < TarArchive.BLOCK_SIZE) return null
        val info = try {
            TarArchive.parseHeaderBlock(prefix.copyOf(TarArchive.BLOCK_SIZE))
        } catch (_: TarArchive.TarException) {
            return null
        } ?: return null
        if (info.name != MARKER || info.size > MAX_MANIFEST) return null
        val end = TarArchive.BLOCK_SIZE + info.size.toInt()
        if (prefix.size < end) return null
        return try {
            nameFromManifest(prefix.copyOfRange(TarArchive.BLOCK_SIZE, end))
        } catch (_: BundleException) {
            null
        }
    }

    // --- Unwrapping sink ---

    /**
     * An [OutputStream] that takes decrypted plaintext and writes only the payload onward when
     * the plaintext is a named bundle. Anything else passes through byte for byte and [result]
     * returns null. Same shape as [SignedBundle.UnwrappingSink]: whether the plaintext is a bundle
     * is only knowable once its first block has arrived.
     *
     * [staysOut], checked when the first block arrives, makes the sink pass everything through.
     * The decrypt path uses it so a signed bundle's payload is never unwrapped: those bytes are
     * what the signature covers. Chain decrypt -> signed sink -> this sink -> file, with
     * `staysOut = { signedSink.isUnwrapping }`.
     *
     * Call [finish] (or [close], which calls it) before [result].
     */
    class UnwrappingSink(
        private val payloadOut: OutputStream,
        /** Set before the first write. See the class KDoc. */
        var staysOut: (() -> Boolean)? = null,
    ) : OutputStream() {

        private enum class Phase { SNIFF, HEADER, DATA, PAD, TRAILING, PASSTHROUGH }
        private enum class Target { MANIFEST, PAYLOAD, SKIP }

        private var phase = Phase.SNIFF
        private val block = ByteArray(TarArchive.BLOCK_SIZE)
        private var blockLen = 0

        private var target = Target.SKIP
        private var dataLeft = 0L
        private var padLeft = 0
        private var entriesSeen = 0
        private var sawPayload = false
        private val manifest = ByteArrayOutputStream()
        private var damage: String? = null
        private var finished = false

        override fun write(b: Int) {
            write(byteArrayOf(b.toByte()), 0, 1)
        }

        override fun write(b: ByteArray, off: Int, len: Int) {
            check(!finished) { "unwrapping sink is already finished" }
            var pos = off
            var left = len
            while (left > 0) {
                when (phase) {
                    Phase.PASSTHROUGH -> {
                        payloadOut.write(b, pos, left)
                        return
                    }
                    Phase.TRAILING -> return
                    Phase.SNIFF, Phase.HEADER -> {
                        val take = minOf(block.size - blockLen, left)
                        System.arraycopy(b, pos, block, blockLen, take)
                        blockLen += take
                        pos += take
                        left -= take
                        if (blockLen == block.size) consumeHeaderBlock()
                    }
                    Phase.DATA -> {
                        val take = minOf(left.toLong(), dataLeft).toInt()
                        route(b, pos, take)
                        pos += take
                        left -= take
                        dataLeft -= take
                        if (dataLeft == 0L) startPadding()
                    }
                    Phase.PAD -> {
                        val take = minOf(left, padLeft)
                        pos += take
                        left -= take
                        padLeft -= take
                        if (padLeft == 0) { phase = Phase.HEADER; blockLen = 0 }
                    }
                }
            }
        }

        override fun flush() = payloadOut.flush()

        /** Settle the final state. Idempotent, and does not close [payloadOut]. */
        fun finish() {
            if (finished) return
            finished = true
            when (phase) {
                Phase.SNIFF -> if (blockLen > 0) {
                    payloadOut.write(block, 0, blockLen)
                    blockLen = 0
                    phase = Phase.PASSTHROUGH
                }
                Phase.HEADER -> if (blockLen > 0) damage = damage ?: "truncated header block"
                Phase.DATA, Phase.PAD -> damage = damage ?: "ended in the middle of an entry"
                Phase.TRAILING, Phase.PASSTHROUGH -> {}
            }
        }

        override fun close() = finish()

        /**
         * The manifest name, or null if the plaintext wasn't a named bundle (every byte then
         * reached [payloadOut] unchanged). Throws [BundleException] for a damaged bundle.
         */
        fun result(): String? {
            check(finished) { "call finish() before result()" }
            if (phase == Phase.PASSTHROUGH || phase == Phase.SNIFF) return null
            damage?.let { throw BundleException.Damaged(it) }
            val name = nameFromManifest(manifest.toByteArray())
            if (!sawPayload) throw BundleException.MissingPayload()
            return name
        }

        private fun consumeHeaderBlock() {
            val first = phase == Phase.SNIFF
            if (first && staysOut?.invoke() == true) {
                becomePassthrough()
                return
            }
            val info = try {
                TarArchive.parseHeaderBlock(block)
            } catch (_: TarArchive.TarException) {
                if (first) { becomePassthrough(); return }
                damage = damage ?: "malformed tar header"
                phase = Phase.TRAILING
                return
            }
            if (info == null) { // end-of-archive marker
                // A plaintext that opens with a zero block is not a bundle: pass it through.
                if (first) { becomePassthrough(); return }
                blockLen = 0
                phase = Phase.TRAILING
                return
            }
            if (first && (info.name != MARKER || info.size > MAX_MANIFEST)) {
                becomePassthrough()
                return
            }
            blockLen = 0
            entriesSeen++
            target = when (entriesSeen) {
                1 -> Target.MANIFEST
                2 -> { sawPayload = true; Target.PAYLOAD }
                else -> {
                    damage = damage ?: "more than one payload entry"
                    Target.SKIP
                }
            }
            dataLeft = info.size
            padLeft = ((TarArchive.BLOCK_SIZE - info.size % TarArchive.BLOCK_SIZE) % TarArchive.BLOCK_SIZE).toInt()
            if (dataLeft > 0) phase = Phase.DATA else startPadding()
        }

        private fun startPadding() {
            if (padLeft > 0) {
                phase = Phase.PAD
            } else {
                phase = Phase.HEADER
                blockLen = 0
            }
        }

        private fun becomePassthrough() {
            phase = Phase.PASSTHROUGH
            if (blockLen > 0) {
                payloadOut.write(block, 0, blockLen)
                blockLen = 0
            }
        }

        private fun route(b: ByteArray, off: Int, len: Int) {
            when (target) {
                Target.PAYLOAD -> payloadOut.write(b, off, len)
                Target.MANIFEST -> if (manifest.size() + len <= MAX_MANIFEST) manifest.write(b, off, len)
                Target.SKIP -> {}
            }
        }
    }
}
