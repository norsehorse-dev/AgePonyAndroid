package com.agepony.core.naming

import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.security.SecureRandom
import java.text.BreakIterator
import java.util.Locale

/**
 * Shared rules for "Hide file name" (5.2.0, AgePonyiOS #4): how a real name is cleaned before
 * it is sealed, how it is shortened to fit, and the random outer name the encrypted file goes
 * out under. [NameStanza] and [com.agepony.core.archive.NamedBundle] both use these, so the two
 * carriers agree on what a name is.
 *
 * "Character" here means a user-perceived character (grapheme cluster), as Swift's `Character`
 * is, so a name is never cut inside an accented letter or a surrogate pair. Mirrors iOS
 * AgePonyCore `Naming/HiddenName.swift`.
 */
object HiddenName {
    /** Longest name, in UTF-8 bytes, either carrier will hold. */
    const val MAX_NAME_BYTES = 254

    /** Hex characters in a random outer name (48 bits). */
    const val OUTER_NAME_HEX_LENGTH = 12

    /**
     * Longest stem, in UTF-8 bytes, a custom outer name keeps before any batch number and
     * `.age` are added. Leaves room under the 200-byte decrypt cap.
     */
    const val MAX_CUSTOM_STEM_BYTES = 190

    private const val AGE_SUFFIX = ".age"
    private const val HEX = "0123456789abcdef"
    private val rng = SecureRandom()

    /**
     * The outer name for an encrypted file whose real name is hidden (5.2.0).
     *
     * [custom] is what the user typed: cleaned like a real name, a trailing `.age` dropped (it
     * is added back), shortened to [MAX_CUSTOM_STEM_BYTES]. Blank means a random name. [index]
     * numbers a batch: "box" becomes "box-1.age", "box-2.age".
     */
    fun outerName(custom: String?, index: Int? = null): String {
        var stem = clean(custom ?: "")
        if (stem.lowercase(Locale.ROOT).endsWith(AGE_SUFFIX)) {
            stem = trimWhitespace(stem.dropLast(AGE_SUFFIX.length))
        }
        if (stem.isEmpty()) return randomOuterName()
        stem = fit(stem, MAX_CUSTOM_STEM_BYTES)
        if (index != null) stem += "-$index"
        return stem + AGE_SUFFIX
    }

    /** A fresh outer name for an encrypted file: 12 random hex characters plus `.age`. */
    fun randomOuterName(): String {
        val bytes = ByteArray(OUTER_NAME_HEX_LENGTH / 2).also { rng.nextBytes(it) }
        val out = StringBuilder(OUTER_NAME_HEX_LENGTH + AGE_SUFFIX.length)
        for (b in bytes) {
            val v = b.toInt() and 0xff
            out.append(HEX[v ushr 4]).append(HEX[v and 0x0f])
        }
        return out.append(AGE_SUFFIX).toString()
    }

    /**
     * The name as it will be sealed: last path component, NUL removed, CR and LF replaced with
     * `_`, trimmed, `file` if nothing is left, then fitted to [MAX_NAME_BYTES].
     */
    fun normalize(name: String): String {
        val cleaned = clean(name)
        return fit(cleaned.ifEmpty { "file" }, MAX_NAME_BYTES)
    }

    /** Last path component, NUL removed, CR and LF replaced with `_`, trimmed. */
    internal fun clean(name: String): String {
        val last = name.split('/').lastOrNull { it.isNotEmpty() } ?: ""
        return trimWhitespace(
            last.replace("\u0000", "").replace('\r', '_').replace('\n', '_')
        )
    }

    /**
     * [name] shortened to at most [maxBytes] UTF-8 bytes. The part before the last dot is cut,
     * on a character boundary, so the extension survives; if the extension alone doesn't leave
     * room, the whole name is cut instead.
     */
    fun fit(name: String, maxBytes: Int): String {
        if (utf8Length(name) <= maxBytes) return name
        val chars = characters(name)
        val dot = chars.lastIndexOf(".")
        if (dot > 0) {
            val ext = chars.subList(dot, chars.size).joinToString("")
            val room = maxBytes - utf8Length(ext)
            if (room >= 1) {
                val base = prefix(chars.subList(0, dot), room)
                if (base.isNotEmpty()) return base + ext
            }
        }
        return prefix(chars, maxBytes).ifEmpty { "file" }
    }

    /** UTF-8 byte count of [s]. */
    internal fun utf8Length(s: String): Int = s.toByteArray(Charsets.UTF_8).size

    /** The longest run of whole [chars], from the start, that fits in [maxBytes]. */
    private fun prefix(chars: List<String>, maxBytes: Int): String {
        val out = StringBuilder()
        var used = 0
        for (ch in chars) {
            val n = utf8Length(ch)
            if (used + n > maxBytes) break
            out.append(ch)
            used += n
        }
        return out.toString()
    }

    /** The longest prefix of [s], in whole characters, that fits in [maxBytes]. */
    internal fun prefix(s: String, maxBytes: Int): String = prefix(characters(s), maxBytes)

    /** [s] split into user-perceived characters. */
    internal fun characters(s: String): List<String> {
        val it = BreakIterator.getCharacterInstance(Locale.ROOT)
        it.setText(s)
        val out = ArrayList<String>()
        var start = it.first()
        var end = it.next()
        while (end != BreakIterator.DONE) {
            out.add(s.substring(start, end))
            start = end
            end = it.next()
        }
        return out
    }

    /** Trims tabs and Unicode space separators (Zs) from both ends, as Swift's `.whitespaces`. */
    internal fun trimWhitespace(s: String): String =
        s.trim { it == '\t' || Character.getType(it) == Character.SPACE_SEPARATOR.toInt() }

    /** Trims Swift's `.whitespacesAndNewlines`: [trimWhitespace]'s set plus U+000A..U+000D, U+0085, U+2028, U+2029. */
    internal fun trimWhitespaceAndNewlines(s: String): String =
        s.trim {
            it == '\t' || it in '\n'..'\r' || it == '\u0085' || it == ' ' || it == ' ' ||
                Character.getType(it) == Character.SPACE_SEPARATOR.toInt()
        }

    /** [len] bytes of [bytes] from [offset] as UTF-8, or null if they are not valid UTF-8. */
    internal fun decodeUtf8(bytes: ByteArray, offset: Int = 0, len: Int = bytes.size - offset): String? =
        try {
            Charsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes, offset, len))
                .toString()
        } catch (_: CharacterCodingException) {
            null
        }
}
