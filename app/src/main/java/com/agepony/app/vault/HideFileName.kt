package com.agepony.app.vault

import com.agepony.core.archive.SignedBundle
import com.agepony.core.naming.HiddenName
import com.agepony.core.naming.NameStanza

//
// "Hide file name" (5.2.0, AgePonyiOS #4): the naming decisions the Files flows make, kept free
// of Android so they can be unit tested. The format itself (name stanza, named bundle, outer
// names) lives in agepony-core; this only decides which of it applies.
//
// Mirrors the naming parts of iOS FileEncryptor.encryptHidingName / decrypt and EncryptFlow.
//

object HideFileName {

    /** Where the real name travels inside the encrypted file. */
    enum class Carrier {
        /** Public-key recipients: an `agepony.com/name` header stanza (signed or not). */
        NAME_STANZA,

        /** Unsigned passphrase file: a named bundle (small tar wrapper) around the file. */
        NAMED_BUNDLE,

        /** Signed passphrase file: the signed bundle already records the name. */
        SIGNED_BUNDLE,
    }

    /** scrypt has to stand alone, so a passphrase file can't take the stanza. */
    fun carrier(usingPassphrase: Boolean, signed: Boolean): Carrier = when {
        !usingPassphrase -> Carrier.NAME_STANZA
        signed -> Carrier.SIGNED_BUNDLE
        else -> Carrier.NAMED_BUNDLE
    }

    /** The name sealed inside: `bundle.tar` for several files in one archive, else the file's own. */
    fun hiddenName(sourceName: String, archive: Boolean): String =
        if (archive) ARCHIVE_NAME else sourceName

    /**
     * Outer name for one output (a single file, or an archive). [custom] is what was typed in
     * "Name on the encrypted file"; blank means 12 random hex characters. `.age` is added.
     */
    fun outerName(custom: String): String = HiddenName.outerName(custom.ifBlank { null })

    /**
     * Outer names for a one-file-each batch, in pick order. Blank [custom] gives every file its
     * own random name; a typed one is numbered: `box-1.age`, `box-2.age`.
     */
    fun batchOuterNames(count: Int, custom: String): List<String> {
        val typed = custom.ifBlank { null }
        return List(count) { i -> if (typed == null) HiddenName.randomOuterName() else HiddenName.outerName(typed, i + 1) }
    }

    /** What a decrypt found out about a hidden name, before anything on disk is renamed. */
    sealed class Found {
        /** The file didn't hide its name. */
        object None : Found() {
            override fun toString(): String = "None"
        }

        /** The file hides its name, but it couldn't be read. The outer name stays. */
        object Unreadable : Found() {
            override fun toString(): String = "Unreadable"
        }

        /** The real name, already made safe to create on disk. */
        data class Name(val safeName: String) : Found()
    }

    /**
     * The hidden name a decrypt recovered, from a passphrase file's named bundle or a key file's
     * name stanza (a file only ever has one of the two). Signed bundles are handled on their own:
     * they always carried a name, so they aren't a "hidden" name.
     *
     * The opened name is cut to [DECRYPT_NAME_MAX_BYTES], keeping its extension, before
     * [SignedBundle.safeFileName] (which counts characters and would cut the extension off). A
     * name that cleans to nothing (empty, `.`, `..`) counts as unreadable.
     */
    fun found(namedBundleName: String?, stanza: NameStanza.Opening): Found {
        val recorded = namedBundleName ?: (stanza as? NameStanza.Opening.Opened)?.name
        if (recorded == null) {
            return if (stanza is NameStanza.Opening.Unreadable) Found.Unreadable else Found.None
        }
        if (SignedBundle.safeFileName(recorded, fallback = "").isEmpty()) return Found.Unreadable
        return Found.Name(SignedBundle.safeFileName(HiddenName.fit(recorded, DECRYPT_NAME_MAX_BYTES)))
    }

    /**
     * Android asks where to save before decrypting. The real name is read from the start of the
     * file first and offered in the picker ([FileEncryptor.peekHiddenName]); when that couldn't be
     * done (a hardware key, which would ask for a second tap) the picker offered the outer name
     * and the real one is put back afterwards by renaming the document. Only when the user kept
     * the name the picker offered: a name they typed themselves wins. A copy the provider already
     * saved as the real name, or as its de-duplicated form, is left alone.
     */
    fun shouldRename(offered: String, saved: String?, restored: String): Boolean =
        saved != null && keptOffered(offered, saved) && !keptOffered(restored, saved)

    /**
     * True when [saved] is [offered], or the copy a provider makes when that name is taken:
     * `scan (1).pdf` for `scan.pdf`, `7f3a9c2e41b8 (2)` for `7f3a9c2e41b8`.
     */
    fun keptOffered(offered: String, saved: String): Boolean {
        if (saved == offered) return true
        val dot = offered.lastIndexOf('.').takeIf { it > 0 } ?: offered.length
        val stem = offered.substring(0, dot)
        val ext = offered.substring(dot)
        if (saved.length <= stem.length + ext.length + 3) return false
        if (!saved.startsWith("$stem (") || !saved.endsWith(")$ext")) return false
        val n = saved.substring(stem.length + 2, saved.length - ext.length - 1)
        return n.isNotEmpty() && n.all { it in '0'..'9' }
    }

    /** What multi-file archive mode seals inside, matching the payload name it has always used. */
    const val ARCHIVE_NAME = "bundle.tar"

    /** Restored names are cut to this many UTF-8 bytes, keeping the extension (iOS FileEncryptor). */
    const val DECRYPT_NAME_MAX_BYTES = 200
}
