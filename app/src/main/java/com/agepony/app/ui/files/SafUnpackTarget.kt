package com.agepony.app.ui.files

import android.content.Context
import android.net.Uri
import android.provider.DocumentsContract
import com.agepony.app.batch.FolderUnpack
import java.io.IOException
import java.io.InputStream

/**
 * Where an extracted archive goes (5.3.0): a folder the user granted, written through the
 * Storage Access Framework. One instance per run.
 *
 * Nothing that is already there is replaced. Every top-level folder of the archive is created
 * new, and the provider numbers it when the name is taken. Files that sit at the top of the
 * archive (a flat multi-file bundle) go into one new folder named [fallbackFolder]. Everything
 * the run made at the top level is remembered, so a run that fails can take it all back.
 */
internal class SafUnpackTarget(
    private val context: Context,
    private val treeUri: Uri,
    private val fallbackFolder: String,
) : FolderUnpack.Target {

    private val known = HashMap<List<String>, Uri>()
    private val created = ArrayList<Uri>()
    private var wrapper: Uri? = null

    /** The name the first top-level folder ended up with, for the result screen. */
    var topName: String? = null
        private set

    override fun directory(dirs: List<String>) {
        folder(dirs)
    }

    override fun file(dirs: List<String>, name: String, data: InputStream) {
        val doc = DocumentsContract.createDocument(context.contentResolver, folder(dirs), SafIo.MIME_OCTET, name)
            ?: throw IOException("couldn't create $name")
        try {
            SafIo.openOutput(context, doc).use { out -> data.copyTo(out, COPY_BUFFER) }
        } catch (t: Throwable) {
            SafIo.discard(context, doc) // no truncated entry left in the folder
            throw t
        }
    }

    /** Remove everything this run created. For a run that failed, or whose signature did. */
    fun removeEverything() {
        created.forEach { SafIo.discard(context, it) }
        created.clear()
        known.clear()
        wrapper = null
    }

    private fun folder(dirs: List<String>): Uri {
        if (dirs.isEmpty()) return wrapperFolder()
        known[dirs]?.let { return it }
        val top = dirs.size == 1
        val parent = if (top) SafTree.root(treeUri) else folder(dirs.dropLast(1))
        val dir = createFolder(parent, dirs.last())
        if (top) remember(dir)
        known[dirs] = dir
        return dir
    }

    private fun wrapperFolder(): Uri {
        wrapper?.let { return it }
        val dir = createFolder(SafTree.root(treeUri), fallbackFolder)
        remember(dir)
        wrapper = dir
        return dir
    }

    private fun createFolder(parent: Uri, name: String): Uri =
        DocumentsContract.createDocument(
            context.contentResolver,
            parent,
            DocumentsContract.Document.MIME_TYPE_DIR,
            name,
        ) ?: throw IOException("couldn't create folder $name")

    private fun remember(dir: Uri) {
        created.add(dir)
        if (topName == null) {
            topName = try {
                SafIo.queryNameSize(context, dir).first
            } catch (_: Exception) {
                null
            }
        }
    }

    private companion object {
        const val COPY_BUFFER = 64 * 1024
    }
}
