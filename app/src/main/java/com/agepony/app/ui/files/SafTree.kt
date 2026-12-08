package com.agepony.app.ui.files

import android.content.Context
import android.net.Uri
import android.provider.DocumentsContract
import com.agepony.app.batch.BatchEntry
import com.agepony.app.batch.BatchWalk
import com.agepony.app.batch.FolderArchive

/**
 * A folder the user granted, for batch runs (5.2.0 items 8 and 9): listing what is in it, and
 * making the same subfolders somewhere else. All of it talks to a document provider, so it runs
 * off the main thread.
 */
object SafTree {

    /** The document uri of the folder a tree grant points at. */
    fun root(treeUri: Uri): Uri =
        DocumentsContract.buildDocumentUriUsingTree(treeUri, DocumentsContract.getTreeDocumentId(treeUri))

    /** The contents of folders under [treeUri], for [BatchWalk.walk]. An unreadable folder lists as empty. */
    fun source(context: Context, treeUri: Uri): BatchWalk.Source<Uri> = BatchWalk.Source { dir ->
        children(context, treeUri, dir)
    }

    /** Every file under the granted folder that [accept]s, subfolders included. */
    fun walk(context: Context, treeUri: Uri, accept: (String) -> Boolean): BatchWalk.Result<Uri> =
        BatchWalk.walk(root(treeUri), source(context, treeUri), accept)

    /**
     * The granted folder's own name, for the top level of a folder archive (5.3.0). Empty when
     * the provider gives none; [FolderArchive.plan] has a fallback for that.
     */
    fun rootName(context: Context, treeUri: Uri): String =
        try {
            context.contentResolver.query(
                root(treeUri),
                arrayOf(DocumentsContract.Document.COLUMN_DISPLAY_NAME),
                null,
                null,
                null,
            )?.use { c -> if (c.moveToFirst() && !c.isNull(0)) c.getString(0) else null } ?: ""
        } catch (_: Exception) {
            ""
        }

    /**
     * Folder contents for [FolderArchive.plan] (5.3.0). Unlike [source], a folder the provider
     * will not list throws, because an archive that silently lacked a subfolder would look
     * whole. A missing size stays missing, and documents with no bytes of their own are marked.
     */
    fun folderSource(context: Context, treeUri: Uri): FolderArchive.Source<Uri> = FolderArchive.Source { dir ->
        val childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(
            treeUri,
            DocumentsContract.getDocumentId(dir),
        )
        val projection = arrayOf(
            DocumentsContract.Document.COLUMN_DOCUMENT_ID,
            DocumentsContract.Document.COLUMN_DISPLAY_NAME,
            DocumentsContract.Document.COLUMN_MIME_TYPE,
            DocumentsContract.Document.COLUMN_SIZE,
            DocumentsContract.Document.COLUMN_FLAGS,
        )
        val cursor = context.contentResolver.query(childrenUri, projection, null, null, null)
            ?: throw java.io.IOException("provider returned no listing")
        val out = ArrayList<FolderArchive.Node<Uri>>()
        cursor.use { c ->
            while (c.moveToNext()) {
                val id = c.getString(0) ?: continue
                val name = c.getString(1) ?: continue
                val flags = if (c.isNull(4)) 0 else c.getInt(4)
                out.add(
                    FolderArchive.Node(
                        handle = DocumentsContract.buildDocumentUriUsingTree(treeUri, id),
                        name = name,
                        size = if (c.isNull(3)) null else c.getLong(3),
                        isDirectory = c.getString(2) == DocumentsContract.Document.MIME_TYPE_DIR,
                        isVirtual = flags and DocumentsContract.Document.FLAG_VIRTUAL_DOCUMENT != 0,
                    ),
                )
            }
        }
        out
    }

    /** The picked documents as batch entries, with no folder path. */
    fun entries(context: Context, uris: List<Uri>): List<BatchEntry<Uri>> = uris.map { uri ->
        val (name, size) = SafIo.queryNameSize(context, uri)
        BatchEntry(uri, name, size)
    }

    private fun children(context: Context, treeUri: Uri, dir: Uri): List<BatchWalk.Node<Uri>> {
        val out = ArrayList<BatchWalk.Node<Uri>>()
        try {
            val childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(
                treeUri,
                DocumentsContract.getDocumentId(dir),
            )
            val projection = arrayOf(
                DocumentsContract.Document.COLUMN_DOCUMENT_ID,
                DocumentsContract.Document.COLUMN_DISPLAY_NAME,
                DocumentsContract.Document.COLUMN_MIME_TYPE,
                DocumentsContract.Document.COLUMN_SIZE,
            )
            context.contentResolver.query(childrenUri, projection, null, null, null)?.use { c ->
                while (c.moveToNext()) {
                    val id = c.getString(0) ?: continue
                    val name = c.getString(1) ?: continue
                    val isDir = c.getString(2) == DocumentsContract.Document.MIME_TYPE_DIR
                    val size = if (c.isNull(3)) 0L else c.getLong(3)
                    out.add(
                        BatchWalk.Node(
                            DocumentsContract.buildDocumentUriUsingTree(treeUri, id),
                            name,
                            size,
                            isDir,
                        ),
                    )
                }
            }
        } catch (_: Exception) {
            // A folder the provider won't list is treated as empty; the files that could be
            // read still run.
        }
        return out
    }

    /**
     * Makes (or finds) the folder path [dirs] under a granted destination, so a folder run keeps
     * its layout. One instance per run: folders already resolved are remembered.
     */
    class Mirror(private val context: Context, private val treeUri: Uri) {
        private val known = HashMap<List<String>, Uri>()

        fun directory(dirs: List<String>): Uri {
            if (dirs.isEmpty()) return root(treeUri)
            known[dirs]?.let { return it }
            val parent = directory(dirs.dropLast(1))
            val name = dirs.last()
            val existing = children(context, treeUri, parent).firstOrNull { it.isDirectory && it.name == name }
            val dir = existing?.handle
                ?: DocumentsContract.createDocument(
                    context.contentResolver,
                    parent,
                    DocumentsContract.Document.MIME_TYPE_DIR,
                    name,
                )
                ?: throw java.io.IOException("couldn't create folder $name")
            known[dirs] = dir
            return dir
        }

        /** Write [bytes] as a new document [displayName] in the folder for [dirs]. Never replaces a file. */
        fun write(dirs: List<String>, displayName: String, bytes: ByteArray) {
            val fileUri = DocumentsContract.createDocument(
                context.contentResolver,
                directory(dirs),
                SafIo.MIME_OCTET,
                displayName,
            ) ?: throw java.io.IOException("couldn't create output file")
            try {
                SafIo.openOutput(context, fileUri).use { it.write(bytes) }
            } catch (e: Exception) {
                SafIo.discard(context, fileUri)
                throw e
            }
        }
    }
}
