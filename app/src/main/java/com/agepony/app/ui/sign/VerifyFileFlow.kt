package com.agepony.app.ui.sign

import com.agepony.app.ui.files.minisignVerdictFor
import com.agepony.app.signing.MinisignKeys
import com.agepony.core.signing.Minisign
import com.agepony.app.ui.UserMessage
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import com.agepony.app.batch.BatchEntry
import com.agepony.app.batch.BatchPairing
import com.agepony.app.batch.BatchRunner
import com.agepony.app.batch.BatchWalk
import com.agepony.app.batch.VerifyPair
import com.agepony.app.signing.FileVerifier
import com.agepony.app.ui.batch.BatchResultList
import com.agepony.app.ui.batch.BatchRow
import com.agepony.app.ui.batch.BatchTone
import com.agepony.app.ui.components.SecondaryAction
import com.agepony.app.ui.files.SafTree
import com.agepony.app.ui.files.VerdictKind
import com.agepony.app.ui.files.verdictFor
import android.content.Context
import com.agepony.app.ui.files.SafIo
import com.agepony.app.ui.files.SourceRef
import com.agepony.app.vault.StoredSigner
import com.agepony.app.vault.StoredSignerSource
import com.agepony.app.vault.Vault
import com.agepony.app.vault.b64e
import com.agepony.core.signing.SSHSig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.UUID
import androidx.activity.compose.BackHandler
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Warning
import com.agepony.app.ui.components.AgeScreen
import com.agepony.app.ui.components.DoneAction
import com.agepony.app.ui.components.ListDivider
import com.agepony.app.ui.components.SectionHeader
import com.agepony.app.ui.components.OneLineValue
import com.agepony.app.ui.components.PrimaryAction
import com.agepony.app.ui.components.RowAction
import com.agepony.app.ui.components.ValueRow
import com.agepony.app.ui.components.ErrorText
import com.agepony.app.ui.components.StatusText
import com.agepony.app.ui.components.VerdictPanel
import com.agepony.app.ui.theme.AgeStatus
import com.agepony.app.ui.theme.mono
import androidx.compose.ui.res.stringResource
import com.agepony.app.R

//
// Detached verification: pick the file, pick its .sig, get a verdict. Android
// counterpart of iOS's VerifyFileView, badge included.
//
// The file is streamed through the hash, so size doesn't matter. A valid
// signature from a key that is in neither your identities nor your signers
// list offers "add this signer", which is how a first key exchange becomes a
// named, trusted one (StoredSignerSource.FROM_VERIFICATION).
//

// 5.2.0 item 9: many files or a whole folder at once. A file X is checked against X.sig in the
// same folder; no private key is involved, so there is no prompt. The verdicts are the single
// flow's, one row per file, plus a row each for a file with no signature and a signature with
// no file. An encrypted file's inner signature is checked on decrypt, never here.
//

private enum class VerifyStage { PICK, PICK_SIGNATURE, WORKING, RESULT, BATCH_WORKING, BATCH_RESULT }

/** One row of a batch verify: what was paired, and the verdict or why there is none. */
private class VerifyItem(
    val pair: VerifyPair<Uri>,
    val result: FileVerifier.Result? = null,
    val error: String? = null,
    /** The verdict when the signature is a Minisign one (5.4.0); [result] is then null. */
    val minisign: MinisignKeys.Result? = null,
)

/** A signature file is a few hundred bytes. Anything this large isn't one, and isn't read. */
private const val MAX_SIGNATURE_FILE_BYTES = 1L shl 20

@Composable
fun VerifyFileFlow(vault: Vault, modifier: Modifier = Modifier, onClose: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var stage by remember { mutableStateOf(VerifyStage.PICK) }
    var error by remember { mutableStateOf<String?>(null) }
    var file by remember { mutableStateOf<SourceRef?>(null) }
    var result by remember { mutableStateOf<FileVerifier.Result?>(null) }
    // 5.4.0: a .minisig picked as the signature. Its text is kept so the check can run again
    // with a public key the user pastes, or with legacy signatures allowed.
    var minisignResult by remember { mutableStateOf<MinisignKeys.Result?>(null) }
    var minisignText by remember { mutableStateOf<String?>(null) }
    var minisignPasted by remember { mutableStateOf<Minisign.PublicKey?>(null) }
    var minisignAllowLegacy by remember { mutableStateOf(false) }
    // True when the key was picked from the vault's list: its key id is then not compared.
    var minisignAnyId by remember { mutableStateOf(false) }

    fun checkMinisign() {
        val src = file ?: return
        val text = minisignText ?: return
        val pastedKey = minisignPasted
        val allowLegacy = minisignAllowLegacy
        val anyId = minisignAnyId
        error = null
        stage = VerifyStage.WORKING
        val identities = vault.identities.toList()
        val signers = vault.signers.toList()
        scope.launch {
            try {
                minisignResult = withContext(Dispatchers.IO) {
                    MinisignKeys.verify(
                        text, identities, signers,
                        pastedKey = pastedKey, allowLegacy = allowLegacy, fileSize = src.size,
                        pastedKeyAnyId = anyId,
                    ) { SafIo.openInput(context, src.uri) }
                }
                result = null
                stage = VerifyStage.RESULT
            } catch (e: Exception) {
                error = UserMessage.text(context, e, R.string.batch_verify_unreadable)
                stage = VerifyStage.PICK_SIGNATURE
            }
        }
    }

    var scanning by remember { mutableStateOf(false) }
    var batchTruncated by remember { mutableStateOf(false) }
    var batchItems by remember { mutableStateOf<List<VerifyItem>>(emptyList()) }
    var batchTotal by remember { mutableStateOf(0) }
    var batchProgress by remember { mutableStateOf(0) }
    var stopRequested by remember { mutableStateOf(false) }
    var addSignerFor by remember { mutableStateOf<FileVerifier.Result?>(null) }

    fun runBatch(entries: List<BatchEntry<Uri>>, truncated: Boolean) {
        val pairs = BatchPairing.pair(entries)
        if (pairs.isEmpty()) {
            error = context.getString(R.string.batch_verify_nothing)
            return
        }
        error = null
        batchTruncated = truncated
        batchItems = emptyList()
        batchTotal = pairs.size
        batchProgress = 0
        stopRequested = false
        stage = VerifyStage.BATCH_WORKING
        val identities = vault.identities.toList()
        val signers = vault.signers.toList()
        scope.launch {
            val collected = ArrayList<VerifyItem>()
            BatchRunner.run(
                items = pairs,
                shouldStop = { stopRequested },
                onStart = { index, _ -> batchProgress = index + 1 },
                onResult = { item: VerifyItem ->
                    collected.add(item)
                    batchItems = collected.toList()
                },
            ) { pair ->
                withContext(Dispatchers.IO) { verifyPair(context, pair, identities, signers) }
            }
            stage = VerifyStage.BATCH_RESULT
        }
    }

    // Files and their .sig files picked together.
    val openMany = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenMultipleDocuments()
    ) { uris ->
        if (uris.isEmpty()) return@rememberLauncherForActivityResult
        error = null
        scanning = true
        scope.launch {
            val entries = withContext(Dispatchers.IO) { SafTree.entries(context, uris) }
            scanning = false
            runBatch(entries, truncated = false)
        }
    }

    // A whole folder, subfolders included: both halves of every pair are in reach.
    val openFolder = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocumentTree()
    ) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        error = null
        scanning = true
        scope.launch {
            val found = withContext(Dispatchers.IO) { SafTree.walk(context, uri) { true } }
            scanning = false
            runBatch(found.files, found.truncated)
        }
    }

    val openSig = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        val src = file
        if (uri == null || src == null) return@rememberLauncherForActivityResult
        error = null
        stage = VerifyStage.WORKING
        val identities = vault.identities.toList()
        val signers = vault.signers.toList()
        scope.launch {
            try {
                val sigBytes = withContext(Dispatchers.IO) { SafIo.openInput(context, uri).use { it.readBytes() } }
                val sigText = String(sigBytes, Charsets.UTF_8)
                if (MinisignKeys.looksLikeSignature(sigText)) {
                    minisignText = sigText
                    minisignPasted = null
                    minisignAllowLegacy = false
                    minisignAnyId = false
                    checkMinisign()
                    return@launch
                }
                minisignText = null
                minisignResult = null
                result = withContext(Dispatchers.IO) {
                    FileVerifier().verifyHashed(sigBytes, identities, signers, namespace = null) { alg ->
                        SafIo.openInput(context, src.uri).use { SSHSig.hashStream(it, alg) }
                    }
                }
                stage = VerifyStage.RESULT
            } catch (e: Exception) {
                error = UserMessage.text(context, e, R.string.sign_verify_not_ssh_signature)
                stage = VerifyStage.PICK_SIGNATURE
            }
        }
    }

    val openFile = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        error = null
        scope.launch {
            file = withContext(Dispatchers.IO) { SafIo.sourceRef(context, uri) }
            // 5.4.0: a step of its own, so the second picker isn't a surprise. It opens on a tap.
            stage = VerifyStage.PICK_SIGNATURE
        }
    }

    val working = stage == VerifyStage.WORKING || stage == VerifyStage.BATCH_WORKING
    if (working) BackHandler {}

    AgeScreen(
        title = stringResource(R.string.files_verify),
        modifier = modifier,
        onBack = if (working) null else onClose,
        actions = {
            if (stage == VerifyStage.RESULT || stage == VerifyStage.BATCH_RESULT) DoneAction(onClose)
        },
    ) { padding ->
    when (stage) {
        VerifyStage.PICK -> Column(
            Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(24.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Text(
                stringResource(R.string.sign_verify_intro),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            if (error != null) ErrorText(error!!)
            Button(
                onClick = {
                    error = null
                    vault.autoLockSuppressed = true
                    openFile.launch(arrayOf("*/*"))
                },
                modifier = Modifier.fillMaxWidth(),
            ) { Text(stringResource(R.string.sign_verify_pick_file)) }

            ListDivider()
            Text(
                stringResource(
                    if (scanning) R.string.files_migrate_scanning else R.string.sign_verify_batch_intro,
                ),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            SecondaryAction(
                stringResource(R.string.sign_verify_pick_many),
                onClick = {
                    error = null
                    vault.autoLockSuppressed = true
                    openMany.launch(arrayOf("*/*"))
                },
                enabled = !scanning,
                modifier = Modifier.fillMaxWidth(),
            )
            SecondaryAction(
                stringResource(R.string.sign_verify_pick_folder),
                onClick = {
                    error = null
                    vault.autoLockSuppressed = true
                    openFolder.launch(null)
                },
                enabled = !scanning,
                modifier = Modifier.fillMaxWidth(),
            )
            TextButton(onClick = onClose) { Text(stringResource(R.string.action_cancel)) }
        }

        VerifyStage.PICK_SIGNATURE -> Column(
            Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(24.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            SectionHeader(stringResource(R.string.sign_verify_step_file))
            OneLineValue(file?.name.orEmpty(), color = MaterialTheme.colorScheme.onSurface)
            ListDivider()
            SectionHeader(stringResource(R.string.sign_verify_step_signature))
            Text(
                stringResource(R.string.sign_verify_signature_prompt, file?.name.orEmpty()),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            if (error != null) ErrorText(error!!)
            Button(
                onClick = {
                    error = null
                    vault.autoLockSuppressed = true
                    openSig.launch(arrayOf("*/*"))
                },
                modifier = Modifier.fillMaxWidth(),
            ) { Text(stringResource(R.string.sign_verify_pick_signature)) }
            SecondaryAction(
                stringResource(R.string.sign_verify_pick_other_file),
                onClick = {
                    error = null
                    vault.autoLockSuppressed = true
                    openFile.launch(arrayOf("*/*"))
                },
                modifier = Modifier.fillMaxWidth(),
            )
            TextButton(onClick = onClose) { Text(stringResource(R.string.action_cancel)) }
        }

        VerifyStage.BATCH_WORKING -> Column(
            Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center,
        ) {
            CircularProgressIndicator(color = MaterialTheme.colorScheme.primary)
            Text(
                if (stopRequested) stringResource(R.string.batch_stopping)
                else stringResource(R.string.sign_verify_batch_progress, batchProgress, batchTotal),
                modifier = Modifier.padding(top = 16.dp),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            SecondaryAction(
                stringResource(R.string.batch_stop),
                onClick = { stopRequested = true },
                enabled = !stopRequested,
                modifier = Modifier.padding(top = 24.dp),
            )
        }

        VerifyStage.BATCH_RESULT -> {
            val verdicts = batchItems.map { item ->
                item.result?.let { verdictFor(context, it) } ?: item.minisign?.let { minisignVerdictFor(context, it) }
            }
            val verified = verdicts.count { it?.kind == VerdictKind.TRUSTED }
            val notTrusted = verdicts.count {
                it?.kind == VerdictKind.UNKNOWN_SIGNER || it?.kind == VerdictKind.NOT_TRUSTED
            }
            val invalid = batchItems.indices.count { i ->
                verdicts[i]?.kind == VerdictKind.FAILED || batchItems[i].error != null
            }
            val unpaired = batchItems.count { it.pair !is VerifyPair.Signed }
            val notStarted = batchTotal - batchItems.size
            BatchResultList(
                modifier = Modifier.padding(padding),
                summary = stringResource(R.string.batch_verify_summary, verified, notTrusted, invalid, unpaired) +
                    (if (notStarted > 0) " " + stringResource(R.string.batch_not_started, notStarted) else "") +
                    (if (batchTruncated) " " + stringResource(R.string.batch_truncated, BatchWalk.MAX_FILES) else ""),
                rows = batchItems.mapIndexed { index, item ->
                    val verdict = verdicts[index]
                    val r = item.result
                    val canAdd = r != null && verdict?.kind == VerdictKind.UNKNOWN_SIGNER && r.signerPublicWire != null
                    BatchRow(
                        id = index,
                        title = item.pair.entry.displayPath,
                        detail = when {
                            item.error != null -> item.error
                            verdict != null -> verdict.text
                            item.pair is VerifyPair.OrphanSignature -> stringResource(R.string.batch_verify_orphan)
                            BatchWalk.isAgeFile(item.pair.entry.name) -> stringResource(R.string.batch_verify_no_detached)
                            else -> stringResource(R.string.batch_verify_no_signature)
                        },
                        tone = when {
                            item.error != null || verdict?.kind == VerdictKind.FAILED -> BatchTone.BAD
                            verdict?.kind == VerdictKind.TRUSTED -> BatchTone.GOOD
                            else -> BatchTone.NOTE
                        },
                        action = if (canAdd) stringResource(R.string.sign_verify_add_signer) else null,
                        onClick = if (canAdd) ({ addSignerFor = r }) else null,
                    )
                },
                header = {
                    when {
                        invalid > 0 -> VerdictPanel(
                            title = stringResource(R.string.batch_verify_title_invalid),
                            detail = null,
                            color = AgeStatus.colors.failure,
                            icon = Icons.Filled.Warning,
                        )
                        verified > 0 && notTrusted == 0 && notStarted == 0 -> VerdictPanel(
                            title = stringResource(R.string.batch_verify_title_ok),
                            detail = null,
                            color = AgeStatus.colors.success,
                            icon = Icons.Filled.CheckCircle,
                        )
                        else -> VerdictPanel(
                            title = stringResource(R.string.batch_verify_title_checked),
                            detail = null,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            icon = Icons.Filled.Info,
                        )
                    }
                },
                footer = {
                    RowAction(
                        stringResource(R.string.sign_verify_another),
                        onClick = {
                            batchItems = emptyList()
                            batchTotal = 0
                            error = null
                            stage = VerifyStage.PICK
                        },
                    )
                },
            )
        }

        VerifyStage.WORKING -> Column(
            Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center,
        ) {
            CircularProgressIndicator(color = MaterialTheme.colorScheme.primary)
            Text(
                stringResource(R.string.sign_verify_working),
                modifier = Modifier.padding(top = 16.dp),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }

        VerifyStage.RESULT -> {
            val r = result
            val m = minisignResult
            if (m != null) {
                Column(
                    Modifier
                        .fillMaxSize()
                        .padding(padding)
                        .verticalScroll(rememberScrollState())
                        .padding(24.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    OneLineValue(file?.name ?: "", color = MaterialTheme.colorScheme.onSurface)

                    MinisignResultDetails(
                        vault = vault,
                        r = m,
                        onCheckWithKey = { key, anyKeyId ->
                            minisignPasted = key
                            minisignAnyId = anyKeyId
                            checkMinisign()
                        },
                        onAllowLegacy = {
                            minisignAllowLegacy = true
                            checkMinisign()
                        },
                    )

                    RowAction(
                        stringResource(R.string.sign_verify_another),
                        onClick = {
                            minisignResult = null
                            minisignText = null
                            result = null
                            file = null
                            error = null
                            stage = VerifyStage.PICK
                        },
                    )
                }
            } else if (r == null) {
                stage = VerifyStage.PICK
            } else {
                Column(
                    Modifier
                        .fillMaxSize()
                        .padding(padding)
                        .verticalScroll(rememberScrollState())
                        .padding(24.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    OneLineValue(file?.name ?: "", color = MaterialTheme.colorScheme.onSurface)

                    VerifyResultDetails(vault = vault, r = r)

                    // Done sits in the app bar; the next file is its own row (5.1.0, U4).
                    RowAction(
                        stringResource(R.string.sign_verify_another),
                        onClick = {
                            result = null
                            file = null
                            error = null
                            stage = VerifyStage.PICK
                        },
                    )
                }
            }
        }
    }
    }

    // "Add this signer" from a row of a batch: name the key, then check again the rows it signed,
    // so they turn into "Signed by <name>" without another pick.
    val adding = addSignerFor
    val addingWire = adding?.signerPublicWire
    if (adding != null && addingWire != null) {
        AddSignerNameDialog(
            fingerprint = StoredSigner.sshFingerprint(addingWire),
            onConfirm = { name ->
                vault.addSigner(
                    StoredSigner(
                        id = UUID.randomUUID().toString(),
                        name = name,
                        keyType = adding.keyType,
                        publicKeyWireB64 = b64e(addingWire),
                        comment = null,
                        source = StoredSignerSource.FROM_VERIFICATION,
                        createdAt = System.currentTimeMillis(),
                    )
                )
                addSignerFor = null
                val identities = vault.identities.toList()
                val signers = vault.signers.toList()
                val before = batchItems
                scope.launch {
                    val after = withContext(Dispatchers.IO) {
                        before.map { item ->
                            if (item.result?.signerPublicWire?.contentEquals(addingWire) == true) {
                                verifyPair(context, item.pair, identities, signers)
                            } else {
                                item
                            }
                        }
                    }
                    // Only if the list is still the one that was re-checked.
                    if (batchItems === before) batchItems = after
                }
            },
            onDismiss = { addSignerFor = null },
        )
    }
}

/** Check one pair of a batch. Never throws: what went wrong becomes the row's sentence. */
private fun verifyPair(
    context: Context,
    pair: VerifyPair<Uri>,
    identities: List<com.agepony.app.vault.StoredIdentity>,
    signers: List<StoredSigner>,
): VerifyItem {
    if (pair !is VerifyPair.Signed) return VerifyItem(pair)
    return try {
        if (pair.signature.size > MAX_SIGNATURE_FILE_BYTES) {
            return VerifyItem(pair, error = context.getString(R.string.sign_verify_not_ssh_signature))
        }
        val sigBytes = SafIo.openInput(context, pair.signature.handle).use { it.readBytes() }
        // 5.4.0: a .minisig or .minisig2, by name or by what it holds.
        val sigText = String(sigBytes, Charsets.UTF_8)
        if (MinisignKeys.isSignatureName(pair.signature.name) || MinisignKeys.looksLikeSignature(sigText)) {
            val minisign = MinisignKeys.verify(sigText, identities, signers, fileSize = pair.entry.size) {
                SafIo.openInput(context, pair.entry.handle)
            }
            return VerifyItem(pair, minisign = minisign)
        }
        val result = FileVerifier().verifyHashed(sigBytes, identities, signers, namespace = null) { alg ->
            SafIo.openInput(context, pair.entry.handle).use { SSHSig.hashStream(it, alg) }
        }
        VerifyItem(pair, result = result)
    } catch (e: Exception) {
        VerifyItem(pair, error = UserMessage.text(context, e, R.string.batch_verify_unreadable))
    }
}

/**
 * The verdict, the signer's key and "add this signer", shared by Verify a file and Verify text
 * (5.2.0). Goes inside a Column. [forText] words a mismatch as "this text" instead of "this file".
 */
@Composable
internal fun VerifyResultDetails(vault: Vault, r: FileVerifier.Result, forText: Boolean = false) {
    var showAddSigner by remember(r) { mutableStateOf(false) }
    var addedName by remember(r) { mutableStateOf<String?>(null) }

    when (r.trust) {
        FileVerifier.Trust.TRUSTED -> VerdictPanel(
            title = r.signerName?.let { stringResource(R.string.sign_verify_signed_by, it) }
                ?: stringResource(R.string.sign_verify_signed_by_known_key),
            detail = null,
            color = AgeStatus.colors.success,
            icon = Icons.Filled.CheckCircle,
        )
        // The key is on the trusted-signers list, but that entry's imported
        // options (expiry, namespaces, touch, ...) reject this signature.
        FileVerifier.Trust.VALID_UNKNOWN -> if (r.untrustedSignerName != null) {
            VerdictPanel(
                title = stringResource(R.string.sign_verify_untrusted_title),
                detail = stringResource(
                    R.string.sign_verify_untrusted_detail,
                    r.untrustedSignerName ?: "",
                    r.untrustedReason?.resolve(LocalContext.current)
                        ?: stringResource(R.string.sign_verify_untrusted_default_reason),
                ),
                color = AgeStatus.colors.warning,
                icon = Icons.Filled.Warning,
            )
        } else {
            VerdictPanel(
                title = stringResource(R.string.sign_verify_unknown_title),
                detail = stringResource(R.string.sign_verify_unknown_detail),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                icon = Icons.Filled.Info,
            )
        }
        FileVerifier.Trust.INVALID -> {
            val reason = r.reason
            VerdictPanel(
                title = stringResource(R.string.sign_verify_invalid_title),
                detail = when {
                    forText && (reason == null || reason.id == R.string.sign_reason_mismatch) ->
                        stringResource(R.string.text_verify_mismatch)
                    reason != null -> reason.resolve(LocalContext.current)
                    else -> stringResource(R.string.sign_verify_failed)
                },
                color = AgeStatus.colors.failure,
                icon = Icons.Filled.Warning,
            )
        }
    }

    // Details as rows under the verdict (5.1.0, U4). The fingerprint wraps in full,
    // since it is what people compare.
    Column(Modifier.fillMaxWidth()) {
        ValueRow(stringResource(R.string.sign_verify_key_type_label), r.keyType, mono = true)
        // A signature made outside AgePony carries whatever namespace its tool was given (#20).
        val namespace = r.namespace
        if (namespace != null && namespace != SSHSig.NAMESPACE_AGEPONY) {
            ListDivider()
            ValueRow(stringResource(R.string.sign_verify_namespace_label), namespace, mono = true)
        }
        r.signerPublicWire?.let { wire ->
            ListDivider()
            Text(
                stringResource(R.string.sign_verify_fingerprint_label),
                style = MaterialTheme.typography.bodyLarge,
                modifier = Modifier.padding(top = 8.dp),
            )
            Text(
                StoredSigner.sshFingerprint(wire),
                style = MaterialTheme.typography.mono,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(top = 4.dp, bottom = 8.dp),
            )
        }
        ListDivider()
    }

    if (addedName != null) {
        StatusText(
            text = stringResource(R.string.sign_verify_added_signer, addedName ?: ""),
            color = AgeStatus.colors.success,
            icon = Icons.Filled.CheckCircle,
        )
    } else if (r.trust == FileVerifier.Trust.VALID_UNKNOWN && r.signerPublicWire != null &&
        r.untrustedSignerName == null
    ) {
        // The one thing to do with an unknown signer, so it is the filled button.
        PrimaryAction(
            stringResource(R.string.sign_verify_add_signer),
            onClick = { showAddSigner = true },
            modifier = Modifier.fillMaxWidth(),
        )
    }

    if (showAddSigner && r.signerPublicWire != null) {
        AddSignerNameDialog(
            fingerprint = StoredSigner.sshFingerprint(r.signerPublicWire),
            onConfirm = { name ->
                val added = vault.addSigner(
                    StoredSigner(
                        id = UUID.randomUUID().toString(),
                        name = name,
                        keyType = r.keyType,
                        publicKeyWireB64 = b64e(r.signerPublicWire),
                        comment = null,
                        source = StoredSignerSource.FROM_VERIFICATION,
                        createdAt = System.currentTimeMillis(),
                    )
                )
                addedName = if (added) name else null
                showAddSigner = false
            },
            onDismiss = { showAddSigner = false },
        )
    }
}

@Composable
internal fun AddSignerNameDialog(
    fingerprint: String,
    onConfirm: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    var name by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.sign_verify_add_signer_title)) },
        text = {
            Column {
                Text(stringResource(R.string.sign_verify_add_signer_body))
                Text(
                    fingerprint,
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(top = 8.dp),
                )
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    singleLine = true,
                    label = { Text(stringResource(R.string.sign_signers_name_label)) },
                    modifier = Modifier.padding(top = 12.dp),
                )
            }
        },
        confirmButton = {
            TextButton(
                onClick = { onConfirm(name.trim()) },
                enabled = name.trim().isNotEmpty(),
            ) { Text(stringResource(R.string.sign_signers_add)) }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.action_cancel)) } },
    )
}
