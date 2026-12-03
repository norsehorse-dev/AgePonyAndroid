package com.agepony.app.ui.files

import com.agepony.app.ui.UserMessage
import android.content.Context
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
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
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
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.agepony.app.vault.FileEncryptor
import com.agepony.app.vault.HideFileName
import com.agepony.app.vault.NoMatchingVaultIdentityException
import com.agepony.app.vault.StoredIdentityType
import com.agepony.app.vault.Vault
import com.agepony.app.vault.WrongPassphraseException
import com.agepony.app.vault.toAgeIdentity
import com.agepony.app.vault.toAgeRecipient
import com.agepony.core.archive.NamedBundle
import com.agepony.core.naming.NameStanza
import com.agepony.core.recipients.AgeIdentity
import com.agepony.core.recipients.AgeRecipient
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.imePadding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Warning
import com.agepony.app.R
import com.agepony.app.ui.components.AgeScreen
import com.agepony.app.ui.components.DoneAction
import com.agepony.app.ui.components.RowAction
import com.agepony.app.ui.components.ErrorText
import com.agepony.app.ui.components.ListDivider
import com.agepony.app.ui.components.RadioRow
import com.agepony.app.ui.components.SectionHeader
import com.agepony.app.ui.components.VerdictPanel
import com.agepony.app.ui.theme.AgeStatus

import com.agepony.app.batch.BatchEntry
import com.agepony.app.batch.BatchRunner
import com.agepony.app.batch.BatchStatus
import com.agepony.app.batch.BatchWalk
import com.agepony.app.ui.batch.BatchResultList
import com.agepony.app.ui.batch.BatchRow
import com.agepony.app.ui.batch.BatchTone
import com.agepony.app.ui.components.SecondaryAction
import com.agepony.core.AgeHeader
import com.agepony.core.recipients.HardwareIdentity

//
// Migrate flow: batch "upgrade to quantum-safe". Pick a post-quantum identity as the target,
// select existing .age files (or a whole folder, subfolders included) and a destination folder,
// and AgePony decrypts each (with vault identities, or an optional shared passphrase) and
// re-encrypts it to the PQC identity, writing the result into the chosen folder with the same
// subfolder layout. Originals are never replaced.
//
// 5.2.0 item 8: the folder pick, the count and size before anything runs, stop after the current
// file, and the shared results list with a failed-only switch and "Retry failed", which goes
// back to the first step with just those files so a different passphrase can be tried. A file
// that needs a YubiKey is skipped in a run of several and listed: a tap per file is not a batch.
// Chosen on its own, the same file asks for the tap as it always did.
//

private enum class MigrateStage { SETUP, WORKING, DONE }

private class MigrateItem(val entry: BatchEntry<Uri>, val status: BatchStatus, val detail: String)

@Composable
fun MigrateFlow(vault: Vault, modifier: Modifier = Modifier, onClose: () -> Unit) {
    val context = androidx.compose.ui.platform.LocalContext.current
    val scope = rememberCoroutineScope()

    var stage by remember { mutableStateOf(MigrateStage.SETUP) }
    var targetId by remember { mutableStateOf<String?>(null) }
    var passphrase by remember { mutableStateOf("") }
    var sources by remember { mutableStateOf<List<BatchEntry<Uri>>>(emptyList()) }
    var scanning by remember { mutableStateOf(false) }
    var truncated by remember { mutableStateOf(false) }
    var destTree by remember { mutableStateOf<Uri?>(null) }
    var results by remember { mutableStateOf<List<MigrateItem>>(emptyList()) }
    var progress by remember { mutableStateOf(0) }
    var stopRequested by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }

    val pqcIdentities = vault.identities.filter { it.type == StoredIdentityType.MLKEM768X25519 }

    val pickFiles = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenMultipleDocuments()
    ) { uris ->
        if (uris.isNotEmpty()) {
            error = null
            scanning = true
            scope.launch {
                sources = withContext(Dispatchers.IO) { SafTree.entries(context, uris) }
                truncated = false
                scanning = false
            }
        }
    }

    // A whole folder: every .age file in it, subfolders included (hidden ones skipped).
    val pickSourceFolder = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocumentTree()
    ) { uri ->
        if (uri != null) {
            error = null
            scanning = true
            scope.launch {
                val found = withContext(Dispatchers.IO) { SafTree.walk(context, uri, BatchWalk::isAgeFile) }
                sources = found.files
                truncated = found.truncated
                scanning = false
                if (found.files.isEmpty()) error = context.getString(R.string.files_migrate_folder_none)
            }
        }
    }

    val pickFolder = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocumentTree()
    ) { uri -> if (uri != null) { destTree = uri; error = null } }

    fun reset() {
        stage = MigrateStage.SETUP; targetId = null; passphrase = ""
        sources = emptyList(); truncated = false; destTree = null
        results = emptyList(); progress = 0; stopRequested = false; error = null
    }

    // Back is held while files are being rewritten; the job belongs to this screen.
    if (stage == MigrateStage.WORKING) BackHandler {}

    AgeScreen(
        title = stringResource(R.string.files_migrate),
        modifier = modifier,
        onBack = if (stage == MigrateStage.WORKING) null else onClose,
        actions = { if (stage == MigrateStage.DONE) DoneAction(onClose) },
    ) { padding ->
    Column(Modifier.fillMaxSize().padding(padding)) {
        when (stage) {
            MigrateStage.SETUP -> Column(
                Modifier.fillMaxSize().imePadding().verticalScroll(rememberScrollState()).padding(24.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text(
                    stringResource(R.string.files_migrate_intro),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )

                ListDivider()

                SectionHeader(stringResource(R.string.files_migrate_section_identity))
                if (pqcIdentities.isEmpty()) {
                    Text(
                        stringResource(R.string.files_migrate_no_identity),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                } else {
                    pqcIdentities.forEach { id ->
                        RadioRow(title = id.name, selected = targetId == id.id, onClick = { targetId = id.id })
                    }
                }

                ListDivider()

                SectionHeader(stringResource(R.string.files_title))
                Text(
                    when {
                        scanning -> stringResource(R.string.files_migrate_scanning)
                        sources.isEmpty() -> stringResource(R.string.files_migrate_none_chosen)
                        // The count and the total size, before anything runs.
                        else -> pluralStringResource(
                            R.plurals.batch_files_total,
                            sources.size,
                            sources.size,
                            SafIo.humanSize(context, sources.sumOf { it.size }),
                        )
                    },
                    style = MaterialTheme.typography.bodyMedium,
                )
                if (truncated) {
                    Text(
                        stringResource(R.string.batch_truncated, BatchWalk.MAX_FILES),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
                TextButton(
                    onClick = { vault.autoLockSuppressed = true; pickFiles.launch(arrayOf("*/*")) },
                    enabled = !scanning,
                ) { Text(stringResource(R.string.files_migrate_choose_files)) }
                TextButton(
                    onClick = { vault.autoLockSuppressed = true; pickSourceFolder.launch(null) },
                    enabled = !scanning,
                ) { Text(stringResource(R.string.files_migrate_choose_source_folder)) }
                Text(
                    stringResource(R.string.files_migrate_folder_note),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )

                SectionHeader(stringResource(R.string.files_migrate_section_destination))
                Text(
                    stringResource(
                        if (destTree == null) R.string.files_migrate_none_chosen else R.string.files_migrate_folder_chosen,
                    ),
                    style = MaterialTheme.typography.bodyMedium,
                )
                TextButton(onClick = { vault.autoLockSuppressed = true; pickFolder.launch(null) }) { Text(stringResource(R.string.files_migrate_choose_folder)) }

                ListDivider()

                SectionHeader(stringResource(R.string.files_migrate_section_passphrase))
                OutlinedTextField(
                    value = passphrase,
                    onValueChange = { passphrase = it },
                    label = { Text(stringResource(R.string.files_migrate_passphrase_label)) },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                    modifier = Modifier.fillMaxWidth(),
                )

                if (error != null) ErrorText(error!!)

                val canStart = targetId != null && sources.isNotEmpty() && destTree != null && !scanning
                Button(
                    onClick = {
                        val target = vault.identities.firstOrNull { it.id == targetId } ?: return@Button
                        val tree = destTree ?: return@Button
                        val run = sources
                        error = null
                        results = emptyList()
                        progress = 0
                        stopRequested = false
                        stage = MigrateStage.WORKING
                        vault.autoLockSuppressed = true
                        scope.launch {
                            val prepared = withContext(Dispatchers.Default) {
                                val recipient = target.toAgeRecipient()
                                val ids = vault.identities.mapNotNull { runCatching { it.toAgeIdentity() }.getOrNull() }
                                recipient to ids
                            }
                            val recipient = prepared.first
                            // A key that has to be held to the phone is only used when the run
                            // is one file. In a run of several, its files are skipped and listed.
                            val (external, onDevice) = prepared.second.partition {
                                (it as? HardwareIdentity)?.isExternalDevice == true
                            }
                            val single = run.size == 1
                            val ids = if (single) prepared.second else onDevice
                            val skipFor = if (single) emptyList() else external
                            val mirror = SafTree.Mirror(context, tree)
                            val collected = ArrayList<MigrateItem>()
                            BatchRunner.run(
                                items = run,
                                shouldStop = { stopRequested },
                                onStart = { index, _ -> progress = index + 1 },
                                onResult = { item: MigrateItem ->
                                    collected.add(item)
                                    results = collected.toList()
                                },
                            ) { entry ->
                                withContext(Dispatchers.IO) {
                                    migrateOne(context, entry, ids, skipFor, recipient, passphrase, mirror)
                                }
                            }
                            stage = MigrateStage.DONE
                        }
                    },
                    enabled = canStart,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        if (sources.isEmpty()) stringResource(R.string.files_migrate_upgrade)
                        else pluralStringResource(R.plurals.migrate_upgrade_files, sources.size, sources.size)
                    )
                }
                TextButton(onClick = onClose) { Text(stringResource(R.string.action_cancel)) }
            }

            MigrateStage.WORKING -> Column(
                Modifier.fillMaxSize().padding(24.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.Center,
            ) {
                CircularProgressIndicator(color = MaterialTheme.colorScheme.primary)
                Text(
                    if (stopRequested) stringResource(R.string.batch_stopping)
                    else stringResource(R.string.files_migrate_progress, progress, sources.size),
                    modifier = Modifier.padding(top = 16.dp),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                // Stop lets the file in hand finish, so nothing is left half written.
                if (sources.size > 1) {
                    SecondaryAction(
                        stringResource(R.string.batch_stop),
                        onClick = { stopRequested = true },
                        enabled = !stopRequested,
                        modifier = Modifier.padding(top = 24.dp),
                    )
                }
            }

            MigrateStage.DONE -> {
                val done = results.count { it.status == BatchStatus.DONE }
                val failed = results.filter { it.status == BatchStatus.FAILED }
                val skipped = results.count { it.status == BatchStatus.SKIPPED }
                val notStarted = sources.size - results.size
                val clean = done == sources.size
                BatchResultList(
                    summary = stringResource(R.string.batch_summary, done, failed.size, skipped) +
                        if (notStarted > 0) " " + stringResource(R.string.batch_not_started, notStarted) else "",
                    rows = results.mapIndexed { index, item ->
                        BatchRow(
                            id = index,
                            title = item.entry.displayPath,
                            detail = item.detail,
                            tone = when (item.status) {
                                BatchStatus.DONE -> BatchTone.GOOD
                                BatchStatus.FAILED -> BatchTone.BAD
                                BatchStatus.SKIPPED -> BatchTone.NOTE
                            },
                        )
                    },
                    header = {
                        VerdictPanel(
                            title = stringResource(
                                if (notStarted > 0) R.string.files_migrate_stopped else R.string.files_migrate_done,
                            ),
                            detail = null,
                            color = if (clean) AgeStatus.colors.success else AgeStatus.colors.warning,
                            icon = if (clean) Icons.Filled.CheckCircle else Icons.Filled.Warning,
                        )
                    },
                    footer = {
                        if (failed.isNotEmpty()) {
                            // Back to the first step with only the failed files: the identity
                            // and the destination stay, the passphrase is asked for again.
                            RowAction(
                                stringResource(R.string.batch_retry_failed),
                                onClick = {
                                    sources = failed.map { it.entry }
                                    truncated = false
                                    passphrase = ""
                                    results = emptyList()
                                    progress = 0
                                    stopRequested = false
                                    error = null
                                    stage = MigrateStage.SETUP
                                },
                            )
                            Text(
                                stringResource(R.string.files_migrate_retry_note),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        // Done sits in the app bar; the next batch is its own row (5.1.0, U4).
                        RowAction(stringResource(R.string.files_migrate_more), onClick = { reset() })
                    },
                )
            }
        }
    }
    }
}

/**
 * Decrypt one file (identities, then optional passphrase) and re-encrypt it to [target].
 * [skipFor] holds the keys this run won't ask for (a YubiKey in a run of several files): a file
 * only they can open comes back as skipped.
 */
private fun migrateOne(
    context: Context,
    entry: BatchEntry<Uri>,
    ids: List<AgeIdentity>,
    skipFor: List<AgeIdentity>,
    target: AgeRecipient,
    passphrase: String,
    mirror: SafTree.Mirror,
): MigrateItem {
    fun failed(detail: String) = MigrateItem(entry, BatchStatus.FAILED, detail)
    fun failedWith(e: Exception, fallback: Int) = failed(UserMessage.text(context, e, fallback))

    try {
        val raw = try {
            context.contentResolver.openInputStream(entry.handle)?.use { it.readBytes() }
                ?: return failed(context.getString(R.string.files_migrate_open_failed))
        } catch (e: Exception) {
            return failed(context.getString(R.string.files_migrate_read_failed))
        }

        val bin = try {
            FileEncryptor.toBinary(raw)
        } catch (e: Exception) {
            return failed(context.getString(R.string.files_migrate_not_age))
        }

        // Hide file name (5.2.0): a hidden name stays hidden. A key file's name stanza, or a
        // passphrase file's named bundle, is read here and sealed again for the new recipient; the
        // outer name is kept as it was. An unreadable one is dropped, as on iOS.
        var found: HideFileName.Found = HideFileName.Found.None
        val plain: ByteArray = try {
            val recovered = FileEncryptor.decryptSignedBytes(bin, ids)
            found = HideFileName.found(null, recovered.name)
            recovered.plaintext
        } catch (e: NoMatchingVaultIdentityException) {
            if (needsOneOf(bin, skipFor)) {
                return MigrateItem(entry, BatchStatus.SKIPPED, context.getString(R.string.files_migrate_needs_yubikey))
            }
            if (passphrase.isBlank()) {
                return failed(context.getString(R.string.files_migrate_no_match))
            }
            try {
                val opened = FileEncryptor.decryptWithPassphrase(bin, passphrase)
                // Only an unsigned passphrase file is wrapped; a signed bundle passes through
                // untouched (its first entry isn't the marker), so its signature survives.
                val named = NamedBundle.parse(opened)
                if (named != null) {
                    found = HideFileName.found(named.name, NameStanza.Opening.Absent)
                    named.payload
                } else {
                    opened
                }
            } catch (e2: WrongPassphraseException) {
                return failed(context.getString(R.string.files_migrate_other_passphrase))
            } catch (e2: Exception) {
                return failedWith(e2, R.string.files_decrypt_failed)
            }
        } catch (e: Exception) {
            return failedWith(e, R.string.files_decrypt_failed)
        }

        val wasArmored = FileEncryptor.isArmored(raw)
        val out = try {
            FileEncryptor.encrypt(
                plain, listOf(target), null, wasArmored,
                hidingName = (found as? HideFileName.Found.Name)?.safeName,
            )
        } catch (e: Exception) {
            return failedWith(e, R.string.files_migrate_reencrypt_failed)
        }

        return try {
            mirror.write(entry.dirs, entry.name, out)
            MigrateItem(entry, BatchStatus.DONE, context.getString(R.string.files_migrate_item_done))
        } catch (e: Exception) {
            failedWith(e, R.string.files_migrate_save_failed)
        }
    } catch (e: OutOfMemoryError) {
        // The file is held in memory while it is decrypted and sealed again.
        return failed(context.getString(R.string.files_migrate_too_large))
    }
}

/** True when a stanza of [bin] is addressed to one of [identities], judged from public data alone. */
private fun needsOneOf(bin: ByteArray, identities: List<AgeIdentity>): Boolean {
    if (identities.isEmpty()) return false
    val stanzas = try {
        AgeHeader.parse(bin).stanzas
    } catch (_: Exception) {
        return false
    }
    return stanzas.any { stanza -> identities.any { (it as? HardwareIdentity)?.matches(stanza) == true } }
}
