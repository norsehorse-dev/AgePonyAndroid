package com.agepony.app.ui.portability

import android.net.Uri
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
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
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import com.agepony.app.R
import com.agepony.app.i18n.AppLanguage
import com.agepony.app.i18n.AppLanguageOption
import com.agepony.app.ui.UserMessage
import com.agepony.app.ui.components.AgeScreen
import com.agepony.app.ui.components.ChoiceField
import com.agepony.app.ui.components.ErrorText
import com.agepony.app.ui.components.PrimaryAction
import com.agepony.app.ui.components.SecondaryAction
import com.agepony.app.ui.components.SectionHeader
import com.agepony.app.ui.components.SwitchRow
import com.agepony.app.ui.components.ValueRow
import com.agepony.app.ui.components.VerdictPanel
import com.agepony.app.ui.components.pluralResource
import com.agepony.app.ui.files.SafIo
import com.agepony.app.ui.security.rememberSensitiveConfirm
import com.agepony.app.ui.theme.AgeStatus
import com.agepony.app.vault.DefaultKeyNames
import com.agepony.app.vault.FileEncryptor
import com.agepony.app.vault.FullBackup
import com.agepony.app.vault.KeyPortability
import com.agepony.app.vault.Vault
import com.agepony.app.vault.Wordlist
import com.agepony.core.crypto.Diceware
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

//
// 5.3.0 item 7 (#21): Settings, Back up everything and Restore from a backup. One passphrase
// age file holds the keys, recipients, trusted signers, notes and the settings that are safe to
// carry (FullBackup). Restoring merges: nothing already in the vault is replaced.
//

/** A backup is read whole into memory to decrypt it, so a file far larger than any real one is refused. */
private const val MAX_BACKUP_BYTES = 32L * 1024 * 1024

private enum class BackupSaveStage { EDIT, WORKING, DONE }

@Composable
fun BackupEverythingScreen(vault: Vault, onBack: () -> Unit, modifier: Modifier = Modifier) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val confirm = rememberSensitiveConfirm(vault)

    var stage by remember { mutableStateOf(BackupSaveStage.EDIT) }
    var passphrase by remember { mutableStateOf("") }
    var passphraseConfirm by remember { mutableStateOf("") }
    var suggestion by remember { mutableStateOf<String?>(null) }
    var suggestionWords by remember { mutableStateOf(Diceware.DEFAULT_WORD_COUNT) }
    var sealed by remember { mutableStateOf<ByteArray?>(null) }
    var savedName by remember { mutableStateOf<String?>(null) }
    var error by remember { mutableStateOf<String?>(null) }

    val notIncluded = FullBackup.notIncluded(vault.identities)
    val workFactor = vault.scryptWorkFactor
    val ready = passphrase.isNotEmpty() && passphrase == passphraseConfirm

    val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument(SafIo.MIME_OCTET)) { uri: Uri? ->
        val bytes = sealed
        if (uri == null || bytes == null) {
            // Cancelled in the system picker: back to the form, with the passphrase still there.
            sealed = null
            stage = BackupSaveStage.EDIT
            return@rememberLauncherForActivityResult
        }
        scope.launch {
            try {
                withContext(Dispatchers.IO) { SafIo.openOutput(context, uri).use { it.write(bytes) } }
                savedName = SafIo.queryNameSize(context, uri).first
                sealed = null
                passphrase = ""
                passphraseConfirm = ""
                stage = BackupSaveStage.DONE
            } catch (e: Exception) {
                error = UserMessage.text(context, e, R.string.backup_error_save)
                stage = BackupSaveStage.EDIT
            }
        }
    }

    fun build() {
        error = null
        stage = BackupSaveStage.WORKING
        val language = AppLanguage.chosen.value
        val phrase = passphrase
        scope.launch {
            try {
                // Read the vault on the main thread; scrypt runs off it.
                val contents = FullBackup.contentsOf(vault, language)
                sealed = withContext(Dispatchers.Default) { FullBackup.seal(contents, phrase, workFactor) }
                save.launch(FullBackup.fileName())
            } catch (e: OutOfMemoryError) {
                error = context.getString(R.string.backup_low_memory)
                stage = BackupSaveStage.EDIT
            } catch (e: Exception) {
                error = UserMessage.text(context, e, R.string.backup_error_build)
                stage = BackupSaveStage.EDIT
            }
        }
    }

    if (stage == BackupSaveStage.WORKING) BackHandler {}

    AgeScreen(
        title = stringResource(R.string.backup_title),
        modifier = modifier,
        onBack = if (stage == BackupSaveStage.WORKING) null else onBack,
    ) { padding ->
        Column(
            Modifier.fillMaxSize().padding(padding).imePadding().verticalScroll(rememberScrollState()).padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            error?.let { ErrorText(it) }

            when (stage) {
                BackupSaveStage.DONE -> {
                    VerdictPanel(
                        title = stringResource(R.string.backup_saved),
                        detail = stringResource(R.string.backup_saved_detail, savedName ?: FullBackup.fileName()),
                        color = AgeStatus.colors.success,
                        icon = Icons.Filled.CheckCircle,
                    )
                    PrimaryAction(stringResource(R.string.app_done), onClick = onBack, modifier = Modifier.fillMaxWidth())
                }

                BackupSaveStage.WORKING -> {
                    CircularProgressIndicator()
                    Text(stringResource(R.string.backup_working), style = MaterialTheme.typography.bodyMedium)
                }

                BackupSaveStage.EDIT -> {
                    Text(stringResource(R.string.backup_intro), style = MaterialTheme.typography.bodyMedium)

                    SectionHeader(stringResource(R.string.backup_holds_title))
                    ValueRow(stringResource(R.string.backup_count_identities), (vault.identities.size - notIncluded.size).toString())
                    ValueRow(stringResource(R.string.backup_count_recipients), vault.recipients.size.toString())
                    ValueRow(stringResource(R.string.backup_count_signers), vault.signers.size.toString())
                    ValueRow(stringResource(R.string.backup_count_notes), vault.notes.size.toString())
                    ValueRow(stringResource(R.string.backup_count_settings), stringResource(R.string.backup_settings_included))
                    Text(
                        stringResource(R.string.backup_never_included),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )

                    if (notIncluded.isNotEmpty()) {
                        SectionHeader(stringResource(R.string.backup_not_included_title))
                        Text(
                            stringResource(R.string.backup_not_included_body),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        notIncluded.forEach { identity ->
                            ValueRow(identity.name, KeyPortability.typeLabel(context, identity.type))
                        }
                    }

                    SectionHeader(stringResource(R.string.backup_passphrase_title))
                    OutlinedTextField(
                        value = passphrase,
                        onValueChange = { passphrase = it },
                        label = { Text(stringResource(R.string.files_passphrase)) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = passphraseConfirm,
                        onValueChange = { passphraseConfirm = it },
                        label = { Text(stringResource(R.string.files_picker_confirm_passphrase)) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    if (passphraseConfirm.isNotEmpty() && passphrase != passphraseConfirm) {
                        ErrorText(stringResource(R.string.files_picker_mismatch))
                    }
                    Text(
                        stringResource(R.string.backup_passphrase_hint),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )

                    // The same suggestion as the encrypt screens: shown first, used only when accepted.
                    val wordlist = remember { Wordlist.effLong(context) }
                    if (wordlist.isNotEmpty()) {
                        val current = suggestion
                        if (current == null) {
                            TextButton(onClick = { suggestion = Diceware.generate(wordlist, suggestionWords) }) {
                                Text(stringResource(R.string.files_picker_suggest))
                            }
                        } else {
                            Text(
                                current,
                                style = MaterialTheme.typography.titleMedium,
                                fontFamily = FontFamily.Monospace,
                                color = MaterialTheme.colorScheme.onSurface,
                            )
                            Text(
                                pluralResource(
                                    R.plurals.files_picker_suggestion_detail,
                                    suggestionWords,
                                    suggestionWords,
                                    Diceware.entropyBits(wordlist.size, suggestionWords).toInt(),
                                ),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            ChoiceField(
                                label = stringResource(R.string.files_picker_word_count),
                                selected = suggestionWords,
                                options = (Diceware.MIN_WORD_COUNT..Diceware.MAX_WORD_COUNT).toList(),
                                optionLabel = { it.toString() },
                                onSelect = { words ->
                                    suggestionWords = words
                                    suggestion = Diceware.generate(wordlist, words)
                                },
                                modifier = Modifier.fillMaxWidth(),
                            )
                            TextButton(onClick = { suggestion = Diceware.generate(wordlist, suggestionWords) }) {
                                Text(stringResource(R.string.files_picker_new_suggestion))
                            }
                            SecondaryAction(
                                stringResource(R.string.files_picker_use_it),
                                onClick = {
                                    passphrase = current
                                    passphraseConfirm = current
                                    suggestion = null
                                },
                                modifier = Modifier.fillMaxWidth(),
                            )
                        }
                    }

                    if (!FileEncryptor.scryptFitsInMemory(workFactor)) {
                        ErrorText(stringResource(R.string.backup_low_memory))
                    }
                    val title = stringResource(R.string.backup_title)
                    PrimaryAction(
                        stringResource(R.string.backup_save),
                        onClick = { confirm(title) { build() } },
                        enabled = ready,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            }
        }
    }
}

private enum class BackupRestoreStage { PICK, OPENING, PREVIEW, DONE }

@Composable
fun RestoreBackupScreen(vault: Vault, onBack: () -> Unit, modifier: Modifier = Modifier) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var stage by remember { mutableStateOf(BackupRestoreStage.PICK) }
    var fileName by remember { mutableStateOf<String?>(null) }
    var fileBytes by remember { mutableStateOf<ByteArray?>(null) }
    var passphrase by remember { mutableStateOf("") }
    var incoming by remember { mutableStateOf<FullBackup.Incoming?>(null) }
    var applySettings by remember { mutableStateOf(true) }
    var summary by remember { mutableStateOf<FullBackup.Summary?>(null) }
    var error by remember { mutableStateOf<String?>(null) }

    val pickFile = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        error = null
        scope.launch {
            val (name, size) = withContext(Dispatchers.IO) { runCatching { SafIo.queryNameSize(context, uri) }.getOrDefault("" to -1L) }
            if (size > MAX_BACKUP_BYTES) {
                error = context.getString(R.string.restore_error_too_big)
                return@launch
            }
            val bytes = withContext(Dispatchers.IO) {
                runCatching {
                    SafIo.openInput(context, uri).use { input ->
                        // The provider may not have said how big the file is: stop at the cap either way.
                        val out = java.io.ByteArrayOutputStream()
                        val buffer = ByteArray(64 * 1024)
                        while (true) {
                            val n = input.read(buffer)
                            if (n < 0) break
                            out.write(buffer, 0, n)
                            if (out.size() > MAX_BACKUP_BYTES) return@use null
                        }
                        out.toByteArray()
                    }
                }.getOrNull()
            }
            if (bytes == null) {
                error = context.getString(R.string.restore_error_read)
            } else {
                fileBytes = bytes
                fileName = name.ifBlank { null }
            }
        }
    }

    fun open() {
        val bytes = fileBytes ?: return
        val phrase = passphrase
        error = null
        stage = BackupRestoreStage.OPENING
        val names = DefaultKeyNames.from(context)
        scope.launch {
            try {
                incoming = withContext(Dispatchers.Default) { FullBackup.read(FullBackup.open(bytes, phrase), names) }
                passphrase = ""
                fileBytes = null
                stage = BackupRestoreStage.PREVIEW
            } catch (e: OutOfMemoryError) {
                error = context.getString(R.string.backup_low_memory)
                stage = BackupRestoreStage.PICK
            } catch (e: Exception) {
                error = UserMessage.text(context, e, R.string.restore_error_read)
                stage = BackupRestoreStage.PICK
            }
        }
    }

    fun restore() {
        val found = incoming ?: return
        error = null
        try {
            val done = FullBackup.restore(vault, found, applySettings)
            done.language?.let { tag -> AppLanguageOption.resolve(tag)?.let(AppLanguage::set) }
            summary = done
            incoming = null
            stage = BackupRestoreStage.DONE
        } catch (e: Exception) {
            error = UserMessage.text(context, e, R.string.restore_error_read)
        }
    }

    if (stage == BackupRestoreStage.OPENING) BackHandler {}

    AgeScreen(
        title = stringResource(R.string.restore_title),
        modifier = modifier,
        onBack = if (stage == BackupRestoreStage.OPENING) null else onBack,
    ) { padding ->
        Column(
            Modifier.fillMaxSize().padding(padding).imePadding().verticalScroll(rememberScrollState()).padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            error?.let { ErrorText(it) }

            when (stage) {
                BackupRestoreStage.PICK -> {
                    Text(stringResource(R.string.restore_intro), style = MaterialTheme.typography.bodyMedium)
                    SecondaryAction(
                        stringResource(R.string.restore_pick),
                        onClick = { pickFile.launch(arrayOf("*/*")) },
                        modifier = Modifier.fillMaxWidth(),
                    )
                    if (fileBytes != null) {
                        fileName?.let { ValueRow(stringResource(R.string.restore_file_label), it) }
                        OutlinedTextField(
                            value = passphrase,
                            onValueChange = { passphrase = it },
                            label = { Text(stringResource(R.string.files_passphrase)) },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        PrimaryAction(
                            stringResource(R.string.restore_open),
                            onClick = { open() },
                            enabled = passphrase.isNotEmpty(),
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                }

                BackupRestoreStage.OPENING -> {
                    CircularProgressIndicator()
                    Text(stringResource(R.string.restore_opening), style = MaterialTheme.typography.bodyMedium)
                }

                BackupRestoreStage.PREVIEW -> {
                    val found = incoming
                    if (found != null) {
                        if (found.newerFormat) ErrorText(stringResource(R.string.restore_newer))
                        SectionHeader(stringResource(R.string.restore_holds_title))
                        val newIdentities = found.keys.identities.count { !KeyPortability.isKnown(vault, it) }
                        val newRecipients = found.keys.recipients.count { !KeyPortability.isKnown(vault, it) }
                        val newSigners = found.keys.signers.count { it.isEnforceable() && !KeyPortability.isKnown(vault, it) }
                        val newNotes = FullBackup.newNotes(vault.notes, found.notes).size
                        ValueRow(
                            stringResource(R.string.backup_count_identities),
                            stringResource(R.string.restore_count_new, found.keys.identities.size, newIdentities),
                        )
                        ValueRow(
                            stringResource(R.string.backup_count_recipients),
                            stringResource(R.string.restore_count_new, found.keys.recipients.size, newRecipients),
                        )
                        ValueRow(
                            stringResource(R.string.backup_count_signers),
                            stringResource(R.string.restore_count_new, found.keys.signers.size, newSigners),
                        )
                        ValueRow(
                            stringResource(R.string.backup_count_notes),
                            stringResource(R.string.restore_count_new, found.notes.size, newNotes),
                        )
                        Text(
                            stringResource(R.string.restore_merge_note),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        if (!found.settings.isEmpty) {
                            SwitchRow(
                                title = stringResource(R.string.restore_settings_switch),
                                checked = applySettings,
                                onCheckedChange = { applySettings = it },
                                subtitle = stringResource(R.string.restore_settings_detail),
                            )
                        }
                        PrimaryAction(
                            stringResource(R.string.restore_confirm),
                            onClick = { restore() },
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                }

                BackupRestoreStage.DONE -> {
                    val done = summary
                    VerdictPanel(
                        title = stringResource(R.string.restore_done),
                        detail = null,
                        color = AgeStatus.colors.success,
                        icon = Icons.Filled.CheckCircle,
                    )
                    if (done != null) {
                        SectionHeader(stringResource(R.string.restore_added_title))
                        ValueRow(stringResource(R.string.backup_count_identities), done.identitiesAdded.toString())
                        ValueRow(stringResource(R.string.backup_count_recipients), done.recipientsAdded.toString())
                        ValueRow(stringResource(R.string.backup_count_signers), done.signersAdded.toString())
                        ValueRow(stringResource(R.string.backup_count_notes), done.notesAdded.toString())
                        ValueRow(stringResource(R.string.restore_skipped), done.skipped.toString())
                        if (done.settingsApplied) {
                            ValueRow(stringResource(R.string.backup_count_settings), stringResource(R.string.restore_settings_restored))
                        }
                    }
                    PrimaryAction(stringResource(R.string.app_done), onClick = onBack, modifier = Modifier.fillMaxWidth())
                }
            }
        }
    }
}
