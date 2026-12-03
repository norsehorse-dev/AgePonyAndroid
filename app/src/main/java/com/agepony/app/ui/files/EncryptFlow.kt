package com.agepony.app.ui.files

import com.agepony.app.ui.UserMessage
import android.content.Context
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.mutableStateOf
import com.agepony.app.ui.util.rememberHaptics
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import androidx.annotation.StringRes
import com.agepony.app.R
import com.agepony.app.ui.security.securityKeyWorkingText
import com.agepony.app.signing.FileSigner
import com.agepony.app.share.ShareOut
import com.agepony.app.vault.FileEncryptor
import com.agepony.app.vault.HideFileName
import com.agepony.app.vault.ScryptMemoryException
import com.agepony.app.vault.StoredIdentity
import com.agepony.app.vault.Vault
import com.agepony.core.archive.SignedBundle
import com.agepony.core.archive.TarArchive
import com.agepony.core.recipients.AgeRecipient
import com.agepony.core.signing.SSHSig
import com.agepony.core.signing.SignatureStanza
import com.agepony.app.ui.sign.SecurityKeyPinDialog
import com.agepony.app.ui.sign.SecurityKeyPinRequest
import com.agepony.app.ui.sign.rememberSecurityKeyPinRequest
import com.agepony.app.ui.sign.signHashedAskingPin
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.BufferedOutputStream
import java.io.InputStream
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Icon
import com.agepony.app.ui.components.AgeScreen
import com.agepony.app.ui.components.DoneAction
import com.agepony.app.ui.components.OneLineValue
import com.agepony.app.ui.components.PrimaryAction
import com.agepony.app.ui.components.RowAction
import com.agepony.app.ui.components.SectionFooter
import com.agepony.app.ui.components.ErrorText
import com.agepony.app.ui.components.ListDivider
import com.agepony.app.ui.components.RadioRow
import com.agepony.app.ui.components.SectionHeader
import com.agepony.app.ui.components.SwitchRow
import com.agepony.app.ui.components.VerdictPanel
import com.agepony.app.ui.theme.AgeStatus

//
// Encrypt flow. Android counterpart of iOS's EncryptFlow:
//   pick inputs (SAF) -> choose one archive or one file each -> configure -> pick destination
//   -> stream -> done.
//
// Nothing is held in memory. The destination is chosen *before* the work starts, because
// streaming needs somewhere to write as it goes; the old order (encrypt into a ByteArray, then
// ask where to save) is what made a 130 MB file impossible on a phone.
//
// Encrypt-and-sign: SSHSIG signs a hash, so a signed file is read twice, once to hash and once
// to encrypt, rather than being held. The signature and payload travel in a SignedBundle
// (sign-then-encrypt), so the signer stays hidden inside the ciphertext and the output is one file.
//
// 3.2.0 (GitHub issue #2) reshaped the setup around encrypting more than one file in a sitting:
//   - Recipients are chosen inline on the Configure screen instead of on a second full screen,
//     so the whole setup is one window.
//   - "Armor as text" and passphrase mode are remembered between files and between launches.
//   - The passphrase is held until the vault locks, so a run of files asks for it once.
//   - Finishing an encrypt keeps every one of those choices and goes straight to picking the
//     next files, rather than resetting to an empty form.
//

private enum class EncryptStage { PICK, MODE, CONFIGURE, WORKING, DONE }

/** What a batch of files should turn into. Asked whenever more than one file is picked. */
private enum class OutputMode { BUNDLE, SEPARATE }

/** Which pass of the work is running, for the progress line. */
private enum class EncryptPhase { SIGNING, KEY_TAP, ENCRYPTING }

/** One line of the per-file results list. */
private class EncryptResult(val name: String, val ok: Boolean, val detail: String)

/**
 * The chosen signing identity plus the FileSigner that routes it. Hardware keys prompt
 * for biometrics from inside the encrypt pass (FileSigner.signHashed hops to the main
 * thread for the prompt).
 *
 * 5.2.0: security keys too. The signature covers the payload's SHA-512, which the first
 * pass has computed by the time [sign] runs, so the tap lands between the hashing pass and
 * the encrypt pass, before anything is written. A key that wants its PIN asks through
 * [pinRequest]; the PIN that worked is kept for the rest of the run, so a batch of files
 * asks once (each file is still its own tap).
 */
private class SignChoice(
    val identity: StoredIdentity,
    val fileSigner: FileSigner,
    private val pinRequest: SecurityKeyPinRequest,
) {
    private var pin: String? = null

    suspend fun sign(messageHash: ByteArray, namespace: String, onPhase: (EncryptPhase) -> Unit): String {
        if (!FileSigner.isSecurityKey(identity)) return fileSigner.signHashed(identity, messageHash, namespace)
        onPhase(EncryptPhase.KEY_TAP)
        val (signature, usedPin) = fileSigner.signHashedAskingPin(identity, messageHash, namespace, pinRequest, pin)
        pin = usedPin
        return signature
    }
}

@Composable
fun EncryptFlow(
    vault: Vault,
    modifier: Modifier = Modifier,
    initialUris: List<Uri>? = null,
    onClose: () -> Unit,
) {
    val context = LocalContext.current
    val activity = context as FragmentActivity
    val scope = rememberCoroutineScope()

    var stage by remember { mutableStateOf(EncryptStage.PICK) }
    var sources by remember { mutableStateOf<List<SourceRef>>(emptyList()) }
    var mode by remember { mutableStateOf(OutputMode.BUNDLE) }

    // Recipient state is hoisted into a RecipientSelection so collapsing the inline picker — or
    // finishing a file and coming back for the next — does not wipe the choices.
    val selection = rememberRecipientSelection(vault, seedSessionPassphrase = true)
    var pickerOpen by remember { mutableStateOf(false) }
    var recipients by remember { mutableStateOf<List<AgeRecipient>>(emptyList()) }
    // A passphrase still held from earlier in this unlocked session counts as already chosen.
    var passphrase by remember { mutableStateOf(vault.sessionPassphrase) }

    var signerId by remember { mutableStateOf<String?>(null) }
    var armor by remember { mutableStateOf(vault.armorDefault) }
    // Hide file name (5.2.0, AgePonyiOS #4): remembered like armor, off by default. The name for
    // the encrypted file is not remembered: it labels one file, or one batch.
    var hideName by remember { mutableStateOf(vault.hideFileNameDefault) }
    var customOuterName by remember { mutableStateOf("") }
    /** Whether the finished output hides its name, for the done screen. */
    var outputHidesName by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }

    var phase by remember { mutableStateOf(EncryptPhase.ENCRYPTING) }
    var bytesDone by remember { mutableStateOf(0L) }
    var bytesTotal by remember { mutableStateOf(0L) }
    var fileIndex by remember { mutableStateOf(0) }
    var results by remember { mutableStateOf<List<EncryptResult>>(emptyList()) }
    var savedName by remember { mutableStateOf<String?>(null) }
    var savedUri by remember { mutableStateOf<Uri?>(null) }

    val totalSize = sources.sumOf { it.size }
    val separate = sources.size > 1 && mode == OutputMode.SEPARATE
    val hasRecipientChoice = recipients.isNotEmpty() || !passphrase.isNullOrEmpty()

    // A security key's PIN, asked for mid-run when the key wants one (5.2.0).
    val skPinRequest = rememberSecurityKeyPinRequest()

    fun signerKey(): SignChoice? {
        val id = signerId ?: return null
        val identity = vault.identities.firstOrNull { it.id == id } ?: return null
        return SignChoice(identity, FileSigner(activity), skPinRequest)
    }

    fun beginEncrypt(uris: List<Uri>) {
        if (uris.isEmpty()) return
        error = null
        scope.launch {
            try {
                val refs = withContext(Dispatchers.IO) { uris.map { SafIo.sourceRef(context, it) } }
                sources = refs
                stage = if (refs.size > 1) EncryptStage.MODE else EncryptStage.CONFIGURE
            } catch (e: Exception) {
                error = UserMessage.text(context, e, R.string.files_encrypt_read_failed)
            }
        }
    }

    val openInput = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenMultipleDocuments()
    ) { uris: List<Uri> -> beginEncrypt(uris) }

    var initialConsumed by rememberSaveable { mutableStateOf(false) }
    LaunchedEffect(initialUris) {
        if (!initialConsumed && initialUris != null) { initialConsumed = true; beginEncrypt(initialUris) }
    }

    // Single output: one file in, or several bundled into one archive.
    val createOutput = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument(SafIo.MIME_OCTET)
    ) { uri: Uri? ->
        if (uri == null) {
            stage = EncryptStage.CONFIGURE
            return@rememberLauncherForActivityResult
        }
        val picked = sources
        val bundle = picked.size > 1
        val signer = signerKey()
        val recips = recipients
        val pass = passphrase
        val useArmor = armor
        val hide = hideName
        val workFactor = vault.scryptWorkFactor
        error = null
        phase = if (signer != null) EncryptPhase.SIGNING else EncryptPhase.ENCRYPTING
        bytesDone = 0L
        bytesTotal = if (signer != null) totalSize * 2 else totalSize
        fileIndex = 1
        stage = EncryptStage.WORKING
        scope.launch {
            try {
                withContext(Dispatchers.IO) {
                    encryptToDocument(
                        context = context,
                        sources = picked,
                        dest = uri,
                        bundle = bundle,
                        recipients = recips,
                        passphrase = pass,
                        signer = signer,
                        armor = useArmor,
                        workFactor = workFactor,
                        hideName = hide,
                        onPhase = { phase = it },
                        onBytes = { delta -> bytesDone += delta },
                    )
                }
                savedName = withContext(Dispatchers.IO) { SafIo.queryNameSize(context, uri).first }
                savedUri = uri
                outputHidesName = hide
                stage = EncryptStage.DONE
            } catch (e: ScryptMemoryException) {
                error = UserMessage.text(context, e, R.string.files_encrypt_failed)
                stage = EncryptStage.CONFIGURE
            } catch (e: OutOfMemoryError) {
                error = context.getString(outOfMemoryMessage(!pass.isNullOrEmpty()))
                stage = EncryptStage.CONFIGURE
            } catch (e: Exception) {
                error = UserMessage.textUnlessCancelled(context, e, R.string.files_encrypt_failed)
                stage = EncryptStage.CONFIGURE
            }
        }
    }

    // One encrypted file per input, written into a folder the user grants.
    val pickFolder = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocumentTree()
    ) { tree: Uri? ->
        if (tree == null) {
            stage = EncryptStage.CONFIGURE
            return@rememberLauncherForActivityResult
        }
        val picked = sources
        val signer = signerKey()
        val recips = recipients
        val pass = passphrase
        val useArmor = armor
        val hide = hideName
        // One name each, in pick order: random, or the typed name numbered box-1, box-2.
        val outerNames = if (hide) HideFileName.batchOuterNames(picked.size, customOuterName) else null
        val workFactor = vault.scryptWorkFactor
        error = null
        phase = if (signer != null) EncryptPhase.SIGNING else EncryptPhase.ENCRYPTING
        bytesDone = 0L
        bytesTotal = if (signer != null) totalSize * 2 else totalSize
        fileIndex = 1
        results = emptyList()
        stage = EncryptStage.WORKING
        scope.launch {
            try {
                val collected = ArrayList<EncryptResult>()
                withContext(Dispatchers.IO) {
                    encryptToFolder(
                        context = context,
                        sources = picked,
                        tree = tree,
                        recipients = recips,
                        passphrase = pass,
                        signer = signer,
                        armor = useArmor,
                        workFactor = workFactor,
                        hideName = hide,
                        outerNames = outerNames,
                        onPhase = { phase = it },
                        onFile = { index -> fileIndex = index },
                        onBytes = { delta -> bytesDone += delta },
                        onResult = { item ->
                            collected.add(item)
                            results = collected.toList()
                        },
                    )
                }
                outputHidesName = hide
                stage = EncryptStage.DONE
            } catch (e: ScryptMemoryException) {
                error = UserMessage.text(context, e, R.string.files_encrypt_failed)
                stage = EncryptStage.CONFIGURE
            } catch (e: OutOfMemoryError) {
                error = context.getString(outOfMemoryMessage(!pass.isNullOrEmpty()))
                stage = EncryptStage.CONFIGURE
            } catch (e: java.util.concurrent.CancellationException) {
                // The screen going away cancels the job: let that through.
                ensureActive()
                // The person stopped the batch (a cancelled security key PIN). Files already
                // written stay in the folder, so show them instead of going back to the form.
                if (results.isNotEmpty()) {
                    outputHidesName = hide
                    stage = EncryptStage.DONE
                } else {
                    stage = EncryptStage.CONFIGURE
                }
            } catch (e: Exception) {
                error = UserMessage.textUnlessCancelled(context, e, R.string.files_encrypt_failed)
                stage = EncryptStage.CONFIGURE
            }
        }
    }

    /** Clear only what belongs to the files just handled; recipients and settings stay. */
    fun clearJob() {
        sources = emptyList()
        mode = OutputMode.BUNDLE
        results = emptyList()
        savedName = null
        savedUri = null
        bytesDone = 0L
        bytesTotal = 0L
        fileIndex = 0
        error = null
        customOuterName = ""
        outputHidesName = false
    }

    /**
     * Issue #2, item 5: finishing an encrypt used to drop every choice and put the user back at an
     * empty form. Now it keeps recipients, passphrase, signer and armor and opens the file picker,
     * so the next file is one tap away.
     */
    fun encryptMore() {
        clearJob()
        stage = EncryptStage.PICK
        vault.autoLockSuppressed = true
        openInput.launch(arrayOf("*/*"))
    }

    /** Throw away the whole setup, including recipients and any remembered passphrase. */
    fun startOver() {
        clearJob()
        recipients = emptyList()
        passphrase = null
        signerId = null
        pickerOpen = false
        selection.clear()
        vault.forgetSessionPassphrase()
        stage = EncryptStage.PICK
    }

    val haptics = rememberHaptics()
    LaunchedEffect(stage) { if (stage == EncryptStage.DONE) haptics.success() }

    // Leaving mid-write would cancel the job and leave a partial file, so back is held
    // while the work runs.
    if (stage == EncryptStage.WORKING) BackHandler {}
    SecurityKeyPinDialog(skPinRequest)
    val onBack: (() -> Unit)? = when (stage) {
        EncryptStage.PICK, EncryptStage.DONE -> onClose
        EncryptStage.MODE -> fun() { stage = EncryptStage.PICK }
        EncryptStage.CONFIGURE -> fun() { if (pickerOpen) pickerOpen = false else onClose() }
        EncryptStage.WORKING -> null
    }

    AgeScreen(
        title = stringResource(R.string.files_encrypt),
        modifier = modifier,
        onBack = onBack,
        actions = { if (stage == EncryptStage.DONE) DoneAction(onClose) },
    ) { padding ->
    Column(Modifier.fillMaxSize().padding(padding)) {
        when (stage) {
            EncryptStage.PICK -> Column(
                Modifier.fillMaxSize().padding(24.dp),
                verticalArrangement = Arrangement.spacedBy(16.dp),
            ) {
                Text(
                    stringResource(R.string.files_encrypt_pick_intro),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                if (hasRecipientChoice) {
                    Text(
                        stringResource(
                            R.string.files_encrypt_still_set,
                            recipientSummary(recipients.size, passphrase),
                            stringResource(if (armor) R.string.files_encrypt_output_armored else R.string.files_encrypt_output_binary),
                        ),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                if (error != null) ErrorText(error!!)
                Button(
                    onClick = { vault.autoLockSuppressed = true; openInput.launch(arrayOf("*/*")) },
                    modifier = Modifier.fillMaxWidth(),
                ) { Text(stringResource(R.string.files_pick_files)) }
                if (hasRecipientChoice) {
                    TextButton(onClick = { startOver() }) { Text(stringResource(R.string.files_encrypt_clear_choices)) }
                }
                TextButton(onClick = onClose) { Text(stringResource(R.string.action_cancel)) }
            }

            EncryptStage.MODE -> Column(
                Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(24.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                SectionHeader(pluralStringResource(R.plurals.files_encrypt_file_count, sources.size, sources.size))
                Text(
                    stringResource(R.string.files_encrypt_mode_question),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )

                RadioRow(
                    selected = mode == OutputMode.BUNDLE,
                    title = stringResource(R.string.files_encrypt_mode_bundle),
                    subtitle = pluralStringResource(R.plurals.files_encrypt_mode_bundle_detail, sources.size, sources.size),
                    onClick = { mode = OutputMode.BUNDLE },
                )
                RadioRow(
                    selected = mode == OutputMode.SEPARATE,
                    title = stringResource(R.string.files_encrypt_mode_separate),
                    subtitle = pluralStringResource(R.plurals.files_encrypt_mode_separate_detail, sources.size, sources.size),
                    onClick = { mode = OutputMode.SEPARATE },
                )

                Button(onClick = { stage = EncryptStage.CONFIGURE }, modifier = Modifier.fillMaxWidth()) {
                    Text(stringResource(R.string.files_action_continue))
                }
            }

            EncryptStage.CONFIGURE -> Column(
                Modifier.fillMaxSize().imePadding().verticalScroll(rememberScrollState()).padding(24.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                SectionHeader(stringResource(R.string.files_encrypt_section_source))
                if (sources.size > 1) {
                    Text(
                        if (separate) {
                            pluralStringResource(R.plurals.files_encrypt_source_separate, sources.size, sources.size)
                        } else {
                            pluralStringResource(R.plurals.files_encrypt_source_bundle, sources.size, sources.size)
                        },
                        style = MaterialTheme.typography.bodyLarge, maxLines = 1, overflow = TextOverflow.Ellipsis,
                    )
                } else {
                    // One file: its name on one line, cut in the middle so the extension stays.
                    OneLineValue(sources.firstOrNull()?.name ?: "file", color = MaterialTheme.colorScheme.onSurface)
                }
                // 0 means the provider reported no size; say nothing rather than "0 B".
                if (totalSize > 0) {
                    Text(
                        SafIo.humanSize(LocalContext.current, totalSize),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    TextButton(onClick = { vault.autoLockSuppressed = true; openInput.launch(arrayOf("*/*")) }) {
                        Text(stringResource(R.string.files_encrypt_change_files))
                    }
                    if (sources.size > 1) {
                        TextButton(onClick = { stage = EncryptStage.MODE }) { Text(stringResource(R.string.files_encrypt_change_output)) }
                    }
                }

                ListDivider()

                // Recipients, inline. Opening this used to replace the whole screen and then throw
                // the user back to the top of the form on the way out (issue #2, item 4).
                SectionHeader(stringResource(R.string.files_section_recipients))
                Text(recipientSummary(recipients.size, passphrase), style = MaterialTheme.typography.bodyMedium)
                if (!passphrase.isNullOrEmpty()) {
                    Text(
                        stringResource(R.string.files_encrypt_passphrase_kept),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    TextButton(onClick = { pickerOpen = !pickerOpen }) {
                        Text(
                            when {
                                pickerOpen -> stringResource(R.string.action_hide)
                                hasRecipientChoice -> stringResource(R.string.files_encrypt_change_recipients)
                                else -> stringResource(R.string.files_choose_recipients)
                            }
                        )
                    }
                    if (!passphrase.isNullOrEmpty()) {
                        TextButton(onClick = {
                            passphrase = null
                            vault.forgetSessionPassphrase()
                            selection.passphrase = ""
                            selection.passphraseConfirm = ""
                        }) { Text(stringResource(R.string.files_encrypt_forget_passphrase)) }
                    }
                }

                if (pickerOpen) {
                    RecipientPickerContent(
                        vault = vault,
                        selection = selection,
                        modifier = Modifier.fillMaxWidth(),
                        showTitle = false,
                        rememberPassphrase = true,
                        onCancel = { pickerOpen = false },
                        onConfirm = { r, p ->
                            recipients = r
                            passphrase = p
                            pickerOpen = false
                        },
                    )
                }

                ListDivider()

                // Optional signing: in-app SSH keys sign in-process; a hardware key prompts
                // for biometrics during the encrypt; a security key is tapped once the file
                // has been read, before the output is written (5.2.0).
                val signingIdentities = vault.identities.filter { it.type in FileSigner.ENCRYPT_SIGNING_TYPES }
                if (signingIdentities.isNotEmpty()) {
                    SectionHeader(stringResource(R.string.files_encrypt_section_sign))
                    RadioRow(selected = signerId == null, title = stringResource(R.string.files_encrypt_dont_sign), onClick = { signerId = null })
                    signingIdentities.forEach { id ->
                        RadioRow(
                            selected = signerId == id.id,
                            title = id.name,
                            subtitle = KeyPickerText.subtitle(context, id),
                            onClick = { signerId = id.id },
                        )
                    }
                    Text(
                        stringResource(R.string.files_encrypt_sign_detail),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    if (signingIdentities.any { it.id == signerId && FileSigner.isSecurityKey(it) }) {
                        Text(
                            stringResource(
                                if (sources.size > 1 && separate) R.string.files_encrypt_sign_sk_detail_each
                                else R.string.files_encrypt_sign_sk_detail,
                            ),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    ListDivider()
                }

                // Remembered across files and launches (issue #2, item 1); the same switch
                // lives in Settings under Encryption.
                SwitchRow(
                    title = stringResource(R.string.files_encrypt_armor),
                    subtitle = stringResource(
                        if (armor) R.string.files_encrypt_armor_on else R.string.files_encrypt_armor_off,
                    ),
                    checked = armor,
                    onCheckedChange = { armor = it; vault.armorDefault = it },
                )

                // Hide file name (5.2.0). What the subtitle promises depends on the carrier: a
                // passphrase file can't take the name stanza, so unless it's signed (the signed
                // bundle keeps the name) it goes in a small tar wrapper.
                SwitchRow(
                    title = stringResource(R.string.files_encrypt_hide_name),
                    subtitle = stringResource(
                        when {
                            !hideName -> R.string.files_encrypt_hide_name_off
                            HideFileName.carrier(!passphrase.isNullOrEmpty(), signerId != null) ==
                                HideFileName.Carrier.NAMED_BUNDLE -> R.string.files_encrypt_hide_name_on_wrapper
                            else -> R.string.files_encrypt_hide_name_on
                        },
                    ),
                    checked = hideName,
                    onCheckedChange = { hideName = it; vault.hideFileNameDefault = it },
                )
                if (hideName) {
                    OutlinedTextField(
                        value = customOuterName,
                        onValueChange = { customOuterName = it },
                        label = { Text(stringResource(R.string.files_encrypt_outer_name)) },
                        placeholder = { Text(stringResource(R.string.files_encrypt_outer_name_random)) },
                        singleLine = true,
                        keyboardOptions = KeyboardOptions(
                            capitalization = KeyboardCapitalization.None,
                            imeAction = ImeAction.Done,
                        ),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    SectionFooter(
                        stringResource(
                            if (separate) R.string.files_encrypt_outer_name_hint_batch else R.string.files_encrypt_outer_name_hint,
                        ),
                    )
                }

                if (error != null) ErrorText(error!!)

                // Deliberately dead while the picker is open. Inlining the picker put this button
                // on the same screen as unconfirmed edits, and encrypting from here would use the
                // last *confirmed* choice — quietly sending a file to the previous recipient, or
                // to a passphrase the user was in the middle of replacing with a key.
                val canEncrypt = sources.isNotEmpty() && hasRecipientChoice && !pickerOpen
                if (pickerOpen && hasRecipientChoice) {
                    Text(
                        stringResource(R.string.files_encrypt_confirm_picker_first),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Button(
                    onClick = {
                        vault.autoLockSuppressed = true
                        error = null
                        if (separate) {
                            pickFolder.launch(null)
                        } else {
                            val base = if (sources.size > 1) "bundle.tar" else (sources.firstOrNull()?.name ?: "file")
                            // A hidden name goes inside; the picker offers the outer one.
                            createOutput.launch(
                                if (hideName) HideFileName.outerName(customOuterName) else FileEncryptor.encryptedName(base),
                            )
                        }
                    },
                    enabled = canEncrypt,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        when {
                            separate -> stringResource(R.string.files_encrypt_folder_and_encrypt)
                            signerId != null -> stringResource(R.string.files_encrypt_sign_and_encrypt)
                            else -> stringResource(R.string.files_encrypt_destination_and_encrypt)
                        }
                    )
                }
                TextButton(onClick = onClose) { Text(stringResource(R.string.action_cancel)) }
            }

            EncryptStage.WORKING -> Column(
                Modifier.fillMaxSize().padding(24.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.Center,
            ) {
                if (bytesTotal > 0) {
                    LinearProgressIndicator(
                        progress = { (bytesDone.toFloat() / bytesTotal.toFloat()).coerceIn(0f, 1f) },
                        modifier = Modifier.fillMaxWidth(),
                        color = MaterialTheme.colorScheme.primary,
                    )
                } else {
                    CircularProgressIndicator(color = MaterialTheme.colorScheme.primary)
                }
                Text(
                    if (phase == EncryptPhase.KEY_TAP) {
                        // The file has been read; the key signs its hash before anything is written.
                        securityKeyWorkingText()
                    } else if (sources.size > 1 && separate) {
                        stringResource(
                            if (phase == EncryptPhase.SIGNING) R.string.files_encrypt_signing_n else R.string.files_encrypt_encrypting_n,
                            fileIndex,
                            sources.size,
                        )
                    } else {
                        stringResource(
                            if (phase == EncryptPhase.SIGNING) R.string.files_encrypt_signing else R.string.files_encrypting,
                        )
                    },
                    modifier = Modifier.padding(top = 16.dp),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                if (bytesTotal > 0) {
                    Text(
                        stringResource(R.string.files_progress_bytes, SafIo.humanSize(LocalContext.current, bytesDone), SafIo.humanSize(LocalContext.current, bytesTotal)),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            EncryptStage.DONE -> Column(
                Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(24.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                if (results.isEmpty()) {
                    VerdictPanel(
                        title = stringResource(R.string.files_encrypt_done),
                        detail = null,
                        color = AgeStatus.colors.success,
                        icon = Icons.Filled.CheckCircle,
                    )
                    savedName?.let { name -> OneLineValue(name) }
                    if (outputHidesName) SectionFooter(stringResource(R.string.files_encrypt_done_hidden_name))
                    // The output is ciphertext, so it can go straight out to another app. Sharing
                    // it is the result's action, so it is the filled button (5.1.0, U4).
                    savedUri?.let { out ->
                        PrimaryAction(
                            stringResource(R.string.files_encrypt_share),
                            onClick = { ShareOut.file(context, out, savedName ?: "encrypted.age") },
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                } else {
                    val okCount = results.count { it.ok }
                    VerdictPanel(
                        title = stringResource(R.string.files_encrypt_done),
                        detail = null,
                        color = if (okCount == results.size) AgeStatus.colors.success else AgeStatus.colors.warning,
                        icon = if (okCount == results.size) Icons.Filled.CheckCircle else Icons.Filled.Warning,
                    )
                    Text(
                        pluralStringResource(R.plurals.files_encrypt_batch_result, results.size, okCount, results.size),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    if (outputHidesName) SectionFooter(stringResource(R.string.files_encrypt_done_hidden_name))
                    ListDivider()
                    results.forEach { item ->
                        Column(Modifier.fillMaxWidth()) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(
                                    if (item.ok) Icons.Filled.CheckCircle else Icons.Filled.Warning,
                                    contentDescription = null,
                                    tint = if (item.ok) AgeStatus.colors.success else AgeStatus.colors.failure,
                                    modifier = Modifier.size(16.dp),
                                )
                                OneLineValue(
                                    item.name,
                                    color = MaterialTheme.colorScheme.onSurface,
                                    modifier = Modifier.padding(start = 8.dp),
                                )
                            }
                            Text(
                                item.detail,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        ListDivider()
                    }
                }
                // Done sits in the app bar; the next files are their own row (5.1.0, U4).
                Column(Modifier.fillMaxWidth()) {
                    if (results.isEmpty()) ListDivider()
                    RowAction(stringResource(R.string.files_encrypt_more), onClick = { encryptMore() })
                    SectionFooter(stringResource(R.string.files_encrypt_more_detail))
                }
            }
        }
    }
    }
}

// ---- Work ----

/**
 * Everything that ends up as a single output document: one file, or several bundled into one
 * archive. Input streams and the output stream are the only buffers involved.
 */
private suspend fun encryptToDocument(
    context: Context,
    sources: List<SourceRef>,
    dest: Uri,
    bundle: Boolean,
    recipients: List<AgeRecipient>,
    passphrase: String?,
    signer: SignChoice?,
    armor: Boolean,
    workFactor: Int,
    hideName: Boolean = false,
    onPhase: (EncryptPhase) -> Unit,
    onBytes: (Long) -> Unit,
) {
    // A tar header carries each entry's size ahead of its bytes, and a signature covers a payload
    // of declared length, so those paths need exact sizes; a plain single-file encrypt does not.
    // A hidden name on a passphrase file travels in a tar wrapper, so that needs one too.
    if (sources.isEmpty()) throw IllegalStateException("No files chosen.")
    val needSizes = bundle || signer != null || (hideName && !passphrase.isNullOrEmpty())
    // Staging copies are collected inside the try, so one that fails part way through a batch
    // still has every earlier copy removed in the finally (audit L-19).
    val prepared = ArrayList<PreparedSource>(sources.size)
    try {
        sources.forEach { prepared += SafIo.prepare(context, it, needSizes) }

        val entries = if (bundle) {
            val used = HashSet<String>()
            prepared.map { p ->
                TarArchive.StreamEntry(SafIo.uniqueName(p.name, used), p.size) {
                    CountingInputStream(p.open(), onBytes)
                }
            }
        } else {
            emptyList()
        }

        val payloadName = if (bundle) "bundle.tar" else prepared.first().name
        val payloadSize = if (bundle) TarArchive.sizeOf(entries) else prepared.first().size
        // Hide file name (5.2.0): the name sealed inside. The outer name is the destination's.
        val hiddenName = if (hideName) HideFileName.hiddenName(payloadName, bundle) else null
        fun openPayload(counting: Boolean): InputStream = when {
            bundle -> TarArchive.source(entries)
            counting -> CountingInputStream(prepared.first().open(), onBytes)
            else -> prepared.first().open()
        }

        if (signer != null && passphrase.isNullOrEmpty()) {
            // Signed to public-key recipients: the signature rides in an encrypted v2 header
            // stanza (agepony.com/sig v2), so the output stays a real age file that plain age
            // still reads. The v2 signature covers the plaintext hash and the recipient stanzas
            // (audit L-8), so the file key is made and wrapped first, then the payload is hashed,
            // signed, and read a second time to encrypt. Nothing is buffered.
            onPhase(EncryptPhase.SIGNING)
            val signedEncryption = FileEncryptor.prepareSigned(recipients, hidingName = hiddenName)
            val payloadSha512 = openPayload(counting = true).use { SSHSig.hashStream(it, SSHSig.HASH_SHA512) }
            val signature = signedOrDiscard(context, dest) {
                signer.sign(signedEncryption.messageHash(payloadSha512), SignatureStanza.NAMESPACE_V2, onPhase)
            }
            onPhase(EncryptPhase.ENCRYPTING)
            try {
                openPayload(counting = true).use { input ->
                    BufferedOutputStream(SafIo.openOutput(context, dest)).use { out ->
                        FileEncryptor.encryptSignedV2Stream(signedEncryption, input, payloadSha512, signature, armor, out)
                        out.flush()
                    }
                }
            } catch (t: Throwable) {
                // A source that changed between the two reads throws only after the whole file
                // is written, and its signature would not verify: don't leave it behind.
                SafIo.discard(context, dest)
                throw t
            }
        } else {
            val plaintext: InputStream = if (signer == null) {
                openPayload(counting = true)
            } else {
                // Passphrase files can't carry a sig stanza (scrypt must stand alone), so the
                // signature travels in a v2 SignedBundle, which also covers the name (audit L-8).
                onPhase(EncryptPhase.SIGNING)
                val payloadSha512 = openPayload(counting = true).use { SSHSig.hashStream(it, SSHSig.HASH_SHA512) }
                val signature = signedOrDiscard(context, dest) {
                    signer.sign(SignedBundle.v2MessageHash(payloadName, payloadSha512), SignedBundle.NAMESPACE_V2, onPhase)
                }
                SignedBundle.bundleSourceV2(payloadName, payloadSize, openPayload(counting = true), signature)
            }

            onPhase(EncryptPhase.ENCRYPTING)
            plaintext.use { input ->
                BufferedOutputStream(SafIo.openOutput(context, dest)).use { out ->
                    if (hiddenName != null && signer == null) {
                        // A name stanza for key recipients, a named bundle for a passphrase. A
                        // signed passphrase file's bundle already carries the name.
                        FileEncryptor.encryptStreamHidingName(
                            input, payloadSize, hiddenName, recipients, passphrase, armor, out, workFactor,
                        )
                    } else {
                        FileEncryptor.encryptStream(input, recipients, passphrase, armor, out, workFactor)
                    }
                    out.flush()
                }
            }
        }
    } finally {
        prepared.forEach { it.cleanup() }
    }
}

/**
 * Run the signing step, removing the (still empty) destination if it fails: a cancelled PIN, a
 * key that wasn't tapped in time or a refused prompt leaves no stray file behind (5.2.0).
 */
private suspend fun signedOrDiscard(context: Context, dest: Uri, sign: suspend () -> String): String =
    try {
        sign()
    } catch (t: Throwable) {
        SafIo.discard(context, dest)
        throw t
    }

/** One encrypted file per input, written into [tree]. One failure does not stop the batch. */
private suspend fun encryptToFolder(
    context: Context,
    sources: List<SourceRef>,
    tree: Uri,
    recipients: List<AgeRecipient>,
    passphrase: String?,
    signer: SignChoice?,
    armor: Boolean,
    workFactor: Int,
    hideName: Boolean = false,
    /** With [hideName], one outer name per source in pick order (HideFileName.batchOuterNames). */
    outerNames: List<String>? = null,
    onPhase: (EncryptPhase) -> Unit,
    onFile: (Int) -> Unit,
    onBytes: (Long) -> Unit,
    onResult: (EncryptResult) -> Unit,
) {
    val used = HashSet<String>()
    sources.forEachIndexed { index, ref ->
        onFile(index + 1)
        val outName = SafIo.uniqueName(
            outerNames?.getOrNull(index) ?: FileEncryptor.encryptedName(ref.name),
            used,
        )
        try {
            val destination = SafIo.createInTree(context, tree, outName)
            encryptToDocument(
                context = context,
                sources = listOf(ref),
                dest = destination,
                bundle = false,
                recipients = recipients,
                passphrase = passphrase,
                signer = signer,
                armor = armor,
                workFactor = workFactor,
                hideName = hideName,
                onPhase = onPhase,
                onBytes = onBytes,
            )
            onResult(
                EncryptResult(
                    outName,
                    true,
                    context.getString(
                        if (signer != null) R.string.files_encrypt_item_signed else R.string.files_encrypt_item_done,
                    ),
                ),
            )
        } catch (e: ScryptMemoryException) {
            throw e // the same for every file in the batch; report it once, not N times
        } catch (e: OutOfMemoryError) {
            throw e // a memory failure is not per-file; let the caller report it once
        } catch (e: java.util.concurrent.CancellationException) {
            throw e // the person stopped (a cancelled security key PIN): stop the batch, not one file
        } catch (e: Exception) {
            onResult(EncryptResult(ref.name, false, UserMessage.text(context, e, R.string.files_encrypt_failed)))
        }
    }
}

/**
 * Say which allocation actually failed. Passphrase mode allocates 128 * 2^18 * 8 bytes (256 MiB)
 * inside scrypt no matter how small the file is, so "try a smaller file" is the wrong advice —
 * that was the bug in the 3.0.2 message.
 */
@StringRes
private fun outOfMemoryMessage(usingPassphrase: Boolean): Int =
    if (usingPassphrase) R.string.files_encrypt_oom_passphrase else R.string.files_encrypt_oom

// ---- Small pieces ----

@Composable
private fun recipientSummary(count: Int, passphrase: String?): String = when {
    !passphrase.isNullOrEmpty() -> stringResource(R.string.files_passphrase_only_scrypt)
    count == 0 -> stringResource(R.string.files_recipients_none)
    else -> pluralStringResource(R.plurals.transfer_recipients, count, count)
}
