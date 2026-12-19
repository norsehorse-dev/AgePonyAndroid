package com.agepony.app.ui.sign

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.platform.LocalContext
import com.agepony.app.ui.components.NavRow
import com.agepony.app.ui.components.SectionHeader
import com.agepony.app.ui.files.SafIo
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.agepony.app.R
import com.agepony.app.signing.MinisignKeys
import com.agepony.app.ui.components.ErrorText
import com.agepony.app.ui.components.ListDivider
import com.agepony.app.ui.components.PrimaryAction
import com.agepony.app.ui.components.SecondaryAction
import com.agepony.app.ui.components.StatusText
import com.agepony.app.ui.components.ValueRow
import com.agepony.app.ui.components.VerdictPanel
import com.agepony.app.ui.theme.AgeStatus
import com.agepony.app.ui.theme.mono
import com.agepony.app.vault.StoredSignerSource
import com.agepony.app.vault.Vault
import com.agepony.core.signing.Minisign

/**
 * The verdict for a `.minisig` (5.4.0), inside Verify a file's result column. A Minisign
 * signature names its key only by an 8-byte id. A key in the vault with that id is used without
 * asking. When there is none the screen doesn't call the signature bad: it lists the Minisign
 * keys the vault holds, so one can be picked and tried whatever its id, and takes the signer's
 * public key pasted or from a `.pub` file ([onCheckWithKey]; `anyKeyId` is true for a key picked
 * from the list). A legacy signature, which minisign refuses unless told otherwise, is checked
 * only when the user asks ([onAllowLegacy]).
 */
@Composable
internal fun MinisignResultDetails(
    vault: Vault,
    r: MinisignKeys.Result,
    onCheckWithKey: (key: Minisign.PublicKey, anyKeyId: Boolean) -> Unit,
    onAllowLegacy: () -> Unit,
    forText: Boolean = false,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var showAddSigner by remember(r) { mutableStateOf(false) }
    var addedName by remember(r) { mutableStateOf<String?>(null) }
    var pasted by remember(r) { mutableStateOf("") }
    var pasteError by remember(r) { mutableStateOf<String?>(null) }
    val needsKey = r.trust == MinisignKeys.Trust.INVALID && r.failure == MinisignKeys.Failure.WRONG_KEY
    val legacyHeld = r.trust == MinisignKeys.Trust.INVALID && r.failure == MinisignKeys.Failure.LEGACY

    when {
        r.trust == MinisignKeys.Trust.TRUSTED -> VerdictPanel(
            title = r.signerName?.let { stringResource(R.string.sign_verify_signed_by, it) }
                ?: stringResource(R.string.sign_verify_signed_by_known_key),
            detail = null,
            color = AgeStatus.colors.success,
            icon = Icons.Filled.CheckCircle,
        )
        r.trust == MinisignKeys.Trust.VALID_UNKNOWN -> VerdictPanel(
            title = stringResource(R.string.sign_verify_unknown_title),
            detail = stringResource(R.string.sign_minisign_unknown_detail),
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            icon = Icons.Filled.Info,
        )
        r.trust == MinisignKeys.Trust.NOT_CHECKED -> VerdictPanel(
            title = stringResource(R.string.sign_minisign_not_checked_title),
            detail = stringResource(R.string.sign_minisign_not_checked_detail),
            color = AgeStatus.colors.warning,
            icon = Icons.Filled.Warning,
        )
        needsKey -> VerdictPanel(
            title = stringResource(R.string.sign_minisign_need_key_title),
            detail = stringResource(R.string.sign_minisign_need_key_detail, r.keyIdHex ?: ""),
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            icon = Icons.Filled.Info,
        )
        legacyHeld -> VerdictPanel(
            title = stringResource(R.string.sign_minisign_legacy_title),
            detail = stringResource(R.string.sign_minisign_legacy_detail),
            color = AgeStatus.colors.warning,
            icon = Icons.Filled.Warning,
        )
        else -> VerdictPanel(
            title = stringResource(R.string.sign_verify_invalid_title),
            detail = stringResource(
                when (r.failure) {
                    MinisignKeys.Failure.COMMENT_MISMATCH -> R.string.sign_minisign_reason_comment
                    MinisignKeys.Failure.MALFORMED -> R.string.sign_minisign_reason_malformed
                    // An SLH-DSA signature covers the comment too: a changed one can't be told apart.
                    else -> when {
                        forText -> R.string.text_verify_mismatch
                        r.algorithm == Minisign.Algorithm.SLH_DSA -> R.string.sign_minisign_reason_mismatch_slhdsa
                        else -> R.string.sign_minisign_reason_mismatch
                    }
                }
            ),
            color = AgeStatus.colors.failure,
            icon = Icons.Filled.Warning,
        )
    }

    Column(Modifier.fillMaxWidth()) {
        r.algorithm?.let { algorithm ->
            ValueRow(
                stringResource(R.string.sign_verify_key_type_label),
                stringResource(
                    when (algorithm) {
                        Minisign.Algorithm.ED25519 ->
                            if (r.legacy) R.string.sign_minisign_type_ed25519_legacy else R.string.sign_minisign_type_ed25519
                        Minisign.Algorithm.SLH_DSA -> R.string.sign_minisign_type_slh_dsa
                    }
                ),
            )
            ListDivider()
        }
        r.keyIdHex?.let { keyId ->
            ValueRow(stringResource(R.string.sign_minisign_key_id_label), keyId, mono = true)
            ListDivider()
        }
        // Shown only once the signature covering it has verified.
        r.trustedComment?.let { comment ->
            Text(
                stringResource(R.string.sign_minisign_comment_shown_label),
                style = MaterialTheme.typography.bodyLarge,
                modifier = Modifier.padding(top = 8.dp),
            )
            Text(
                comment.replace('\t', ' '),
                style = MaterialTheme.typography.mono,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(top = 4.dp, bottom = 8.dp),
            )
            ListDivider()
        }
    }

    if (needsKey) {
        // A key picked from the list was tried and isn't the one.
        r.triedKeyIdHex?.let { tried ->
            ErrorText(stringResource(R.string.sign_minisign_picked_not_it, tried))
        }
        // 5.4.0: the vault's own Minisign keys first. One of them may be the signer's under
        // another key id, and picking is easier than pasting on a phone.
        val stored = remember(vault.identities.size, vault.signers.size, r.algorithm) {
            MinisignKeys.storedKeys(vault.identities.toList(), vault.signers.toList())
                .filter { it.key.algorithm == r.algorithm }
        }
        if (stored.isNotEmpty()) {
            SectionHeader(stringResource(R.string.sign_minisign_stored_keys))
            Column(Modifier.fillMaxWidth()) {
                stored.forEach { entry ->
                    NavRow(
                        title = entry.name,
                        subtitle = stringResource(
                            if (entry.isOwn) R.string.sign_minisign_stored_own else R.string.sign_minisign_stored_signer,
                            entry.key.keyIdHex,
                        ),
                        onClick = { onCheckWithKey(entry.key, true) },
                    )
                    ListDivider()
                }
            }
            SectionHeader(stringResource(R.string.sign_minisign_other_key))
        }
        val pickKeyFile = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            if (uri == null) return@rememberLauncherForActivityResult
            scope.launch {
                val text = runCatching {
                    withContext(Dispatchers.IO) {
                        SafIo.openInput(context, uri).use { String(it.readBytes(), Charsets.UTF_8) }
                    }
                }.getOrNull()
                val key = text?.let { MinisignKeys.publicKeyOrNull(it) }
                if (key == null) {
                    pasteError = context.getString(R.string.sign_minisign_paste_not_key)
                } else {
                    pasted = key.toBase64()
                    pasteError = null
                }
            }
        }
        SecondaryAction(
            stringResource(R.string.sign_minisign_choose_key_file),
            onClick = {
                vault.autoLockSuppressed = true
                pickKeyFile.launch(arrayOf("*/*"))
            },
            modifier = Modifier.fillMaxWidth(),
        )
        OutlinedTextField(
            value = pasted,
            onValueChange = { pasted = it; pasteError = null },
            label = { Text(stringResource(R.string.sign_minisign_paste_key_label)) },
            minLines = 2,
            modifier = Modifier.fillMaxWidth(),
        )
        pasteError?.let { ErrorText(it) }
        val notAKey = stringResource(R.string.sign_minisign_paste_not_key)
        val otherKey = stringResource(R.string.sign_minisign_paste_other_key)
        PrimaryAction(
            stringResource(R.string.sign_minisign_check_with_key),
            onClick = {
                val key = MinisignKeys.publicKeyOrNull(pasted)
                when {
                    key == null -> pasteError = notAKey
                    key.keyIdHex != r.keyIdHex || key.algorithm != r.algorithm -> pasteError = otherKey.format(key.keyIdHex)
                    else -> onCheckWithKey(key, false)
                }
            },
            enabled = pasted.isNotBlank(),
            modifier = Modifier.fillMaxWidth(),
        )
    }

    if (legacyHeld) {
        SecondaryAction(
            stringResource(R.string.sign_minisign_check_legacy),
            onClick = onAllowLegacy,
            modifier = Modifier.fillMaxWidth(),
        )
    }

    val unknownKey = r.publicKey
    if (addedName != null) {
        StatusText(
            text = stringResource(R.string.sign_verify_added_signer, addedName ?: ""),
            color = AgeStatus.colors.success,
            icon = Icons.Filled.CheckCircle,
        )
    } else if (r.trust == MinisignKeys.Trust.VALID_UNKNOWN && unknownKey != null) {
        PrimaryAction(
            stringResource(R.string.sign_verify_add_signer),
            onClick = { showAddSigner = true },
            modifier = Modifier.fillMaxWidth(),
        )
    }

    if (showAddSigner && unknownKey != null) {
        AddSignerNameDialog(
            fingerprint = unknownKey.keyIdHex,
            onConfirm = { name ->
                val added = vault.addSigner(MinisignKeys.signerOf(name, unknownKey, StoredSignerSource.FROM_VERIFICATION))
                addedName = if (added) name else null
                showAddSigner = false
            },
            onDismiss = { showAddSigner = false },
        )
    }
}
