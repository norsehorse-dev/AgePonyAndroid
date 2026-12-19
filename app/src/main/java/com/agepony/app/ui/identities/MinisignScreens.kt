package com.agepony.app.ui.identities

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.agepony.app.R
import com.agepony.app.security.NativeScrypt
import com.agepony.app.signing.MinisignKeys
import com.agepony.app.ui.UserMessage
import com.agepony.app.ui.components.ErrorText
import com.agepony.app.ui.components.SecondaryAction
import com.agepony.app.ui.components.StatusText
import com.agepony.app.ui.files.SafIo
import com.agepony.app.ui.theme.AgeStatus
import com.agepony.app.vault.StoredIdentity
import com.agepony.app.vault.Vault
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

//
// Minisign keys on the Identities side (5.4.0): making one, and exporting it as the two files
// minisign itself uses, `minisign.pub` and a password-protected `minisign.key`. Import goes
// through the ordinary Import screen, which recognises a `minisign.key`.
//

@Composable
internal fun GenerateMinisign(vault: Vault, onDone: () -> Unit) {
    var name by rememberSaveable { mutableStateOf("") }
    val defaultName = stringResource(R.string.identities_default_name_minisign)
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()

    Column(
        Modifier.fillMaxSize().imePadding().verticalScroll(rememberScrollState()).padding(24.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Text(
            stringResource(R.string.identities_gen_minisign_body),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        OutlinedTextField(
            value = name,
            onValueChange = { name = it },
            label = { Text(stringResource(R.string.identities_name_label)) },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        Button(
            onClick = {
                if (busy) return@Button
                busy = true
                scope.launch {
                    val stored = withContext(Dispatchers.Default) {
                        MinisignKeys.generate(name.trim().ifBlank { defaultName })
                    }
                    vault.addIdentity(stored)
                    busy = false
                    onDone()
                }
            },
            modifier = Modifier.fillMaxWidth(),
        ) { Text(stringResource(if (busy) R.string.identities_generating else R.string.identities_generate)) }
    }
}

/**
 * The two export rows on a Minisign identity's detail page. The public key saves straight away;
 * the secret key asks who is holding the phone ([confirmOwner], the same check as revealing a
 * private key), then for the password the file is locked with.
 */
@Composable
internal fun MinisignExportSection(
    vault: Vault,
    identity: StoredIdentity,
    confirmOwner: (title: String, onGranted: () -> Unit) -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var status by remember(identity.id) { mutableStateOf<String?>(null) }
    var error by remember(identity.id) { mutableStateOf<String?>(null) }
    var askPassword by remember(identity.id) { mutableStateOf(false) }
    var busy by remember(identity.id) { mutableStateOf(false) }
    // The password for the file being written; held only between the dialog and the save.
    var pendingPassword by remember(identity.id) { mutableStateOf<String?>(null) }
    val algorithm = remember(identity.id) { runCatching { MinisignKeys.publicKeyOf(identity).algorithm }.getOrNull() }

    val savePublic = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("text/plain")
    ) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            try {
                val text = MinisignKeys.exportPublicKey(identity)
                withContext(Dispatchers.IO) {
                    SafIo.openOutput(context, uri).use { it.write(text.toByteArray(Charsets.UTF_8)) }
                }
                error = null
                status = context.getString(R.string.identities_minisign_public_saved)
            } catch (e: Exception) {
                status = null
                error = UserMessage.text(context, e, R.string.identities_minisign_export_failed)
            }
        }
    }

    val saveSecret = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument(SafIo.MIME_OCTET)
    ) { uri: Uri? ->
        val password = pendingPassword
        pendingPassword = null
        if (uri == null || password == null) return@rememberLauncherForActivityResult
        busy = true
        scope.launch {
            try {
                val workFactor = vault.scryptWorkFactor
                withContext(Dispatchers.IO) {
                    val text = MinisignKeys.exportSecretKey(
                        identity, password.toByteArray(Charsets.UTF_8), workFactor, NativeScrypt.kdf(context),
                    )
                    SafIo.openOutput(context, uri).use { it.write(text.toByteArray(Charsets.UTF_8)) }
                }
                error = null
                status = context.getString(R.string.identities_minisign_secret_saved)
            } catch (e: Exception) {
                status = null
                error = UserMessage.text(context, e, R.string.identities_minisign_export_failed)
            } finally {
                busy = false
            }
        }
    }

    Column(verticalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
        Text(
            stringResource(R.string.identities_minisign_export_hint),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        SecondaryAction(
            stringResource(R.string.identities_minisign_export_public),
            onClick = {
                status = null
                error = null
                vault.autoLockSuppressed = true
                savePublic.launch(algorithm?.publicKeyFile ?: "minisign.pub")
            },
            modifier = Modifier.fillMaxWidth(),
        )
        SecondaryAction(
            stringResource(if (busy) R.string.identities_minisign_exporting else R.string.identities_minisign_export_secret),
            onClick = {
                status = null
                error = null
                confirmOwner(context.getString(R.string.identities_minisign_export_secret)) { askPassword = true }
            },
            enabled = !busy,
            modifier = Modifier.fillMaxWidth(),
        )
        status?.let { StatusText(text = it, color = AgeStatus.colors.success, icon = Icons.Filled.CheckCircle) }
        error?.let { ErrorText(it) }
    }

    if (askPassword) {
        var password by remember { mutableStateOf("") }
        var again by remember { mutableStateOf("") }
        val matches = password.isNotEmpty() && password == again
        AlertDialog(
            onDismissRequest = { askPassword = false },
            title = { Text(stringResource(R.string.identities_minisign_password_title)) },
            text = {
                Column {
                    Text(stringResource(R.string.identities_minisign_password_body))
                    OutlinedTextField(
                        value = password,
                        onValueChange = { password = it },
                        singleLine = true,
                        label = { Text(stringResource(R.string.identities_minisign_password_label)) },
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                        modifier = Modifier.padding(top = 12.dp),
                    )
                    OutlinedTextField(
                        value = again,
                        onValueChange = { again = it },
                        singleLine = true,
                        label = { Text(stringResource(R.string.identities_minisign_password_again_label)) },
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                        modifier = Modifier.padding(top = 8.dp),
                    )
                    if (again.isNotEmpty() && !matches) {
                        Text(
                            stringResource(R.string.identities_minisign_password_mismatch),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.error,
                            modifier = Modifier.padding(top = 8.dp),
                        )
                    }
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        pendingPassword = password
                        askPassword = false
                        vault.autoLockSuppressed = true
                        saveSecret.launch(algorithm?.secretKeyFile ?: "minisign.key")
                    },
                    enabled = matches,
                ) { Text(stringResource(R.string.identities_minisign_password_save)) }
            },
            dismissButton = {
                TextButton(onClick = { askPassword = false }) { Text(stringResource(R.string.action_cancel)) }
            },
        )
    }
}
