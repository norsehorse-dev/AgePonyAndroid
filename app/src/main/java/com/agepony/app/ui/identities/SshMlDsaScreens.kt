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
import com.agepony.app.ui.UserMessage
import com.agepony.app.ui.components.ErrorText
import com.agepony.app.ui.components.SecondaryAction
import com.agepony.app.ui.components.StatusText
import com.agepony.app.ui.files.SafIo
import com.agepony.app.ui.theme.AgeStatus
import com.agepony.app.vault.StoredIdentity
import com.agepony.app.vault.StoredIdentityType
import com.agepony.app.vault.Vault
import com.agepony.app.vault.b64d
import com.agepony.app.vault.b64e
import com.agepony.core.signing.MlDsa44Ed25519
import com.agepony.core.ssh.OpenSSHKeyWriter
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.UUID

//
// OpenSSH `ssh-mldsa44-ed25519` keys made in the app (5.4.0 RC3, #23): making one, and saving it
// as the two files ssh uses, `id_mldsa44_ed25519.pub` and the private key file, which is always
// locked with a passphrase when it leaves the app.
//

private const val PUBLIC_FILE = "id_mldsa44_ed25519.pub"
private const val PRIVATE_FILE = "id_mldsa44_ed25519"

@Composable
internal fun GenerateSshMlDsa(vault: Vault, onDone: () -> Unit) {
    var name by rememberSaveable { mutableStateOf("") }
    val defaultName = stringResource(R.string.identities_default_name_ssh_mldsa)
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()

    Column(
        Modifier.fillMaxSize().imePadding().verticalScroll(rememberScrollState()).padding(24.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Text(
            stringResource(R.string.identities_gen_ssh_mldsa_body),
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
                        val seeds = MlDsa44Ed25519.generate()
                        try {
                            StoredIdentity(
                                id = UUID.randomUUID().toString(),
                                name = name.trim().ifBlank { defaultName },
                                type = StoredIdentityType.SSH_MLDSA44_ED25519,
                                publicKeyB64 = b64e(MlDsa44Ed25519.publicKey(seeds)),
                                privateKeyB64 = b64e(seeds),
                                sshComment = "agepony",
                                createdAt = System.currentTimeMillis(),
                            )
                        } finally {
                            seeds.fill(0)
                        }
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
 * The two export rows on an `ssh-mldsa44-ed25519` identity's page. The public key line saves
 * straight away; the private key file asks who is holding the phone ([confirmOwner]), then for
 * the passphrase the file is locked with (bcrypt_pbkdf and AES-256-CTR, as ssh-keygen writes it).
 */
@Composable
internal fun SshMlDsaExportSection(
    vault: Vault,
    identity: StoredIdentity,
    confirmOwner: (title: String, onGranted: () -> Unit) -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var status by remember(identity.id) { mutableStateOf<String?>(null) }
    var error by remember(identity.id) { mutableStateOf<String?>(null) }
    var askPassphrase by remember(identity.id) { mutableStateOf(false) }
    var busy by remember(identity.id) { mutableStateOf(false) }
    var pendingPassphrase by remember(identity.id) { mutableStateOf<String?>(null) }

    val savePublic = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("text/plain")
    ) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            try {
                val line = OpenSSHKeyWriter.mlDsa44Ed25519PublicLine(b64d(identity.publicKeyB64), identity.sshComment) + "\n"
                withContext(Dispatchers.IO) {
                    SafIo.openOutput(context, uri).use { it.write(line.toByteArray(Charsets.UTF_8)) }
                }
                error = null
                status = context.getString(R.string.identities_ssh_export_public_saved)
            } catch (e: Exception) {
                status = null
                error = UserMessage.text(context, e, R.string.identities_ssh_export_failed)
            }
        }
    }

    val savePrivate = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument(SafIo.MIME_OCTET)
    ) { uri: Uri? ->
        val passphrase = pendingPassphrase
        pendingPassphrase = null
        if (uri == null || passphrase == null) return@rememberLauncherForActivityResult
        busy = true
        scope.launch {
            try {
                withContext(Dispatchers.IO) {
                    val seeds = b64d(identity.privateKeyB64)
                    val pem = try {
                        OpenSSHKeyWriter.mlDsa44Ed25519(b64d(identity.publicKeyB64), seeds, identity.sshComment, passphrase)
                    } finally {
                        seeds.fill(0)
                    }
                    SafIo.openOutput(context, uri).use { it.write(pem.toByteArray(Charsets.UTF_8)) }
                }
                error = null
                status = context.getString(R.string.identities_ssh_export_private_saved)
            } catch (e: Exception) {
                status = null
                error = UserMessage.text(context, e, R.string.identities_ssh_export_failed)
            } finally {
                busy = false
            }
        }
    }

    Column(verticalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
        Text(
            stringResource(R.string.identities_ssh_export_hint),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        SecondaryAction(
            stringResource(R.string.identities_ssh_export_public, PUBLIC_FILE),
            onClick = {
                status = null
                error = null
                vault.autoLockSuppressed = true
                savePublic.launch(PUBLIC_FILE)
            },
            modifier = Modifier.fillMaxWidth(),
        )
        SecondaryAction(
            if (busy) stringResource(R.string.identities_ssh_exporting) else stringResource(R.string.identities_ssh_export_private, PRIVATE_FILE),
            onClick = {
                status = null
                error = null
                confirmOwner(context.getString(R.string.identities_ssh_export_private, PRIVATE_FILE)) { askPassphrase = true }
            },
            enabled = !busy,
            modifier = Modifier.fillMaxWidth(),
        )
        status?.let { StatusText(text = it, color = AgeStatus.colors.success, icon = Icons.Filled.CheckCircle) }
        error?.let { ErrorText(it) }
    }

    if (askPassphrase) {
        var passphrase by remember { mutableStateOf("") }
        var again by remember { mutableStateOf("") }
        val matches = passphrase.isNotEmpty() && passphrase == again
        AlertDialog(
            onDismissRequest = { askPassphrase = false },
            title = { Text(stringResource(R.string.identities_ssh_passphrase_title)) },
            text = {
                Column {
                    Text(stringResource(R.string.identities_ssh_passphrase_body))
                    OutlinedTextField(
                        value = passphrase,
                        onValueChange = { passphrase = it },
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
                        pendingPassphrase = passphrase
                        askPassphrase = false
                        vault.autoLockSuppressed = true
                        savePrivate.launch(PRIVATE_FILE)
                    },
                    enabled = matches,
                ) { Text(stringResource(R.string.identities_minisign_password_save)) }
            },
            dismissButton = {
                TextButton(onClick = { askPassphrase = false }) { Text(stringResource(R.string.action_cancel)) }
            },
        )
    }
}
