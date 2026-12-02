package com.agepony.app.ui.settings

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.agepony.app.R
import com.agepony.app.ui.components.AgeScreen
import com.agepony.app.ui.components.CheckRow
import com.agepony.app.ui.files.KeyPickerText
import com.agepony.app.vault.AlsoEncryptTo
import com.agepony.app.vault.RecipientImport
import com.agepony.app.vault.Vault

/**
 * Settings, Also encrypt to (5.2.0, iOS AlsoEncryptToView): any number of saved recipients,
 * ticked by default on every encrypt from Files, Text and the share sheet. Saved recipients
 * only, as on iOS. Rows read like the encrypt picker's (KeyPickerText): name, then type and a
 * short form of the key, so two keys with one name can be told apart.
 */
@Composable
fun AlsoEncryptToScreen(vault: Vault, onBack: () -> Unit, modifier: Modifier = Modifier) {
    val context = LocalContext.current
    val chosen = vault.alsoEncryptToIds
    AgeScreen(title = stringResource(R.string.settings_also_encrypt_to), modifier = modifier, onBack = onBack) { padding ->
        Column(
            Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text(
                stringResource(R.string.settings_also_encrypt_to_intro),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(top = 4.dp),
            )
            if (vault.recipients.isEmpty()) {
                Text(
                    stringResource(R.string.settings_also_encrypt_to_empty),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            } else {
                vault.recipients.forEach { recipient ->
                    val checked = recipient.id in chosen
                    // An ssh-rsa key under 2048 bits can't be encrypted to any more (audit L-4),
                    // so it can't be ticked here either. One already ticked can still be unticked.
                    val tooSmall = RecipientImport.isRsaBelowMinimum(recipient.type, recipient.publicKeyB64)
                    CheckRow(
                        checked = checked,
                        title = recipient.name,
                        subtitle = if (tooSmall) {
                            RecipientImport.rsaTooSmallMessage(
                                context,
                                RecipientImport.rsaBits(recipient.type, recipient.publicKeyB64),
                            )
                        } else {
                            KeyPickerText.subtitle(context, recipient)
                        },
                        enabled = !tooSmall || checked,
                        onCheckedChange = { on ->
                            vault.alsoEncryptToIds = AlsoEncryptTo.toggle(vault.alsoEncryptToIds, recipient.id, on)
                        },
                    )
                }
            }
        }
    }
}
