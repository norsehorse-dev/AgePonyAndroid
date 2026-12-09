package com.agepony.app.ui.security

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.agepony.app.R
import com.agepony.app.security.Fido2HmacBroker

/**
 * The PIN and tap dialogs for decrypting with a FIDO2 security key (5.3.0). Rendered once at
 * the root of each activity; shows only while [Fido2HmacBroker] is waiting on the user. The PIN
 * dialog comes before the tap, for an identity that was made to need the PIN.
 */
@Composable
fun SecurityKeyPromptHost() {
    val prompt by Fido2HmacBroker.prompt.collectAsState()
    when (val p = prompt) {
        is Fido2HmacBroker.Prompt.Tap -> AlertDialog(
            onDismissRequest = {},
            title = { Text(stringResource(R.string.identities_gen_title_security)) },
            text = {
                Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.fillMaxWidth()) {
                    CircularProgressIndicator(Modifier.padding(bottom = 16.dp))
                    Text(securityKeyWorkingText())
                }
            },
            confirmButton = {},
            dismissButton = {
                TextButton(onClick = { Fido2HmacBroker.cancel() }) { Text(stringResource(R.string.action_cancel)) }
            },
        )
        is Fido2HmacBroker.Prompt.Pin -> {
            var pin by remember(p) { mutableStateOf("") }
            AlertDialog(
                onDismissRequest = {},
                title = { Text(stringResource(R.string.identities_security_pin_label)) },
                text = {
                    Column {
                        Text(stringResource(R.string.security_sk_decrypt_pin_body))
                        if (p.wrongPin) {
                            Text(
                                stringResource(R.string.identities_error_pin_wrong),
                                color = MaterialTheme.colorScheme.error,
                                modifier = Modifier.padding(top = 8.dp),
                            )
                        }
                        OutlinedTextField(
                            value = pin,
                            onValueChange = { if (it.length <= MAX_PIN_CHARS) pin = it },
                            singleLine = true,
                            label = { Text(stringResource(R.string.app_pin)) },
                            visualTransformation = PasswordVisualTransformation(),
                            // A FIDO2 PIN may hold letters as well as digits.
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                            modifier = Modifier.fillMaxWidth().padding(top = 12.dp),
                        )
                    }
                },
                confirmButton = {
                    TextButton(enabled = pin.length >= MIN_PIN_CHARS, onClick = { Fido2HmacBroker.submitPin(pin) }) {
                        Text(stringResource(R.string.security_continue))
                    }
                },
                dismissButton = {
                    TextButton(onClick = { Fido2HmacBroker.cancel() }) { Text(stringResource(R.string.action_cancel)) }
                },
            )
        }
        null -> Unit
    }
}

// CTAP2: a PIN is at least 4 code points and at most 63 bytes of UTF-8.
private const val MIN_PIN_CHARS = 4
private const val MAX_PIN_CHARS = 63
