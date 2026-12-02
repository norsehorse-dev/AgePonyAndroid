package com.agepony.app.ui.sign

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.agepony.app.R
import com.agepony.app.security.SecurityKeyService
import com.agepony.app.signing.FileSigner
import com.agepony.app.vault.StoredIdentity
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.util.concurrent.CancellationException

//
// A security key's PIN, asked for from inside a running flow (5.2.0). Signing while encrypting a
// file hashes it and has its destination open before the tap, so a key that turns out to want
// its PIN can't send the person back to the form the way Sign a file does. The flow waits here
// instead: the PIN dialog (Sign a file's words), then a fresh tap with the PIN. Over NFC the PIN
// handshake and the signature have to share one tap, which is why it is a second tap.
//

/** A pending PIN question. Hold one per flow with [rememberSecurityKeyPinRequest]. */
@Stable
class SecurityKeyPinRequest {
    internal var pending by mutableStateOf<CompletableDeferred<String?>?>(null)
    internal var wrongPrevious by mutableStateOf(false)

    /** The PIN the person typed, or null when they cancelled. Shows [SecurityKeyPinDialog]. */
    suspend fun ask(wrongPreviousAttempt: Boolean): String? = withContext(Dispatchers.Main) {
        val answer = CompletableDeferred<String?>()
        wrongPrevious = wrongPreviousAttempt
        pending = answer
        try {
            answer.await()
        } finally {
            pending = null
        }
    }
}

@Composable
fun rememberSecurityKeyPinRequest(): SecurityKeyPinRequest = remember { SecurityKeyPinRequest() }

/** The dialog for [request], shown while a PIN is asked for. Place it once in the flow. */
@Composable
fun SecurityKeyPinDialog(request: SecurityKeyPinRequest) {
    val answer = request.pending ?: return
    var pin by remember(answer) { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = { answer.complete(null) },
        title = { Text(stringResource(R.string.sign_sk_pin_label)) },
        text = {
            Column {
                Text(
                    stringResource(
                        if (request.wrongPrevious) R.string.sign_sk_pin_wrong else R.string.sign_sk_pin_in_flow,
                    ),
                )
                OutlinedTextField(
                    value = pin,
                    onValueChange = { pin = it },
                    singleLine = true,
                    label = { Text(stringResource(R.string.sign_sk_pin_label)) },
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
                    modifier = Modifier.fillMaxWidth().padding(top = 12.dp),
                )
            }
        },
        confirmButton = {
            TextButton(onClick = { answer.complete(pin) }, enabled = pin.isNotEmpty()) {
                Text(stringResource(R.string.sign_sk_pin_continue))
            }
        },
        dismissButton = {
            TextButton(onClick = { answer.complete(null) }) { Text(stringResource(R.string.action_cancel)) }
        },
    )
}

/**
 * [FileSigner.signHashed], asking [request] for the PIN when a security key wants one and trying
 * again with it. [pin] is the PIN to start with (one already given earlier in a batch); the PIN
 * that worked comes back with the signature so a batch asks once. Cancelling the dialog throws a
 * [CancellationException], which the flows treat as the person stopping.
 */
suspend fun FileSigner.signHashedAskingPin(
    identity: StoredIdentity,
    messageHash: ByteArray,
    namespace: String,
    request: SecurityKeyPinRequest,
    pin: String? = null,
): Pair<String, String?> {
    var current = pin
    while (true) {
        try {
            return signHashed(identity, messageHash, namespace, current) to current
        } catch (e: SecurityKeyService.PinRequiredException) {
            current = request.ask(wrongPreviousAttempt = false) ?: throw CancellationException("no PIN given")
        } catch (e: SecurityKeyService.WrongPinException) {
            current = request.ask(wrongPreviousAttempt = true) ?: throw CancellationException("no PIN given")
        }
    }
}
