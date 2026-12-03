package com.agepony.app.ui.text

import android.content.ClipboardManager
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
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
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import com.agepony.app.R
import com.agepony.app.ui.security.securityKeyWorkingText
import com.agepony.app.security.SecurityKeyService
import com.agepony.app.share.ShareOut
import com.agepony.app.signing.FileSigner
import com.agepony.app.signing.FileVerifier
import com.agepony.app.signing.TextSignature
import com.agepony.app.ui.UserMessage
import com.agepony.app.ui.components.AgeScreen
import com.agepony.app.ui.components.DoneAction
import com.agepony.app.ui.components.ErrorText
import com.agepony.app.ui.components.ListDivider
import com.agepony.app.ui.components.RadioRow
import com.agepony.app.ui.components.RowAction
import com.agepony.app.ui.components.SecondaryAction
import com.agepony.app.ui.components.SectionFooter
import com.agepony.app.ui.components.SectionHeader
import com.agepony.app.ui.files.KeyPickerText
import com.agepony.app.ui.sign.VerifyResultDetails
import com.agepony.app.ui.theme.mono
import com.agepony.app.vault.StoredIdentity
import com.agepony.app.vault.StoredIdentityType
import com.agepony.app.vault.Vault
import com.agepony.core.signing.SSHSig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

//
// Sign text and Verify text (5.2.0, iOS PLANNED_FEATURES item 5). Android counterpart of iOS's
// TextSignView and TextVerifyView.
//
// Sign: type or paste text, pick a signing identity, get an armored SSHSIG in AgePony's namespace
// to copy or share. The signature covers the text's UTF-8 bytes exactly as entered, line endings
// included (TextSignature.bytes), so `ssh-keygen -Y verify -n agepony` checks it against the same
// bytes saved to a file. Every signing kind works, security keys included: the tap comes after
// the text is hashed, and a key that wants its PIN gets the PIN field, as in Sign a file.
//
// Verify: paste the text and its signature, and get the same verdict, key details and "add this
// signer" that Verify a file shows (VerifyResultDetails). No private key is used.
//

private enum class SignTextStage { FORM, WORKING, RESULT }

/** The identity a new signature defaults to: the active identity when it can sign, else the first. */
internal fun defaultSigningIdentity(vault: Vault, candidates: List<StoredIdentity>): StoredIdentity? =
    candidates.firstOrNull { it.id == vault.activeIdentityId } ?: candidates.firstOrNull()

@Composable
internal fun TextSign(vault: Vault, modifier: Modifier, onClose: () -> Unit) {
    val context = LocalContext.current
    val activity = context as FragmentActivity
    val scope = rememberCoroutineScope()

    var stage by remember { mutableStateOf(SignTextStage.FORM) }
    // Plaintext stays out of the saved-state Bundle, as in Encrypt text (audit L-23).
    var input by remember { mutableStateOf("") }
    var result by remember { mutableStateOf<String?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var skPin by remember { mutableStateOf("") }
    var needsPin by remember { mutableStateOf(false) }

    val signingIdentities = vault.identities.filter { it.type in FileSigner.SIGNING_TYPES }
    var selectedId by remember { mutableStateOf(defaultSigningIdentity(vault, signingIdentities)?.id) }
    val selected = signingIdentities.firstOrNull { it.id == selectedId }

    fun startSign() {
        val identity = selected ?: return
        val text = input
        error = null
        stage = SignTextStage.WORKING
        scope.launch {
            try {
                result = FileSigner(activity).signText(identity, text, pin = skPin.ifBlank { null })
                stage = SignTextStage.RESULT
            } catch (e: SecurityKeyService.PinRequiredException) {
                needsPin = true
                error = context.getString(R.string.sign_sk_pin_needed)
                stage = SignTextStage.FORM
            } catch (e: SecurityKeyService.WrongPinException) {
                error = context.getString(R.string.sign_sk_pin_wrong)
                stage = SignTextStage.FORM
            } catch (e: Exception) {
                error = UserMessage.textUnlessCancelled(context, e, R.string.text_sign_failed)
                stage = SignTextStage.FORM
            }
        }
    }

    // A security key or hardware prompt is in flight while WORKING; back waits for it.
    if (stage == SignTextStage.WORKING) BackHandler {}

    AgeScreen(
        title = stringResource(R.string.text_sign),
        modifier = modifier,
        onBack = if (stage == SignTextStage.WORKING) null else onClose,
        actions = { if (stage == SignTextStage.RESULT && result != null) DoneAction(onClose) },
    ) { padding ->
    Column(
        Modifier.fillMaxSize().padding(padding).imePadding().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        val signature = result
        if (stage == SignTextStage.RESULT && signature != null) {
            CopyableResult(label = stringResource(R.string.text_signature), value = signature, mono = true)
            val shareTitle = stringResource(R.string.text_share_signature)
            SecondaryAction(
                stringResource(R.string.text_share),
                onClick = { ShareOut.text(context, signature, shareTitle) },
                modifier = Modifier.fillMaxWidth(),
            )
            SectionFooter(stringResource(R.string.text_sign_result_footer))
            Text(
                "ssh-keygen -Y verify -n ${SSHSig.NAMESPACE_AGEPONY} \\\n" +
                    "  -f allowed_signers -I signer-name \\\n" +
                    "  -s text.sig < text.txt",
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            // Done sits in the app bar; the next text is its own row (5.1.0, U4).
            ListDivider()
            RowAction(
                stringResource(R.string.text_sign_another),
                onClick = { result = null; input = ""; error = null; stage = SignTextStage.FORM },
            )
            return@Column
        }

        if (signingIdentities.isEmpty()) {
            Text(
                stringResource(R.string.sign_no_keys),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            TextButton(onClick = onClose) { Text(stringResource(R.string.action_cancel)) }
            return@Column
        }

        OutlinedTextField(
            value = input,
            onValueChange = { input = it; error = null },
            label = { Text(stringResource(R.string.text_sign_input_label)) },
            minLines = 6,
            enabled = stage == SignTextStage.FORM,
            modifier = Modifier.fillMaxWidth(),
        )
        SectionFooter(stringResource(R.string.text_sign_input_footer))

        SectionHeader(stringResource(R.string.sign_with))
        Column(Modifier.fillMaxWidth()) {
            signingIdentities.forEach { identity ->
                RadioRow(
                    title = identity.name,
                    subtitle = KeyPickerText.subtitle(context, identity),
                    selected = identity.id == selectedId,
                    enabled = stage == SignTextStage.FORM,
                    onClick = { selectedId = identity.id; error = null },
                )
                ListDivider()
            }
        }
        SectionFooter(stringResource(R.string.text_sign_cli_footer, SSHSig.NAMESPACE_AGEPONY))

        if (needsPin) {
            OutlinedTextField(
                value = skPin,
                onValueChange = { skPin = it },
                singleLine = true,
                label = { Text(stringResource(R.string.sign_sk_pin_label)) },
                visualTransformation = PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
                modifier = Modifier.fillMaxWidth(),
            )
        }

        if (error != null) ErrorText(error!!)

        Button(
            onClick = { startSign() },
            enabled = stage == SignTextStage.FORM && input.isNotEmpty() && selected != null,
            modifier = Modifier.fillMaxWidth(),
        ) { Text(stringResource(R.string.text_sign_action)) }
        if (stage == SignTextStage.WORKING) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.Center) {
                CircularProgressIndicator(color = MaterialTheme.colorScheme.primary)
            }
            Text(
                signingWorkingText(selected),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        TextButton(onClick = onClose, enabled = stage != SignTextStage.WORKING) {
            Text(stringResource(R.string.action_cancel))
        }
    }
    }
}

/** What the screen says while a signature is being made: a tap, a hardware prompt, or a plain wait. */
@Composable
internal fun signingWorkingText(identity: StoredIdentity?): String = when (identity?.type) {
    StoredIdentityType.SK_ED25519, StoredIdentityType.SK_ECDSA_P256 -> securityKeyWorkingText()
    StoredIdentityType.HARDWARE_KEY -> stringResource(R.string.sign_working_hardware)
    else -> stringResource(R.string.sign_working)
}

// MARK: - Verify

@Composable
internal fun TextVerify(vault: Vault, modifier: Modifier, onClose: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var input by remember { mutableStateOf("") }
    var signatureText by remember { mutableStateOf("") }
    var result by remember { mutableStateOf<FileVerifier.Result?>(null) }
    var working by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }

    fun startVerify() {
        val text = input
        val sig = signatureText
        val identities = vault.identities.toList()
        val signers = vault.signers.toList()
        error = null
        working = true
        scope.launch {
            try {
                result = withContext(Dispatchers.Default) {
                    TextSignature.verify(text, sig, identities, signers)
                }
            } catch (e: Exception) {
                error = UserMessage.text(context, e, R.string.sign_verify_not_ssh_signature)
            } finally {
                working = false
            }
        }
    }

    AgeScreen(
        title = stringResource(R.string.text_verify),
        modifier = modifier,
        onBack = onClose,
        actions = { if (result != null) DoneAction(onClose) },
    ) { padding ->
    Column(
        Modifier.fillMaxSize().padding(padding).imePadding().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        OutlinedTextField(
            value = input,
            // Any change makes the verdict stale, so it goes.
            onValueChange = { input = it; result = null; error = null },
            label = { Text(stringResource(R.string.text_verify_input_label)) },
            minLines = 5,
            enabled = !working,
            modifier = Modifier.fillMaxWidth(),
        )
        SectionFooter(stringResource(R.string.text_verify_input_footer))

        OutlinedTextField(
            value = signatureText,
            onValueChange = { signatureText = it; result = null; error = null },
            label = { Text(stringResource(R.string.text_verify_signature_label)) },
            textStyle = MaterialTheme.typography.mono,
            minLines = 4,
            enabled = !working,
            modifier = Modifier.fillMaxWidth(),
        )
        // Reads the clipboard only when tapped, and replaces whatever is in the signature field.
        SecondaryAction(
            text = stringResource(R.string.text_verify_paste_signature),
            enabled = !working,
            onClick = {
                val clipboard = context.getSystemService(ClipboardManager::class.java)
                val clip = runCatching { clipboard?.primaryClip }.getOrNull()
                val pasted = clip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(context)?.toString()
                if (!pasted.isNullOrEmpty()) {
                    signatureText = TextSignature.extractSignatureBlock(pasted)
                    result = null
                    error = null
                }
            },
        )

        if (error != null) ErrorText(error!!)

        val r = result
        if (r != null) {
            ListDivider()
            VerifyResultDetails(vault = vault, r = r, forText = true)
            RowAction(
                stringResource(R.string.text_verify_another),
                onClick = { result = null; input = ""; signatureText = ""; error = null },
            )
        } else {
            Button(
                onClick = { startVerify() },
                enabled = !working && input.isNotEmpty() && signatureText.isNotBlank(),
                modifier = Modifier.fillMaxWidth(),
            ) { Text(stringResource(if (working) R.string.sign_verify_working else R.string.text_verify_action)) }
            TextButton(onClick = onClose) { Text(stringResource(R.string.action_cancel)) }
        }
    }
    }
}
