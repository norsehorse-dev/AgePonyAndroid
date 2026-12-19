package com.agepony.app.ui.identities

import com.agepony.app.security.NativeScrypt
import com.agepony.app.signing.MinisignKeys
import com.agepony.core.signing.Minisign
import com.agepony.app.vault.DefaultKeyNames
import com.agepony.app.ui.UserMessage
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Tab
import androidx.compose.material3.PrimaryTabRow
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import com.agepony.app.ui.settings.RecentlyDeletedScreen
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import com.agepony.app.security.SecurityKeyService
import com.agepony.app.security.keystore.HardwareKeyService
import com.agepony.app.security.keystore.HardwareTagKeyService
import com.agepony.app.security.keystore.KeystoreProtectionKind
import com.agepony.app.security.piv.YubiKeyBroker
import com.agepony.core.recipients.YubiKeyStub
import com.agepony.app.ui.components.KeyAvatar
import com.agepony.app.ui.components.PostQuantumBadge
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import com.agepony.app.ui.files.SafIo
import com.agepony.app.vault.IdentityImport
import com.agepony.app.vault.StoredIdentity
import com.agepony.app.vault.StoredIdentityType
import com.agepony.app.vault.Vault
import com.agepony.app.vault.b64e
import com.agepony.app.vault.isPostQuantum
import com.agepony.app.vault.publicDisplayString
import com.agepony.core.recipients.Fido2Hmac
import com.agepony.core.recipients.HybridIdentity
import com.agepony.core.recipients.SSHEd25519Identity
import com.agepony.core.recipients.X25519Identity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.UUID
import androidx.compose.foundation.layout.imePadding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import com.agepony.app.ui.components.AgeScreen
import com.agepony.app.ui.components.EmptyState
import com.agepony.app.ui.components.ErrorText
import com.agepony.app.ui.components.ListDivider
import com.agepony.app.ui.components.NavRow
import com.agepony.app.ui.components.QuietAction
import com.agepony.app.ui.components.OneLineValue
import com.agepony.app.ui.components.ScreenPadding
import com.agepony.app.ui.components.StatusText
import androidx.compose.material.icons.filled.CheckCircle
import com.agepony.app.ui.components.SwitchRow
import com.agepony.app.ui.components.VerdictPanel
import com.agepony.app.ui.theme.AgeStatus
import androidx.compose.ui.res.stringResource
import com.agepony.app.R
import com.agepony.app.ui.security.securityKeyWorkingText
import androidx.annotation.StringRes

//
// Identities tab (Phase 2c-2). A two-tab segmented control switches between the
// user's own identities and saved recipients (the Android counterpart of iOS's
// IdentitiesView segmented Picker). Each pane has its own list / add / detail
// sub-navigation, held as plain state (no nav library).
//

private enum class IdSegment(@param:StringRes val label: Int) {
    IDENTITIES(R.string.identities_tab_mine),
    RECIPIENTS(R.string.identities_tab_recipients),
}

private enum class PaneMode { LIST, ADD, DETAIL }

@Composable
fun IdentitiesScreen(vault: Vault, modifier: Modifier = Modifier) {
    var segment by rememberSaveable { mutableStateOf(IdSegment.IDENTITIES) }
    var mode by rememberSaveable { mutableStateOf(PaneMode.LIST) }
    var detailId by rememberSaveable { mutableStateOf<String?>(null) }
    var showTrash by rememberSaveable { mutableStateOf(false) }

    fun toList() {
        mode = PaneMode.LIST
        detailId = null
    }

    if (showTrash) {
        RecentlyDeletedScreen(vault = vault, onBack = { showTrash = false }, modifier = modifier)
        return
    }

    when (mode) {
        PaneMode.LIST -> AgeScreen(
            title = stringResource(R.string.identities_title),
            modifier = modifier,
            actions = {
                IconButton(onClick = { mode = PaneMode.ADD }) {
                    Icon(
                        Icons.Filled.Add,
                        contentDescription = stringResource(
                            if (segment == IdSegment.IDENTITIES) R.string.action_add_identity else R.string.action_add_recipient
                        ),
                    )
                }
                var menuOpen by remember { mutableStateOf(false) }
                Box {
                    IconButton(onClick = { menuOpen = true }) {
                        Icon(Icons.Filled.MoreVert, contentDescription = stringResource(R.string.action_more_options))
                    }
                    DropdownMenu(expanded = menuOpen, onDismissRequest = { menuOpen = false }) {
                        DropdownMenuItem(
                            text = { Text(stringResource(R.string.identities_recently_deleted)) },
                            onClick = { menuOpen = false; showTrash = true },
                        )
                    }
                }
            },
        ) { padding ->
            Column(Modifier.fillMaxSize().padding(padding)) {
                PrimaryTabRow(
                    selectedTabIndex = segment.ordinal,
                    containerColor = MaterialTheme.colorScheme.background,
                ) {
                    IdSegment.entries.forEach { s ->
                        Tab(
                            selected = segment == s,
                            onClick = { if (s != segment) { segment = s; toList() } },
                            text = { Text(stringResource(s.label)) },
                        )
                    }
                }
                when (segment) {
                    IdSegment.IDENTITIES -> IdentityList(
                        vault = vault,
                        onOpen = { detailId = it; mode = PaneMode.DETAIL },
                        onAdd = { mode = PaneMode.ADD },
                    )
                    IdSegment.RECIPIENTS -> RecipientList(
                        vault = vault,
                        onOpen = { detailId = it; mode = PaneMode.DETAIL },
                        onAdd = { mode = PaneMode.ADD },
                    )
                }
            }
        }

        PaneMode.ADD -> when (segment) {
            IdSegment.IDENTITIES -> AddIdentityFlow(
                vault = vault,
                modifier = modifier,
                onDone = { toList() },
                onCancel = { toList() },
            )
            IdSegment.RECIPIENTS -> AddRecipientFlow(
                vault = vault,
                onDone = { toList() },
                onCancel = { toList() },
                modifier = modifier,
            )
        }

        PaneMode.DETAIL -> when (segment) {
            IdSegment.IDENTITIES -> IdentityDetail(
                vault = vault,
                identityId = detailId.orEmpty(),
                modifier = modifier,
                onBack = { toList() },
            )
            IdSegment.RECIPIENTS -> RecipientDetail(
                vault = vault,
                recipientId = detailId.orEmpty(),
                onBack = { toList() },
                modifier = modifier,
            )
        }
    }
}

// MARK: - Identity list

@Composable
private fun IdentityList(
    vault: Vault,
    onOpen: (String) -> Unit,
    onAdd: () -> Unit,
) {
    // Add and Recently deleted live in the app bar; the empty state offers Add too.
    if (vault.identities.isEmpty()) {
        EmptyState(
            title = stringResource(R.string.identities_empty_title),
            body = stringResource(R.string.identities_empty_body),
            actionLabel = stringResource(R.string.action_add_identity),
            onAction = onAdd,
        )
    } else {
        LazyColumn(Modifier.fillMaxSize()) {
            items(vault.identities, key = { it.id }) { identity ->
                IdentityRow(
                    identity = identity,
                    isActive = identity.id == vault.activeIdentityId,
                    onClick = { onOpen(identity.id) },
                )
                ListDivider()
            }
        }
    }
}

@Composable
private fun IdentityRow(identity: StoredIdentity, isActive: Boolean, onClick: () -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        KeyAvatar(seed = identity.publicKeyB64, name = identity.name)
        Column(Modifier.weight(1f)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    identity.name,
                    style = MaterialTheme.typography.bodyLarge,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f, fill = false),
                )
                if (identity.type.isPostQuantum) {
                    PostQuantumBadge(modifier = Modifier.padding(start = 8.dp))
                }
                if (isActive) {
                    // Icon plus word, in the selection color (5.1.0, U4).
                    StatusText(
                        text = stringResource(R.string.identities_active),
                        color = MaterialTheme.colorScheme.primary,
                        icon = Icons.Filled.CheckCircle,
                        modifier = Modifier.padding(start = 8.dp),
                    )
                }
            }
            OneLineValue(identity.publicDisplayString())
            // A key a biometric change would destroy, or one Android already removed, says so
            // here, so it is visible without opening each key (5.2.0 item 10).
            val protection by rememberKeyProtection(identity)
            protection?.kind?.let { protectionCaption(it) }?.let { caption ->
                Text(
                    stringResource(caption),
                    style = MaterialTheme.typography.bodySmall,
                    color = if (protection?.kind == KeystoreProtectionKind.GONE) {
                        MaterialTheme.colorScheme.error
                    } else {
                        MaterialTheme.colorScheme.onSurfaceVariant
                    },
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
    }
}

// MARK: - Add identity (choice -> generate | import)

internal enum class AddIdentityStage { CHOICE, GENERATE, IMPORT }

/**
 * Adding an identity: the generate-or-import choice, the key type chooser, and each key's form.
 * Onboarding (5.2.0) opens it straight at [AddIdentityStage.GENERATE] or [AddIdentityStage.IMPORT];
 * back from the stage it opened at leaves the flow.
 */
@Composable
internal fun AddIdentityFlow(
    vault: Vault,
    modifier: Modifier,
    onDone: () -> Unit,
    onCancel: () -> Unit,
    initialStage: AddIdentityStage = AddIdentityStage.CHOICE,
) {
    var stage by rememberSaveable { mutableStateOf(initialStage) }
    var keyType by rememberSaveable { mutableStateOf<GenKeyType?>(null) }

    // One app bar for the whole flow; its back arrow (and system back) steps up one level:
    // key form -> type chooser -> add choice -> identity list.
    fun back() {
        when {
            stage == AddIdentityStage.GENERATE && keyType != null -> keyType = null
            stage == initialStage -> onCancel()
            else -> stage = AddIdentityStage.CHOICE
        }
    }
    val title = when (stage) {
        AddIdentityStage.CHOICE -> stringResource(R.string.action_add_identity)
        AddIdentityStage.IMPORT -> stringResource(R.string.identities_import_title)
        AddIdentityStage.GENERATE -> stringResource(keyType?.title ?: R.string.identities_generate_title)
    }

    AgeScreen(title = title, modifier = modifier, onBack = { back() }) { padding ->
    Box(Modifier.fillMaxSize().padding(padding)) {
    when (stage) {
        // A list of the two ways in, as on iOS (5.1.0, U4). Back is the app bar arrow.
        AddIdentityStage.CHOICE -> Column(
            Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState()),
        ) {
            Text(
                stringResource(R.string.identities_add_intro),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(horizontal = ScreenPadding, vertical = 16.dp),
            )
            NavRow(stringResource(R.string.identities_generate_new), onClick = { stage = AddIdentityStage.GENERATE })
            ListDivider(Modifier.padding(start = ScreenPadding))
            NavRow(stringResource(R.string.identities_import_existing), onClick = { stage = AddIdentityStage.IMPORT })
        }

        AddIdentityStage.GENERATE -> GenerateIdentity(
            vault,
            keyType = keyType,
            onPick = { keyType = it },
            onDone = onDone,
            onCancel = onCancel,
        )
        AddIdentityStage.IMPORT -> ImportIdentity(vault, onDone = onDone, onCancel = onCancel)
    }
    }
    }
}

/** Kinds of key the Generate step can create; [title] is the app bar title for its form. */
private enum class GenKeyType(@param:StringRes val title: Int) {
    X25519(R.string.identities_gen_title_x25519),
    QUANTUM_SAFE(R.string.identities_gen_title_quantum_safe),
    HARDWARE_DECRYPT(R.string.identities_gen_title_hardware_decrypt),
    SSH_ED25519(R.string.identities_gen_title_ssh),
    HARDWARE(R.string.identities_gen_title_hardware),
    SECURITY(R.string.identities_gen_title_security),
    SECURITY_DECRYPT(R.string.identities_gen_title_fido2),
    MINISIGN(R.string.identities_gen_title_minisign),
    SSH_MLDSA(R.string.identities_gen_title_ssh_mldsa),
}

@Composable
private fun GenerateIdentity(
    vault: Vault,
    keyType: GenKeyType?,
    onPick: (GenKeyType) -> Unit,
    onDone: () -> Unit,
    onCancel: () -> Unit,
) {
    when (keyType) {
        // Each key form's back step (to this chooser) is the app bar back arrow.
        null -> GenerateTypeChooser(onPick = onPick, onCancel = onCancel)
        GenKeyType.X25519 -> GenerateX25519(vault, onDone)
        GenKeyType.QUANTUM_SAFE -> GenerateHybrid(vault, onDone)
        GenKeyType.HARDWARE_DECRYPT -> GenerateHardwareDecryptKey(vault, onDone)
        GenKeyType.SSH_ED25519 -> GenerateEd25519(vault, onDone)
        GenKeyType.HARDWARE -> GenerateHardwareKey(vault, onDone)
        GenKeyType.SECURITY -> GenerateSecurityKey(vault, onDone)
        GenKeyType.SECURITY_DECRYPT -> GenerateFido2HmacKey(vault, onDone)
        GenKeyType.MINISIGN -> GenerateMinisign(vault, onDone)
        GenKeyType.SSH_MLDSA -> GenerateSshMlDsa(vault, onDone)
    }
}

@Composable
private fun GenerateTypeChooser(onPick: (GenKeyType) -> Unit, @Suppress("UNUSED_PARAMETER") onCancel: () -> Unit) {
    // The kinds of key are a list of rows, not a stack of buttons (5.1.0, U4). Back is the app
    // bar arrow, which steps back to the add choice.
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
        Text(
            stringResource(R.string.identities_gen_chooser_intro),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(horizontal = ScreenPadding, vertical = 16.dp),
        )
        val options = buildList {
            add(GenKeyType.X25519 to R.string.identities_gen_option_x25519)
            add(GenKeyType.QUANTUM_SAFE to R.string.identities_gen_option_quantum_safe)
            if (HardwareTagKeyService.isSupported) {
                add(GenKeyType.HARDWARE_DECRYPT to R.string.identities_gen_option_hardware_decrypt)
            }
            // A FIDO2 security key as a decryption key (5.3.0, age-plugin-fido2-hmac).
            add(GenKeyType.SECURITY_DECRYPT to R.string.identities_gen_option_fido2)
            add(GenKeyType.SSH_ED25519 to R.string.identities_gen_option_ssh)
            // 5.4.0 RC3 (#23): OpenSSH's quantum-safe signing key.
            add(GenKeyType.SSH_MLDSA to R.string.identities_gen_option_ssh_mldsa)
            add(GenKeyType.HARDWARE to R.string.identities_gen_option_hardware)
            add(GenKeyType.SECURITY to R.string.identities_gen_option_security)
            // A Minisign signing key (5.4.0): signs files as .minisig.
            add(GenKeyType.MINISIGN to R.string.identities_gen_option_minisign)
        }
        options.forEachIndexed { index, (type, label) ->
            if (index > 0) ListDivider(Modifier.padding(start = ScreenPadding))
            NavRow(stringResource(label), onClick = { onPick(type) })
        }
    }
}

@Composable
private fun GenerateX25519(vault: Vault, onDone: () -> Unit) {
    var name by rememberSaveable { mutableStateOf("") }
    val defaultName = stringResource(R.string.identities_default_name_x25519)
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()

    Column(
        Modifier.fillMaxSize().imePadding().verticalScroll(rememberScrollState()).padding(24.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Text(
            stringResource(R.string.identities_gen_x25519_body),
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
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Button(
                onClick = {
                    if (busy) return@Button
                    busy = true
                    scope.launch {
                        val stored = withContext(Dispatchers.Default) {
                            val identity = X25519Identity.generate()
                            StoredIdentity(
                                id = UUID.randomUUID().toString(),
                                name = name.trim().ifBlank { defaultName },
                                type = StoredIdentityType.X25519,
                                publicKeyB64 = b64e(identity.publicKey),
                                privateKeyB64 = b64e(identity.privateKey),
                                createdAt = System.currentTimeMillis(),
                            )
                        }
                        vault.addIdentity(stored)
                        busy = false
                        onDone()
                    }
                },
                modifier = Modifier.weight(1f),
            ) { Text(stringResource(if (busy) R.string.identities_generating else R.string.identities_generate)) }
        }
    }
}

@Composable
private fun GenerateHybrid(vault: Vault, onDone: () -> Unit) {
    var name by rememberSaveable { mutableStateOf("") }
    val defaultName = stringResource(R.string.identities_default_name_quantum_safe)
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()

    Column(
        Modifier.fillMaxSize().imePadding().verticalScroll(rememberScrollState()).padding(24.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Text(
            stringResource(R.string.identities_gen_hybrid_body),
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
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Button(
                onClick = {
                    if (busy) return@Button
                    busy = true
                    scope.launch {
                        val stored = withContext(Dispatchers.Default) {
                            val identity = HybridIdentity.generate()
                            StoredIdentity(
                                id = UUID.randomUUID().toString(),
                                name = name.trim().ifBlank { defaultName },
                                type = StoredIdentityType.MLKEM768X25519,
                                publicKeyB64 = b64e(identity.publicKey),
                                privateKeyB64 = b64e(identity.seed),
                                createdAt = System.currentTimeMillis(),
                            )
                        }
                        vault.addIdentity(stored)
                        busy = false
                        onDone()
                    }
                },
                modifier = Modifier.weight(1f),
            ) { Text(stringResource(if (busy) R.string.identities_generating else R.string.identities_generate)) }
        }
    }
}

@Composable
private fun GenerateEd25519(vault: Vault, onDone: () -> Unit) {
    var name by rememberSaveable { mutableStateOf("") }
    val defaultName = stringResource(R.string.identities_default_name_ssh)
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()

    Column(
        Modifier.fillMaxSize().imePadding().verticalScroll(rememberScrollState()).padding(24.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Text(
            stringResource(R.string.identities_gen_ssh_body),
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
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Button(
                onClick = {
                    if (busy) return@Button
                    busy = true
                    scope.launch {
                        val stored = withContext(Dispatchers.Default) {
                            val identity = SSHEd25519Identity.generate()
                            StoredIdentity(
                                id = UUID.randomUUID().toString(),
                                name = name.trim().ifBlank { defaultName },
                                type = StoredIdentityType.SSH_ED25519,
                                publicKeyB64 = b64e(identity.edPublicKey),
                                privateKeyB64 = b64e(identity.edSeed),
                                createdAt = System.currentTimeMillis(),
                            )
                        }
                        vault.addIdentity(stored)
                        busy = false
                        onDone()
                    }
                },
                modifier = Modifier.weight(1f),
            ) { Text(stringResource(if (busy) R.string.identities_generating else R.string.identities_generate)) }
        }
    }
}

@Composable
private fun GenerateHardwareKey(vault: Vault, onDone: () -> Unit) {
    var name by rememberSaveable { mutableStateOf("") }
    val defaultName = stringResource(R.string.identities_default_name_hardware)
    val context = LocalContext.current
    val createFailedRes = R.string.identities_error_hardware_create
    var requireAuth by rememberSaveable { mutableStateOf(true) }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()

    Column(
        Modifier.fillMaxSize().imePadding().verticalScroll(rememberScrollState()).padding(24.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Text(
            stringResource(R.string.identities_gen_hardware_body),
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
        SwitchRow(
            title = stringResource(R.string.identities_require_unlock_sign),
            checked = requireAuth,
            onCheckedChange = { requireAuth = it },
        )
        if (requireAuth) {
            Text(
                stringResource(R.string.identities_screen_lock_warning),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error,
            )
        }
        if (error != null) ErrorText(error!!)
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Button(
                onClick = {
                    if (busy) return@Button
                    busy = true; error = null
                    scope.launch {
                        try {
                            val stored = withContext(Dispatchers.IO) {
                                val alias = HardwareKeyService.newAlias()
                                val generated = HardwareKeyService.generate(alias, requireAuth)
                                HardwareKeyService.toStoredIdentity(name.trim().ifBlank { defaultName }, generated)
                            }
                            vault.addIdentity(stored)
                            busy = false
                            onDone()
                        } catch (e: Exception) {
                            error = UserMessage.textUnlessCancelled(context, e, createFailedRes)
                            busy = false
                        }
                    }
                },
                modifier = Modifier.weight(1f),
            ) { Text(stringResource(if (busy) R.string.identities_creating else R.string.identities_create)) }
        }
    }
}

/**
 * A decryption key whose private half never leaves this device's secure hardware, published as
 * an age v1.3 tag recipient (age1tag1 / age1tagpq1) that stock age can encrypt to. It cannot be
 * exported, moved or backed up, so the screen says so plainly before creating one.
 */
@Composable
private fun GenerateHardwareDecryptKey(vault: Vault, onDone: () -> Unit) {
    var name by rememberSaveable { mutableStateOf("") }
    var postQuantum by rememberSaveable { mutableStateOf(true) }
    var requireAuth by rememberSaveable { mutableStateOf(false) }
    val defaultName = stringResource(R.string.identities_default_name_hardware_decrypt)
    val context = LocalContext.current
    val createFailedRes = R.string.identities_error_hardware_create
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()

    Column(
        Modifier.fillMaxSize().imePadding().verticalScroll(rememberScrollState()).padding(24.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Text(
            stringResource(R.string.identities_gen_hardware_decrypt_body),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        VerdictPanel(
            title = stringResource(R.string.identity_no_backup_title),
            detail = stringResource(R.string.identities_no_backup_detail),
            color = AgeStatus.colors.warning,
            icon = Icons.Filled.Warning,
        )
        OutlinedTextField(
            value = name,
            onValueChange = { name = it },
            label = { Text(stringResource(R.string.identities_name_label)) },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        SwitchRow(
            title = stringResource(R.string.identities_hardware_decrypt_pq_switch),
            checked = postQuantum,
            onCheckedChange = { postQuantum = it },
        )
        Text(
            if (postQuantum) stringResource(R.string.identities_hardware_decrypt_pq_detail)
            else stringResource(R.string.identities_hardware_decrypt_classic_detail),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        SwitchRow(
            title = stringResource(R.string.identities_require_unlock_decrypt),
            checked = requireAuth,
            onCheckedChange = { requireAuth = it },
        )
        if (requireAuth) {
            Text(
                stringResource(R.string.identities_screen_lock_warning),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error,
            )
        }
        if (error != null) ErrorText(error!!)
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Button(
                onClick = {
                    if (busy) return@Button
                    busy = true; error = null
                    scope.launch {
                        try {
                            val label = name.trim().ifBlank { defaultName }
                            // Not cancellable: leaving the screen mid-way must not strand a
                            // Keystore key with no vault record pointing at it.
                            withContext(NonCancellable) {
                                val alias = HardwareTagKeyService.newAlias()
                                val stored = try {
                                    withContext(Dispatchers.IO) {
                                        val generated = HardwareTagKeyService.generate(alias, requireAuth)
                                        if (postQuantum) HardwareTagKeyService.toStoredHybrid(label, generated)
                                        else HardwareTagKeyService.toStoredClassic(label, generated)
                                    }
                                } catch (e: Exception) {
                                    runCatching { HardwareTagKeyService.delete(alias) }
                                    throw e
                                }
                                vault.addIdentity(stored)
                            }
                            busy = false
                            onDone()
                        } catch (e: Exception) {
                            error = UserMessage.textUnlessCancelled(context, e, createFailedRes)
                            busy = false
                        }
                    }
                },
                modifier = Modifier.weight(1f),
            ) { Text(stringResource(if (busy) R.string.identities_creating else R.string.identities_create)) }
        }
    }
}

@Composable
private fun GenerateSecurityKey(vault: Vault, onDone: () -> Unit) {
    val activity = LocalContext.current as? FragmentActivity
    var name by rememberSaveable { mutableStateOf("") }
    var useP256 by rememberSaveable { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()
    var pin by remember { mutableStateOf("") } // not saveable (audit L-23)
    var needsPin by remember { mutableStateOf(false) }
    val context = LocalContext.current

    Column(
        Modifier.fillMaxSize().imePadding().verticalScroll(rememberScrollState()).padding(24.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Text(
            stringResource(R.string.identities_gen_security_body),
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
        SwitchRow(
            title = stringResource(R.string.identities_security_p256_switch),
            checked = useP256,
            onCheckedChange = { useP256 = it },
        )
        if (needsPin) {
            OutlinedTextField(
                value = pin,
                onValueChange = { pin = it },
                label = { Text(stringResource(R.string.identities_security_pin_label)) },
                singleLine = true,
                visualTransformation = PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
                modifier = Modifier.fillMaxWidth(),
            )
        }
        Text(
            stringResource(R.string.identities_security_tap_hint),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        // 5.2.0: while the key is waited on, say it can be plugged in, and ask for the touch.
        if (busy) Text(securityKeyWorkingText(), style = MaterialTheme.typography.bodySmall)
        if (error != null) ErrorText(error!!)
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Button(
                onClick = {
                    val act = activity ?: run { error = context.getString(R.string.identities_error_nfc_screen); return@Button }
                    if (busy) return@Button
                    busy = true; error = null
                    scope.launch {
                        try {
                            val stored = withContext(Dispatchers.IO) {
                                val service = SecurityKeyService(act)
                                val algo = if (useP256) SecurityKeyService.Algorithm.ECDSA_P256
                                else SecurityKeyService.Algorithm.ED25519
                                service.enroll(name.trim().ifBlank { context.getString(R.string.identities_default_name_security) }, algo, pin = pin.ifBlank { null })
                            }
                            vault.addIdentity(stored)
                            busy = false
                            onDone()
                        } catch (e: SecurityKeyService.PinRequiredException) {
                            needsPin = true
                            error = context.getString(R.string.identities_error_pin_required)
                            busy = false
                        } catch (e: SecurityKeyService.WrongPinException) {
                            error = context.getString(R.string.identities_error_pin_wrong)
                            busy = false
                        } catch (e: Exception) {
                            error = UserMessage.textUnlessCancelled(context, e, R.string.identities_error_enroll_failed)
                            busy = false
                        }
                    }
                },
                enabled = activity != null,
                modifier = Modifier.weight(1f),
            ) { Text(stringResource(if (busy) R.string.identities_enroll_busy else R.string.identities_enroll)) }
        }
    }
}

/**
 * A decryption key on a FIDO2 security key (5.3.0), made the way age-plugin-fido2-hmac makes
 * one, so the same key opens the same files on a computer with the plugin. One tap makes the
 * credential and reads its secret once, to work out the public key; the vault keeps the public
 * key and the credential id and salt, and no secret. The PIN is asked for when the key wants it
 * to make a credential, or when the identity is set to need it for every decrypt.
 */
@Composable
private fun GenerateFido2HmacKey(vault: Vault, onDone: () -> Unit) {
    val activity = LocalContext.current as? FragmentActivity
    var name by rememberSaveable { mutableStateOf("") }
    var postQuantum by rememberSaveable { mutableStateOf(true) }
    var requirePin by rememberSaveable { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()
    var pin by remember { mutableStateOf("") } // not saveable (audit L-23)
    var needsPin by remember { mutableStateOf(false) }
    // Over NFC the key has to be lifted and held again between the two steps.
    var liftKey by remember { mutableStateOf(false) }
    val context = LocalContext.current

    Column(
        Modifier.fillMaxSize().imePadding().verticalScroll(rememberScrollState()).padding(24.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Text(
            stringResource(R.string.identities_gen_fido2_body),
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
        SwitchRow(
            title = stringResource(R.string.post_quantum_label),
            checked = postQuantum,
            onCheckedChange = { postQuantum = it },
            subtitle = stringResource(R.string.identities_fido2_pq_hint),
        )
        SwitchRow(
            title = stringResource(R.string.identities_fido2_pin_switch),
            checked = requirePin,
            onCheckedChange = { requirePin = it; error = null },
            subtitle = stringResource(R.string.identities_fido2_pin_hint),
        )
        if (requirePin || needsPin) {
            OutlinedTextField(
                value = pin,
                onValueChange = { pin = it; error = null },
                label = { Text(stringResource(R.string.identities_security_pin_label)) },
                singleLine = true,
                visualTransformation = PasswordVisualTransformation(),
                // A FIDO2 PIN may hold letters as well as digits.
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                modifier = Modifier.fillMaxWidth(),
            )
        }
        Text(
            stringResource(R.string.identities_fido2_tap_hint),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        if (busy) {
            Text(
                if (liftKey) stringResource(R.string.identities_fido2_lift_key) else securityKeyWorkingText(),
                style = MaterialTheme.typography.bodySmall,
            )
        }
        if (error != null) ErrorText(error!!)
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Button(
                onClick = {
                    val act = activity ?: run { error = context.getString(R.string.identities_error_nfc_screen); return@Button }
                    if (busy) return@Button
                    val typed = pin.ifBlank { null }
                    if (requirePin && typed == null) {
                        error = context.getString(R.string.identities_error_fido2_pin_required)
                        return@Button
                    }
                    val wantsPin = requirePin
                    val quantumSafe = postQuantum
                    busy = true; error = null; liftKey = false
                    scope.launch {
                        try {
                            val label = name.trim().ifBlank { context.getString(R.string.identities_default_name_fido2) }
                            val stored = withContext(Dispatchers.IO) {
                                val created = SecurityKeyService(act).createFido2Hmac(wantsPin, typed) { liftKey = it }
                                val publicKey = try {
                                    Fido2Hmac.publicKey(created.secret, quantumSafe)
                                } finally {
                                    created.secret.fill(0)
                                }
                                StoredIdentity(
                                    id = UUID.randomUUID().toString(),
                                    name = label,
                                    type = StoredIdentityType.FIDO2_HMAC,
                                    publicKeyB64 = b64e(publicKey),
                                    privateKeyB64 = b64e(Fido2Hmac.identityBytes(created.challenge)),
                                    createdAt = System.currentTimeMillis(),
                                )
                            }
                            vault.addIdentity(stored)
                            busy = false
                            onDone()
                        } catch (e: SecurityKeyService.PinRequiredException) {
                            needsPin = true
                            error = context.getString(R.string.identities_error_fido2_pin_required)
                            busy = false
                        } catch (e: SecurityKeyService.WrongPinException) {
                            error = context.getString(R.string.identities_error_pin_wrong)
                            busy = false
                        } catch (e: Exception) {
                            error = UserMessage.textUnlessCancelled(context, e, R.string.identities_error_fido2_create_failed)
                            busy = false
                        }
                    }
                },
                enabled = activity != null,
                modifier = Modifier.weight(1f),
            ) { Text(stringResource(if (busy) R.string.identities_creating else R.string.identities_create)) }
        }
    }
}

@Composable
private fun ImportIdentity(vault: Vault, onDone: () -> Unit, onCancel: () -> Unit) {
    var name by rememberSaveable { mutableStateOf("") }
    // The pasted private key and its passphrase stay out of the saved-state Bundle (audit L-23).
    var keyText by remember { mutableStateOf("") }
    var passphrase by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    val context = LocalContext.current
    // A picked passphrase-encrypted identity file (5.3.0, #18): its bytes wait here for the
    // passphrase. Like the pasted key, they stay out of the saved-state Bundle.
    var sealedFile by remember { mutableStateOf<ByteArray?>(null) }
    var sealedFileName by remember { mutableStateOf("") }
    // What a file held, shown before anything is added, and the ones the user unticked.
    var found by remember { mutableStateOf<List<StoredIdentity>?>(null) }
    var unticked by remember { mutableStateOf(setOf<String>()) }

    val pickFile = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        error = null
        scope.launch {
            try {
                val (fileName, bytes) = withContext(Dispatchers.IO) {
                    val fileName = runCatching { SafIo.queryNameSize(context, uri).first }.getOrDefault("")
                    fileName to SafIo.openInput(context, uri).use { IdentityImport.readFile(it) }
                }
                when (IdentityImport.fileKind(bytes)) {
                    IdentityImport.FileKind.PASSPHRASE_FILE -> {
                        sealedFile = bytes
                        sealedFileName = fileName
                        keyText = ""
                        passphrase = ""
                    }
                    IdentityImport.FileKind.KEY_ENCRYPTED_FILE ->
                        error = context.getString(R.string.identities_import_file_not_passphrase)
                    // A key file or an OpenSSH key: the same as pasting it.
                    IdentityImport.FileKind.TEXT -> {
                        sealedFile = null
                        keyText = String(bytes, Charsets.UTF_8)
                    }
                }
            } catch (e: Exception) {
                error = UserMessage.textUnlessCancelled(context, e, R.string.identities_error_import_failed)
            }
        }
    }

    // Every identity in a text: a YubiKey stub, the secret key lines of an identity file, or
    // one OpenSSH key. Runs off the main thread; a YubiKey stub without its recipient taps.
    val identitiesIn: (String, String?) -> List<StoredIdentity> = { text, pemPassphrase ->
        if (IdentityImport.isYubiKeyIdentity(text)) {
            // A bare stub or a full age-plugin-yubikey identity file; the import reads the
            // slot's PIN policy too (5.1.0 item 1).
            listOf(
                IdentityImport.fromYubiKey(text, name, defaultName = { serial ->
                    context.getString(R.string.identities_default_name_yubikey, serial.toString())
                }),
            )
        } else if (MinisignKeys.isSecretKeyText(text)) {
            // A minisign.key (5.4.0). The passphrase field is its password; a key minisign
            // locked needs 1 GiB to check it, which runs outside the Java heap.
            val file = Minisign.parseSecretKey(text)
            listOf(
                MinisignKeys.importSecretKey(
                    name.trim().ifBlank { context.getString(R.string.identities_default_name_minisign) },
                    file,
                    if (file.needsPassword) pemPassphrase?.takeIf { it.isNotEmpty() }?.toByteArray(Charsets.UTF_8) else null,
                    NativeScrypt.kdf(context),
                ),
            )
        } else if (IdentityImport.isFido2HmacIdentity(text)) {
            // An age-plugin-fido2-hmac identity, bare or as the plugin's file (5.3.0). One tap
            // on the security key gives the public key; the prompt asks for it.
            listOf(IdentityImport.fromFido2Hmac(text, name, DefaultKeyNames.from(context)))
        } else {
            // Covers both AGE-SECRET-KEY-1… and AGE-SECRET-KEY-PQ-1…, alone or as the lines
            // of a key file with its comments; anything else is read as an OpenSSH key.
            IdentityImport.allFrom(text, name, pemPassphrase, DefaultKeyNames.from(context))
        }
    }

    val offered = found
    if (offered != null) {
        // Show what the file held, then add what stays ticked.
        Column(
            Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(24.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(
                stringResource(R.string.identities_import_found),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            offered.forEach { identity ->
                val ticked = identity.id !in unticked
                val toggle = { unticked = if (ticked) unticked + identity.id else unticked - identity.id }
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.fillMaxWidth().clickable(onClick = toggle),
                ) {
                    Checkbox(checked = ticked, onCheckedChange = { toggle() })
                    Column(Modifier.weight(1f)) {
                        Text(identity.name, style = MaterialTheme.typography.titleSmall)
                        Text(
                            identity.publicDisplayString(),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
            }
            if (error != null) ErrorText(error!!)
            Column(verticalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                Button(
                    onClick = {
                        try {
                            offered.filter { it.id !in unticked }.forEach { vault.addIdentity(it) }
                            onDone()
                        } catch (e: Exception) {
                            error = UserMessage.textUnlessCancelled(context, e, R.string.identities_error_import_failed)
                        }
                    },
                    enabled = offered.any { it.id !in unticked },
                    modifier = Modifier.fillMaxWidth(),
                ) { Text(stringResource(R.string.identities_import)) }
                QuietAction(stringResource(R.string.action_cancel), onClick = { found = null; error = null })
            }
        }
        return
    }

    Column(
        Modifier
            .fillMaxSize()
            .imePadding()
            .verticalScroll(rememberScrollState())
            .padding(24.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text(
            stringResource(R.string.identities_import_intro),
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
        if (sealedFile == null) {
            OutlinedTextField(
                value = keyText,
                onValueChange = { keyText = it; error = null },
                label = { Text(stringResource(R.string.identities_import_key_label)) },
                minLines = 4,
                modifier = Modifier.fillMaxWidth(),
            )
        } else {
            // The key field gives way to the file: there is nothing to paste beside it.
            Text(
                stringResource(R.string.identities_import_file_sealed, sealedFileName),
                style = MaterialTheme.typography.bodyMedium,
            )
        }
        QuietAction(
            stringResource(R.string.identities_import_choose_file),
            onClick = { if (!busy) pickFile.launch(arrayOf("*/*")) },
        )
        OutlinedTextField(
            value = passphrase,
            onValueChange = { passphrase = it; error = null },
            label = {
                Text(
                    stringResource(
                        if (sealedFile == null) R.string.identities_import_passphrase_label
                        else R.string.identities_import_file_passphrase_label,
                    ),
                )
            },
            singleLine = true,
            visualTransformation = PasswordVisualTransformation(),
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
            modifier = Modifier.fillMaxWidth(),
        )
        if (error != null) ErrorText(error!!)
        // Stacked, full width, so long translated labels never squeeze (5.1.0, U4).
        Column(verticalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
            Button(
                onClick = {
                    if (busy) return@Button
                    val sealed = sealedFile
                    val txt = keyText.trim()
                    if (sealed == null && txt.isEmpty()) { error = context.getString(R.string.identities_error_paste_key); return@Button }
                    val typed = passphrase
                    busy = true
                    error = null
                    scope.launch {
                        try {
                            val identities = withContext(Dispatchers.IO) {
                                if (sealed != null) {
                                    // The passphrase opens the file; a key inside it isn't asked for one.
                                    identitiesIn(IdentityImport.openPassphraseFile(sealed, typed), null)
                                } else {
                                    identitiesIn(txt, typed)
                                }
                            }
                            busy = false
                            if (sealed == null && identities.size == 1) {
                                // One pasted key: added straight away, as before.
                                vault.addIdentity(identities[0])
                                onDone()
                            } else {
                                unticked = emptySet()
                                found = identities
                            }
                        } catch (e: Exception) {
                            busy = false
                            error = UserMessage.textUnlessCancelled(context, e, R.string.identities_error_import_failed)
                        }
                    }
                },
                modifier = Modifier.fillMaxWidth(),
            ) { Text(stringResource(if (busy) R.string.identities_importing else R.string.identities_import)) }
            QuietAction(stringResource(R.string.action_cancel), onClick = onCancel)
        }
    }
}

