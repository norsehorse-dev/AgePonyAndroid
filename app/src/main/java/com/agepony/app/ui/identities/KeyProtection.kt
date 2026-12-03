package com.agepony.app.ui.identities

import androidx.annotation.StringRes
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.State
import androidx.compose.runtime.produceState
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.agepony.app.R
import com.agepony.app.security.keystore.KeystoreHome
import com.agepony.app.security.keystore.KeystoreProtection
import com.agepony.app.security.keystore.KeystoreProtectionKind
import com.agepony.app.ui.components.ListDivider
import com.agepony.app.ui.components.ValueRow
import com.agepony.app.ui.theme.AgeStatus
import com.agepony.app.vault.StoredIdentity
import com.agepony.app.vault.isDeviceBound
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

//
// What a device-bound key asks for and what destroys it (5.2.0 item 10). Read live from the
// Keystore, off the main thread; null until the answer is in, and for keys that aren't in the
// Keystore at all.
//

@Composable
internal fun rememberKeyProtection(identity: StoredIdentity): State<KeystoreProtection?> =
    produceState<KeystoreProtection?>(initialValue = null, identity.id, identity.keystoreAlias) {
        value = if (identity.type.isDeviceBound) {
            withContext(Dispatchers.IO) { KeystoreProtection.read(identity.keystoreAlias) }
        } else {
            null
        }
    }

@StringRes
internal fun protectionText(kind: KeystoreProtectionKind): Int = when (kind) {
    KeystoreProtectionKind.NO_PROMPT -> R.string.identities_protection_none
    KeystoreProtectionKind.EACH_USE -> R.string.identities_protection_each_use
    KeystoreProtectionKind.CURRENT_BIOMETRICS -> R.string.identities_protection_current_biometrics
    KeystoreProtectionKind.GONE -> R.string.identities_protection_gone
    KeystoreProtectionKind.UNREADABLE -> R.string.identities_protection_unreadable
}

/** The one-line caption the identity list shows for a key that needs attention, or null. */
@StringRes
internal fun protectionCaption(kind: KeystoreProtectionKind): Int? = when (kind) {
    KeystoreProtectionKind.CURRENT_BIOMETRICS -> R.string.identities_caption_tied_biometrics
    KeystoreProtectionKind.GONE -> R.string.identities_caption_gone
    else -> null
}

@StringRes
private fun homeText(home: KeystoreHome): Int? = when (home) {
    KeystoreHome.STRONGBOX -> R.string.identities_stored_strongbox
    KeystoreHome.TEE -> R.string.identities_stored_tee
    KeystoreHome.SOFTWARE -> R.string.identities_stored_software
    KeystoreHome.UNKNOWN -> null
}

/** The "Protection" block and the "Stored in" row of the identity detail. Goes inside a Column. */
@Composable
internal fun KeyProtectionRows(protection: KeystoreProtection) {
    Column(Modifier.fillMaxWidth()) {
        Text(
            stringResource(R.string.identities_row_protection),
            style = MaterialTheme.typography.bodyLarge,
            modifier = Modifier.padding(top = 8.dp),
        )
        Row(
            Modifier.padding(top = 4.dp, bottom = 8.dp),
            verticalAlignment = Alignment.Top,
        ) {
            if (protection.needsAttention) {
                Icon(
                    Icons.Filled.Warning,
                    contentDescription = null,
                    tint = if (protection.kind == KeystoreProtectionKind.GONE) {
                        AgeStatus.colors.failure
                    } else {
                        AgeStatus.colors.warning
                    },
                    modifier = Modifier.padding(top = 2.dp).size(16.dp),
                )
                Spacer(Modifier.width(8.dp))
            }
            Text(
                stringResource(protectionText(protection.kind)),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        ListDivider()
        homeText(protection.home)?.let { home ->
            ValueRow(stringResource(R.string.identities_row_stored_in), stringResource(home))
            ListDivider()
        }
    }
}
