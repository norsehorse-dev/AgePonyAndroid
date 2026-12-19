package com.agepony.app.ui.security

import android.nfc.NfcAdapter
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import com.agepony.app.R
import com.agepony.app.security.usb.UsbKeyState
import com.agepony.app.security.usb.UsbKeys
import kotlinx.coroutines.delay

/**
 * The line shown while a security key is being waited on (5.2.0). On a phone that can host USB
 * it offers plugging the key in as well as holding it to the back, and while a plugged-in key
 * reports that it is waiting for a touch, it asks for the touch.
 *
 * 5.4.0 (#10): with NFC switched off on such a phone the line asks for the key to be plugged in
 * and says NFC can be turned on, and it follows NFC being switched on while it shows.
 */
@Composable
fun securityKeyWorkingText(): String {
    val context = LocalContext.current
    val touchNeeded by UsbKeyState.touchNeeded.collectAsState()
    val usbHost = remember(context) { UsbKeys.manager(context) != null }
    val nfc = remember(context) { NfcAdapter.getDefaultAdapter(context) }
    val nfcOn by produceState(initialValue = nfc?.isEnabled == true, nfc) {
        while (nfc != null) {
            value = nfc.isEnabled
            delay(NFC_STATE_POLL_MS)
        }
    }
    return stringResource(
        when {
            touchNeeded -> R.string.sign_working_security_key_touch
            usbHost && nfc == null -> R.string.sign_working_security_key_plug_only
            usbHost && !nfcOn -> R.string.sign_working_security_key_plug
            usbHost -> R.string.sign_working_security_key_usb
            else -> R.string.sign_working_security_key
        }
    )
}

private const val NFC_STATE_POLL_MS = 500L
