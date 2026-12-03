package com.agepony.app.ui.security

import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import com.agepony.app.R
import com.agepony.app.security.usb.UsbKeyState
import com.agepony.app.security.usb.UsbKeys

/**
 * The line shown while a security key is being waited on (5.2.0). On a phone that can host USB
 * it offers plugging the key in as well as holding it to the back, and while a plugged-in key
 * reports that it is waiting for a touch, it asks for the touch.
 */
@Composable
fun securityKeyWorkingText(): String {
    val context = LocalContext.current
    val touchNeeded by UsbKeyState.touchNeeded.collectAsState()
    val usbHost = remember(context) { UsbKeys.manager(context) != null }
    return stringResource(
        when {
            touchNeeded -> R.string.sign_working_security_key_touch
            usbHost -> R.string.sign_working_security_key_usb
            else -> R.string.sign_working_security_key
        }
    )
}
