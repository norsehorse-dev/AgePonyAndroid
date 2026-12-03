package com.agepony.app.security.usb

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * What a key on USB is waiting for, for the screens that show a "working" line (5.2.0). Over NFC
 * the tap is the user's presence; over USB the key wants a touch, and says so in its keepalives.
 */
object UsbKeyState {
    private val _touchNeeded = MutableStateFlow(false)

    /** True while a FIDO key on USB reports that it is waiting to be touched. */
    val touchNeeded: StateFlow<Boolean> = _touchNeeded.asStateFlow()

    fun setTouchNeeded(needed: Boolean) {
        _touchNeeded.value = needed
    }
}
