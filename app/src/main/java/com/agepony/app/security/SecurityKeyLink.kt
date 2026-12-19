package com.agepony.app.security

import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbManager
import android.nfc.Tag
import androidx.fragment.app.FragmentActivity
import com.agepony.app.security.nfc.SecurityKeyTransport
import com.agepony.app.security.usb.CtapHidTransport
import com.agepony.app.security.usb.UsbKeys
import com.agepony.core.usb.UsbLinkException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runInterruptible
import kotlinx.coroutines.withContext

/**
 * Waits for a FIDO security key on either transport and runs a CTAP2 exchange over whichever
 * turns up first (5.2.0): held to the back of the phone (NFC) or plugged into the USB-C port.
 *
 * USB is looked at only while this is waiting. A plugged-in device that turns out not to be a
 * FIDO key is skipped and the wait goes on, so a key can still be tapped.
 *
 * 5.4.0 (#10): with NFC switched off the wait still runs on USB, whether or not a key is
 * plugged in yet, and it picks NFC up if it is switched on meanwhile. Only a phone that can't
 * host USB is told to turn NFC on.
 */
class SecurityKeyLink(private val activity: FragmentActivity) {
    private sealed class Key {
        class Nfc(val tag: Tag) : Key()
        class Usb(val transport: CtapHidTransport) : Key()
    }

    suspend fun <T> withSecurityKey(block: suspend (CtapSession) -> T): T {
        val nfc = SecurityKeyTransport(activity)
        val usb = UsbKeys.manager(activity)
        // No USB host: the NFC path, which also says what is wrong with NFC.
        if (usb == null) return nfc.withSecurityKey { block(it) }
        return when (val key = awaitKey(nfc, usb)) {
            is Key.Nfc -> nfc.withTag(key.tag) { block(it) }
            // Off the main thread: over USB the key can wait many seconds for a touch.
            is Key.Usb -> withContext(Dispatchers.IO) {
                try {
                    block(key.transport)
                } finally {
                    key.transport.close()
                }
            }
        }
    }

    private suspend fun awaitKey(nfc: SecurityKeyTransport, usb: UsbManager): Key = coroutineScope {
        val found = CompletableDeferred<Key>()
        // A phone with NFC switched off waits for it to come on, so the key can be tapped after
        // all; reader mode starts once it is.
        val nfcJob = if (nfc.isPresent()) {
            launch {
                try {
                    while (!nfc.isAvailable()) delay(NFC_POLL_MS)
                    found.complete(Key.Nfc(nfc.awaitKeyTag()))
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    found.completeExceptionally(e)
                }
            }
        } else {
            null
        }
        val usbJob = launch(Dispatchers.IO) {
            val skipped = HashSet<String>()
            while (isActive) {
                val device = UsbKeys.fidoCandidates(usb).firstOrNull { it.deviceName !in skipped }
                if (device == null) {
                    delay(USB_POLL_MS)
                    continue
                }
                try {
                    val transport = runInterruptible { open(usb, device) }
                    if (!found.complete(Key.Usb(transport))) transport.close()
                    return@launch
                } catch (e: UsbLinkException) {
                    if (e.reason == UsbLinkException.Reason.NOT_SUPPORTED) {
                        skipped.add(device.deviceName)
                    } else {
                        found.completeExceptionally(e)
                        return@launch
                    }
                }
            }
        }
        try {
            found.await()
        } finally {
            // Cancelling the NFC wait turns reader mode off; when NFC won, withTag does that.
            nfcJob?.cancel()
            usbJob.cancel()
        }
    }

    private fun open(usb: UsbManager, device: UsbDevice): CtapHidTransport {
        if (!UsbKeys.requestPermission(activity, usb, device)) {
            throw UsbLinkException("USB permission not granted", UsbLinkException.Reason.NO_PERMISSION)
        }
        return CtapHidTransport.open(usb, device)
    }

    private companion object {
        const val USB_POLL_MS = 300L
        const val NFC_POLL_MS = 500L
    }
}
