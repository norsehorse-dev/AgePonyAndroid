package com.agepony.app.security.usb

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbInterface
import android.hardware.usb.UsbManager
import android.os.Build
import android.os.Looper
import androidx.core.content.ContextCompat
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Finding a key plugged into the USB port and getting Android's permission to use it (5.2.0).
 * Shared by YubiKey PIV (a smart card interface) and FIDO security keys (a HID interface).
 *
 * Nothing here listens in the background: the device list is only looked at while a prompt is
 * open and waiting for a key, and no attach intent is declared, so plugging a keyboard or a
 * headset in never brings AgePony up.
 */
object UsbKeys {
    /** The USB manager when this phone can host USB devices, else null. */
    fun manager(context: Context): UsbManager? {
        if (!context.packageManager.hasSystemFeature(PackageManager.FEATURE_USB_HOST)) return null
        return context.getSystemService(Context.USB_SERVICE) as? UsbManager
    }

    private fun interfaces(device: UsbDevice): List<UsbInterface> =
        (0 until device.interfaceCount).map { device.getInterface(it) }

    private fun kind(i: UsbInterface) = UsbInterfaceKind(i.interfaceClass, i.interfaceSubclass, i.interfaceProtocol)

    private fun devices(manager: UsbManager): List<UsbDevice> =
        runCatching { manager.deviceList.values.toList() }.getOrDefault(emptyList())

    /** The device's smart card interface, or null. */
    fun smartCardInterface(device: UsbDevice): UsbInterface? =
        interfaces(device).firstOrNull { it.interfaceClass == UsbKeyFilter.CLASS_SMART_CARD }

    /** The first attached device with a smart card interface, or null. */
    fun firstSmartCard(manager: UsbManager): UsbDevice? =
        devices(manager).firstOrNull { d -> UsbKeyFilter.hasSmartCard(interfaces(d).map(::kind)) }

    /** The device's HID interfaces that could be FIDO. */
    fun fidoCandidateInterfaces(device: UsbDevice): List<UsbInterface> =
        interfaces(device).filter { UsbKeyFilter.isFidoCandidate(kind(it)) }

    /** Attached devices that could be FIDO security keys. */
    fun fidoCandidates(manager: UsbManager): List<UsbDevice> =
        devices(manager).filter { d -> UsbKeyFilter.mayBeSecurityKey(interfaces(d).map(::kind)) }

    /**
     * Ask Android for access to [device] and wait for the answer. Blocks, so never on the main
     * thread (the answer arrives there). Returns false when the user says no or doesn't answer.
     * An interrupt while waiting ends the wait and is passed on.
     */
    fun requestPermission(context: Context, manager: UsbManager, device: UsbDevice, timeoutMs: Long = 60_000): Boolean {
        if (manager.hasPermission(device)) return true
        check(Looper.myLooper() != Looper.getMainLooper()) { "USB permission must be awaited off the main thread" }
        val appContext = context.applicationContext
        val action = appContext.packageName + ".USB_PERMISSION"
        val latch = CountDownLatch(1)
        val granted = AtomicBoolean(false)
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(c: Context?, intent: Intent?) {
                if (intent?.action != action) return
                granted.set(intent.getBooleanExtra(UsbManager.EXTRA_PERMISSION_GRANTED, false))
                latch.countDown()
            }
        }
        // Not exported: the action is ours and only the system fills it in.
        ContextCompat.registerReceiver(appContext, receiver, IntentFilter(action), ContextCompat.RECEIVER_NOT_EXPORTED)
        try {
            // Mutable on purpose: UsbManager adds the device and the answer to this intent. It
            // names our own package, so nothing else can receive it.
            val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE
            } else {
                PendingIntent.FLAG_UPDATE_CURRENT
            }
            val intent = Intent(action).setPackage(appContext.packageName)
            manager.requestPermission(device, PendingIntent.getBroadcast(appContext, 0, intent, flags))
            latch.await(timeoutMs, TimeUnit.MILLISECONDS)
            return granted.get() || manager.hasPermission(device)
        } finally {
            runCatching { appContext.unregisterReceiver(receiver) }
        }
    }
}
