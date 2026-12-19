package com.agepony.app.security.usb

/** One USB interface's class triple, which Android reports before any permission is granted. */
data class UsbInterfaceKind(val usbClass: Int, val subclass: Int, val protocol: Int)

/**
 * Decides from interface classes alone whether an attached USB device is worth asking the user
 * about (5.2.0). Pure, so it is unit-tested on the JVM.
 *
 * Whether a HID interface really is FIDO is only known from its report descriptor, which can't be
 * read without permission. So this first pass keeps the permission dialog away from devices that
 * plainly aren't keys: anything with an audio, storage, network or other ordinary interface is
 * out, and so is a device whose only HID interfaces are boot keyboards or mice.
 *
 * 5.4.0 (#10): a serial port next to the HID interface no longer rules a device out. Security
 * keys built on a microcontroller board show up as a composite device with a CDC serial port for
 * their console, and they were being passed over.
 */
object UsbKeyFilter {
    const val CLASS_HID = 0x03
    const val CLASS_SMART_CARD = 0x0B
    const val CLASS_VENDOR = 0xFF
    const val CLASS_CDC = 0x02
    const val CLASS_CDC_DATA = 0x0A
    const val CLASS_APPLICATION = 0xFE
    private const val HID_SUBCLASS_BOOT = 0x01
    private const val CDC_SUBCLASS_ACM = 0x02
    private const val APPLICATION_SUBCLASS_DFU = 0x01

    private val keyClasses = setOf(CLASS_HID, CLASS_SMART_CARD, CLASS_VENDOR)

    /**
     * An interface a security key may carry next to its HID one. A CDC control interface counts
     * only as a serial port (ACM): the same class with another subclass is a network adapter or
     * a modem. Firmware update (DFU) comes with the same boards.
     */
    private fun mayAccompanyKey(kind: UsbInterfaceKind): Boolean = when (kind.usbClass) {
        in keyClasses -> true
        CLASS_CDC -> kind.subclass == CDC_SUBCLASS_ACM
        CLASS_CDC_DATA -> true
        CLASS_APPLICATION -> kind.subclass == APPLICATION_SUBCLASS_DFU
        else -> false
    }

    /** A smart card (CCID) interface: what PIV on a YubiKey is reached through. */
    fun hasSmartCard(interfaces: List<UsbInterfaceKind>): Boolean =
        interfaces.any { it.usbClass == CLASS_SMART_CARD }

    /** A HID interface that could be FIDO: not a boot keyboard or mouse. */
    fun isFidoCandidate(kind: UsbInterfaceKind): Boolean =
        kind.usbClass == CLASS_HID && kind.subclass != HID_SUBCLASS_BOOT

    /** True when the device could be a FIDO security key. */
    fun mayBeSecurityKey(interfaces: List<UsbInterfaceKind>): Boolean =
        interfaces.isNotEmpty() &&
            interfaces.all(::mayAccompanyKey) &&
            interfaces.any(::isFidoCandidate)
}
