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
 */
object UsbKeyFilter {
    const val CLASS_HID = 0x03
    const val CLASS_SMART_CARD = 0x0B
    const val CLASS_VENDOR = 0xFF
    private const val HID_SUBCLASS_BOOT = 0x01

    private val keyClasses = setOf(CLASS_HID, CLASS_SMART_CARD, CLASS_VENDOR)

    /** A smart card (CCID) interface: what PIV on a YubiKey is reached through. */
    fun hasSmartCard(interfaces: List<UsbInterfaceKind>): Boolean =
        interfaces.any { it.usbClass == CLASS_SMART_CARD }

    /** A HID interface that could be FIDO: not a boot keyboard or mouse. */
    fun isFidoCandidate(kind: UsbInterfaceKind): Boolean =
        kind.usbClass == CLASS_HID && kind.subclass != HID_SUBCLASS_BOOT

    /** True when the device could be a FIDO security key. */
    fun mayBeSecurityKey(interfaces: List<UsbInterfaceKind>): Boolean =
        interfaces.isNotEmpty() &&
            interfaces.all { it.usbClass in keyClasses } &&
            interfaces.any(::isFidoCandidate)
}
