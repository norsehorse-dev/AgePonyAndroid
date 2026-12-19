package com.agepony.app.security.usb

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** 5.2.0: which plugged-in USB devices are worth a permission dialog (5.4.0: serial ports, #10). */
class UsbKeyFilterTest {
    private val otpKeyboard = UsbInterfaceKind(0x03, 0x01, 0x01)
    private val fidoHid = UsbInterfaceKind(0x03, 0x00, 0x00)
    private val ccid = UsbInterfaceKind(0x0B, 0x00, 0x00)

    @Test
    fun aYubiKeyWithAllThreeInterfacesIsBothASmartCardAndAFidoCandidate() {
        val yubikey = listOf(otpKeyboard, fidoHid, ccid)
        assertTrue(UsbKeyFilter.hasSmartCard(yubikey))
        assertTrue(UsbKeyFilter.mayBeSecurityKey(yubikey))
    }

    @Test
    fun aFidoOnlyKeyIsACandidateButNotASmartCard() {
        assertTrue(UsbKeyFilter.mayBeSecurityKey(listOf(fidoHid)))
        assertFalse(UsbKeyFilter.hasSmartCard(listOf(fidoHid)))
    }

    @Test
    fun ordinaryDevicesAreLeftAlone() {
        val headset = listOf(UsbInterfaceKind(0x01, 0x01, 0x00), UsbInterfaceKind(0x01, 0x02, 0x00), fidoHid.copy())
        assertFalse("audio device with a HID control interface", UsbKeyFilter.mayBeSecurityKey(headset))
        assertFalse("boot keyboard", UsbKeyFilter.mayBeSecurityKey(listOf(otpKeyboard)))
        assertFalse("mouse", UsbKeyFilter.mayBeSecurityKey(listOf(UsbInterfaceKind(0x03, 0x01, 0x02))))
        assertFalse("flash drive", UsbKeyFilter.mayBeSecurityKey(listOf(UsbInterfaceKind(0x08, 0x06, 0x50))))
        assertFalse("hub", UsbKeyFilter.mayBeSecurityKey(listOf(UsbInterfaceKind(0x09, 0x00, 0x00))))
        assertFalse("nothing", UsbKeyFilter.mayBeSecurityKey(emptyList()))
    }

    @Test
    fun aKeyWithASerialPortIsStillACandidate() {
        // 5.4.0 (#10): a security key on a microcontroller board, with a CDC serial console.
        val acm = UsbInterfaceKind(0x02, 0x02, 0x00)
        val acmAt = UsbInterfaceKind(0x02, 0x02, 0x01)
        val cdcData = UsbInterfaceKind(0x0A, 0x00, 0x00)
        val dfu = UsbInterfaceKind(0xFE, 0x01, 0x01)
        assertTrue(UsbKeyFilter.mayBeSecurityKey(listOf(acm, cdcData, fidoHid)))
        assertTrue(UsbKeyFilter.mayBeSecurityKey(listOf(acmAt, cdcData, fidoHid)))
        assertTrue(UsbKeyFilter.mayBeSecurityKey(listOf(acm, cdcData, fidoHid, dfu)))
        assertTrue("with a smart card too", UsbKeyFilter.mayBeSecurityKey(listOf(acm, cdcData, fidoHid, ccid)))
    }

    @Test
    fun aSerialPortAloneOrOnAnOrdinaryDeviceIsNotACandidate() {
        val acm = UsbInterfaceKind(0x02, 0x02, 0x00)
        val cdcData = UsbInterfaceKind(0x0A, 0x00, 0x00)
        assertFalse("serial adapter", UsbKeyFilter.mayBeSecurityKey(listOf(acm, cdcData)))
        assertFalse("serial port with a boot keyboard", UsbKeyFilter.mayBeSecurityKey(listOf(acm, cdcData, otpKeyboard)))
        assertFalse(
            "ethernet adapter with a HID interface",
            UsbKeyFilter.mayBeSecurityKey(listOf(UsbInterfaceKind(0x02, 0x06, 0x00), cdcData, fidoHid)),
        )
        assertFalse(
            "NCM network adapter with a HID interface",
            UsbKeyFilter.mayBeSecurityKey(listOf(UsbInterfaceKind(0x02, 0x0D, 0x00), cdcData, fidoHid)),
        )
        assertFalse(
            "phone tethering (RNDIS) with a HID interface",
            UsbKeyFilter.mayBeSecurityKey(listOf(UsbInterfaceKind(0xE0, 0x01, 0x03), cdcData, fidoHid)),
        )
        assertFalse(
            "flash drive with a serial port and a HID interface",
            UsbKeyFilter.mayBeSecurityKey(listOf(UsbInterfaceKind(0x08, 0x06, 0x50), acm, cdcData, fidoHid)),
        )
        assertFalse(
            "headset with a serial port",
            UsbKeyFilter.mayBeSecurityKey(listOf(UsbInterfaceKind(0x01, 0x01, 0x00), acm, cdcData, fidoHid)),
        )
    }

    @Test
    fun aPlainCardReaderIsASmartCardButNotAFidoCandidate() {
        assertTrue(UsbKeyFilter.hasSmartCard(listOf(ccid)))
        assertFalse(UsbKeyFilter.mayBeSecurityKey(listOf(ccid)))
    }
}
