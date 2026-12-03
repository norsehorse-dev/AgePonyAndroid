package com.agepony.app.security.usb

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** 5.2.0: which plugged-in USB devices are worth a permission dialog. */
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
    fun aPlainCardReaderIsASmartCardButNotAFidoCandidate() {
        assertTrue(UsbKeyFilter.hasSmartCard(listOf(ccid)))
        assertFalse(UsbKeyFilter.mayBeSecurityKey(listOf(ccid)))
    }
}
