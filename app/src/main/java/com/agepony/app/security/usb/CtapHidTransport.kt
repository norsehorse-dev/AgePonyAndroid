package com.agepony.app.security.usb

import android.hardware.usb.UsbConstants
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbDeviceConnection
import android.hardware.usb.UsbEndpoint
import android.hardware.usb.UsbInterface
import android.hardware.usb.UsbManager
import com.agepony.app.security.CtapSession
import com.agepony.core.fido.Ctap2
import com.agepony.core.usb.CtapHid
import com.agepony.core.usb.CtapHidChannel
import com.agepony.core.usb.HidPipe
import com.agepony.core.usb.HidReportDescriptor
import com.agepony.core.usb.UsbLinkException
import java.io.Closeable
import java.security.SecureRandom

/**
 * CTAP2 over USB HID, for FIDO security keys plugged into the USB-C port (5.2.0). The wired twin
 * of [com.agepony.app.security.nfc.SecurityKeyTransport.Session]: the CTAP2 messages are the
 * same, the carrier is CTAPHID ([CtapHidChannel] in agepony-core).
 *
 * A key is recognised by the FIDO usage page (0xF1D0) in its HID report descriptor, not by a
 * vendor list, so any FIDO2 key works. Nothing here asks for permission; see
 * [UsbKeys.requestPermission].
 */
class CtapHidTransport private constructor(
    private val connection: UsbDeviceConnection,
    private val usbInterface: UsbInterface,
    private val channel: CtapHidChannel,
) : CtapSession, Closeable {
    @Volatile private var closed = false

    override fun ctap(frame: ByteArray): ByteArray {
        if (closed) throw UsbLinkException("key link closed", UsbLinkException.Reason.UNPLUGGED)
        val response = try {
            channel.cbor(frame) { status -> UsbKeyState.setTouchNeeded(status == CtapHid.STATUS_UPNEEDED) }
        } finally {
            UsbKeyState.setTouchNeeded(false)
        }
        // Same rule as over NFC: a CTAP error status is thrown here, so the PIN flow in
        // SecurityKeyService sees 0x36 and 0x31 the same way on both transports.
        val status = if (response.isNotEmpty()) response[0].toInt() and 0xff else Ctap2.STATUS_OK
        if (status != Ctap2.STATUS_OK) throw Ctap2.CtapError(status)
        return response
    }

    override fun close() {
        if (closed) return
        closed = true
        UsbKeyState.setTouchNeeded(false)
        runCatching { connection.releaseInterface(usbInterface) }
        runCatching { connection.close() }
    }

    private class InterruptPipe(
        private val connection: UsbDeviceConnection,
        private val endpointOut: UsbEndpoint,
        private val endpointIn: UsbEndpoint,
        override val reportSize: Int,
    ) : HidPipe {
        override fun write(report: ByteArray, timeoutMs: Int): Int =
            connection.bulkTransfer(endpointOut, report, report.size, timeoutMs)

        override fun read(buffer: ByteArray, timeoutMs: Int): Int =
            connection.bulkTransfer(endpointIn, buffer, buffer.size, timeoutMs)
    }

    companion object {
        private const val MIN_REPORT_SIZE = 8

        /**
         * Open the FIDO interface of [device] and get a CTAPHID channel. Throws NOT_SUPPORTED
         * when none of its HID interfaces is FIDO, so the caller can go on waiting for a real key.
         */
        fun open(manager: UsbManager, device: UsbDevice): CtapHidTransport {
            val connection = manager.openDevice(device)
                ?: throw UsbLinkException("could not open the USB device", UsbLinkException.Reason.NO_PERMISSION)
            try {
                var busy = false
                for (iface in UsbKeys.fidoCandidateInterfaces(device)) {
                    if (!connection.claimInterface(iface, true)) { busy = true; continue }
                    val pipe = fidoPipe(connection, iface)
                    if (pipe == null) {
                        connection.releaseInterface(iface)
                        continue
                    }
                    val channel = CtapHidChannel(pipe)
                    channel.initialize(ByteArray(CtapHid.INIT_NONCE_SIZE).also { SecureRandom().nextBytes(it) })
                    return CtapHidTransport(connection, iface, channel)
                }
                throw UsbLinkException(
                    "no FIDO interface on this device",
                    if (busy) UsbLinkException.Reason.BUSY else UsbLinkException.Reason.NOT_SUPPORTED,
                )
            } catch (t: Throwable) {
                runCatching { connection.close() }
                throw t
            }
        }

        /** The interface's interrupt endpoints as a pipe, when its report descriptor is FIDO's. */
        private fun fidoPipe(connection: UsbDeviceConnection, iface: UsbInterface): HidPipe? {
            // GET_DESCRIPTOR (Report) to the interface: bmRequestType 0x81, bRequest 0x06,
            // wValue 0x2200. Android has no typed accessor for it.
            val buffer = ByteArray(1024)
            val n = connection.controlTransfer(0x81, 0x06, 0x2200, iface.id, buffer, buffer.size, 2_000)
            if (n <= 0 || !HidReportDescriptor.declaresFido(buffer, n)) return null
            var endpointIn: UsbEndpoint? = null
            var endpointOut: UsbEndpoint? = null
            for (i in 0 until iface.endpointCount) {
                val ep = iface.getEndpoint(i)
                if (ep.type != UsbConstants.USB_ENDPOINT_XFER_INT) continue
                if (ep.direction == UsbConstants.USB_DIR_IN && endpointIn == null) endpointIn = ep
                if (ep.direction == UsbConstants.USB_DIR_OUT && endpointOut == null) endpointOut = ep
            }
            if (endpointIn == null || endpointOut == null) return null
            val reportSize = minOf(endpointIn.maxPacketSize, endpointOut.maxPacketSize)
            if (reportSize < MIN_REPORT_SIZE) return null
            return InterruptPipe(connection, endpointOut, endpointIn, reportSize)
        }
    }
}
