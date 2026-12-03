package com.agepony.app.security.usb

import android.hardware.usb.UsbConstants
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbDeviceConnection
import android.hardware.usb.UsbEndpoint
import android.hardware.usb.UsbInterface
import android.hardware.usb.UsbManager
import com.agepony.core.usb.CcidDescriptor
import com.agepony.core.usb.CcidExchange
import com.agepony.core.usb.CcidPipe
import com.agepony.core.usb.UsbLinkException
import java.io.Closeable

/**
 * A smart card on USB: the wired twin of an IsoDep tag, for YubiKey PIV over USB-C (5.2.0). The
 * platform plumbing only (find the interface, claim it, read the class descriptor, find two bulk
 * endpoints); the CCID conversation itself is [CcidExchange] in agepony-core, where tests reach it.
 * Follows PGPony Android's `UsbCcidCardTransport`.
 *
 * No vendor filter: any reader that takes whole APDUs works. Nothing here asks for permission;
 * see [UsbKeys.requestPermission].
 */
class UsbCcidCard private constructor(
    private val connection: UsbDeviceConnection,
    private val usbInterface: UsbInterface,
    private val exchange: CcidExchange,
) : Closeable {
    @Volatile private var closed = false

    /** Send one APDU, return response data followed by the two status bytes. */
    fun transmit(apdu: ByteArray): ByteArray {
        if (closed) throw UsbLinkException("card link closed", UsbLinkException.Reason.UNPLUGGED)
        return exchange.transceiveApdu(apdu)
    }

    /** Power the card down and release the interface. Best effort: the key may already be gone. */
    override fun close() {
        if (closed) return
        closed = true
        runCatching { exchange.powerOff() }
        runCatching { connection.releaseInterface(usbInterface) }
        runCatching { connection.close() }
    }

    private class BulkPipe(
        private val connection: UsbDeviceConnection,
        private val bulkOut: UsbEndpoint,
        private val bulkIn: UsbEndpoint,
        override val readBufferSize: Int,
    ) : CcidPipe {
        override fun write(bytes: ByteArray, timeoutMs: Int): Int =
            connection.bulkTransfer(bulkOut, bytes, bytes.size, timeoutMs)

        override fun read(buffer: ByteArray, timeoutMs: Int): Int =
            connection.bulkTransfer(bulkIn, buffer, buffer.size, timeoutMs)
    }

    companion object {
        private const val MIN_READ_BUFFER = 512L
        private const val MAX_READ_BUFFER = 65_536L

        /** Open [device] and power the card up. Each failure says which step it was. */
        fun open(manager: UsbManager, device: UsbDevice): UsbCcidCard {
            val iface = UsbKeys.smartCardInterface(device)
                ?: throw UsbLinkException("no smart card interface", UsbLinkException.Reason.NOT_SUPPORTED)
            // openDevice returns null when permission hasn't been granted.
            val connection = manager.openDevice(device)
                ?: throw UsbLinkException("could not open the USB device", UsbLinkException.Reason.NO_PERMISSION)
            try {
                if (!connection.claimInterface(iface, true)) {
                    throw UsbLinkException("smart card interface is in use", UsbLinkException.Reason.BUSY)
                }
                val raw = connection.rawDescriptors ?: throw UsbLinkException("no USB descriptors")
                val offset = CcidDescriptor.findIn(raw)
                if (offset < 0) throw UsbLinkException("no CCID class descriptor", UsbLinkException.Reason.NOT_SUPPORTED)
                val descriptor = CcidDescriptor.parse(raw, offset)
                if (!descriptor.exchangeLevel.acceptsApdus) {
                    // TPDU and character level leave the T=0 / T=1 framing to the host.
                    throw UsbLinkException("reader works at ${descriptor.exchangeLevel} level", UsbLinkException.Reason.NOT_SUPPORTED)
                }
                var bulkIn: UsbEndpoint? = null
                var bulkOut: UsbEndpoint? = null
                for (i in 0 until iface.endpointCount) {
                    val ep = iface.getEndpoint(i)
                    if (ep.type != UsbConstants.USB_ENDPOINT_XFER_BULK) continue
                    if (ep.direction == UsbConstants.USB_DIR_IN && bulkIn == null) bulkIn = ep
                    if (ep.direction == UsbConstants.USB_DIR_OUT && bulkOut == null) bulkOut = ep
                }
                if (bulkIn == null || bulkOut == null) {
                    throw UsbLinkException("reader has no bulk endpoints", UsbLinkException.Reason.NOT_SUPPORTED)
                }
                val bufferSize = descriptor.maxMessageLength.coerceIn(MIN_READ_BUFFER, MAX_READ_BUFFER).toInt()
                val exchange = CcidExchange(BulkPipe(connection, bulkOut, bulkIn, bufferSize), descriptor)
                exchange.powerOn()
                return UsbCcidCard(connection, iface, exchange)
            } catch (t: Throwable) {
                runCatching { connection.releaseInterface(iface) }
                runCatching { connection.close() }
                throw t
            }
        }
    }
}
