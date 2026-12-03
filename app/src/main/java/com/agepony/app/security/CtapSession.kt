package com.agepony.app.security

/**
 * A live CTAP2 session with a security key, whichever way it is connected (5.2.0): NFC
 * ([com.agepony.app.security.nfc.SecurityKeyTransport.Session]) or USB
 * ([com.agepony.app.security.usb.CtapHidTransport]).
 */
interface CtapSession {
    /**
     * Send a CTAP2 frame (command byte + CBOR) and return the whole answer (status byte + CBOR).
     * A status other than OK is thrown as [com.agepony.core.fido.Ctap2.CtapError].
     */
    fun ctap(frame: ByteArray): ByteArray
}
