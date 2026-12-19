package com.agepony.app.security.nfc

import android.nfc.NfcAdapter
import android.nfc.Tag
import android.nfc.tech.IsoDep
import androidx.fragment.app.FragmentActivity
import com.agepony.app.R
import com.agepony.app.security.CtapSession
import com.agepony.core.fido.Ctap2
import kotlinx.coroutines.suspendCancellableCoroutine
import java.io.ByteArrayOutputStream
import java.io.IOException
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/** CTAP2 responses here are a few KiB at most; one extended APDU can carry 64 KiB. */
private const val MAX_RESPONSE_BYTES = 64 * 1024

/** 61xx GET RESPONSE rounds allowed for one command (256 x 256 bytes covers the cap). */
private const val MAX_CHAINED_RESPONSES = 256

/** How long 9100 keepalives may continue while the key waits for a touch. */
private const val MAX_KEEPALIVE_NANOS = 120_000_000_000L

/**
 * CTAP2-over-NFC transport. Drives an FIDO security key (YubiKey 5 NFC, Token2) using
 * NFC reader mode and ISO-DEP APDUs.
 *
 * Framing (FIDO NFC binding): select the FIDO applet (AID A0000006472F0001), then send
 * the CTAP frame in an NFCCTAP_MSG APDU (`80 10 00 00`). The authenticator may answer with
 * SW 0x9100 (keepalive) while waiting for a touch, in which case the platform polls with
 * NFCCTAP_GETRESPONSE (`80 11 00 00`) until the real response arrives; long responses chain
 * with ISO GET RESPONSE (0x61xx). Requests longer than 255 bytes use extended-length APDUs.
 *
 * [withSecurityKey] runs the whole exchange inside one tap, which the clientPin handshake
 * (key agreement + PIN token + command) requires to share a session.
 */
class SecurityKeyTransport(private val activity: FragmentActivity) {
    /**
     * The NFC exchange failed. [reason] and [sw] (an ISO status word, 0 when none) are what the
     * app shows; the message is internal (5.1.0, UI plan U5).
     */
    class NfcException(
        message: String,
        cause: Throwable? = null,
        val reason: NfcException.Reason = NfcException.Reason.COMMUNICATION,
        val sw: Int = 0,
    ) : Exception(message, cause) {
        enum class Reason {
            NO_NFC, NFC_OFF, NOT_ISO_DEP, READER_FAILED, COMMUNICATION, SELECT_FAILED,
            TOO_LARGE, TIMED_OUT, CHAINING, TRANSPORT, HOLD_AGAIN,
        }
    }

    private val adapter: NfcAdapter? = NfcAdapter.getDefaultAdapter(activity)

    fun isAvailable(): Boolean = adapter?.isEnabled == true

    /** True when this phone has NFC, switched on or not (5.4.0). */
    fun isPresent(): Boolean = adapter != null

    /**
     * Wait for a security key tap, select the applet, and run [block] against the live
     * session. Reader mode is torn down when [block] returns or throws.
     */
    suspend fun <T> withSecurityKey(timeoutMs: Long = 60_000, block: suspend (Session) -> T): T =
        withTag(awaitKeyTag(timeoutMs), block)

    /**
     * Wait for a security key tap (5.2.0: split out so the wait can race a key on USB). Reader
     * mode stays on until [withTag] ends, or until the waiting coroutine is cancelled.
     */
    suspend fun awaitKeyTag(timeoutMs: Long = 60_000): Tag {
        val nfc = adapter ?: throw NfcException("this device has no NFC", reason = NfcException.Reason.NO_NFC)
        if (!nfc.isEnabled) throw NfcException("NFC is turned off", reason = NfcException.Reason.NFC_OFF)
        return awaitTag(nfc, timeoutMs)
    }

    /** Select the applet on [tag] and run [block] against the live session; reader mode ends after. */
    suspend fun <T> withTag(tag: Tag, block: suspend (Session) -> T): T {
        val nfc = adapter ?: throw NfcException("this device has no NFC", reason = NfcException.Reason.NO_NFC)
        val isoDep = IsoDep.get(tag) ?: run {
            runCatching { nfc.disableReaderMode(activity) }
            throw NfcException("tag does not support ISO-DEP", reason = NfcException.Reason.NOT_ISO_DEP)
        }
        try {
            isoDep.connect()
            isoDep.timeout = 7_000
            val session = Session(isoDep, activity.getString(R.string.core_nfc_hold_key_again))
            session.selectApplet()
            return block(session)
        } catch (e: IOException) {
            throw NfcException("NFC communication failed", e)
        } finally {
            runCatching { isoDep.close() }
            runCatching { nfc.disableReaderMode(activity) }
        }
    }

    private suspend fun awaitTag(nfc: NfcAdapter, timeoutMs: Long): Tag =
        suspendCancellableCoroutine { cont ->
            val callback = NfcAdapter.ReaderCallback { tag ->
                if (cont.isActive) cont.resume(tag)
            }
            val flags = NfcAdapter.FLAG_READER_NFC_A or
                NfcAdapter.FLAG_READER_NFC_B or
                NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK
            val options = android.os.Bundle().apply {
                putInt(NfcAdapter.EXTRA_READER_PRESENCE_CHECK_DELAY, 250)
            }
            try {
                nfc.enableReaderMode(activity, callback, flags, options)
            } catch (e: Exception) {
                cont.resumeWithException(NfcException("could not start NFC reader", e, NfcException.Reason.READER_FAILED))
            }
            cont.invokeOnCancellation { runCatching { nfc.disableReaderMode(activity) } }
        }

    /**
     * A live ISO-DEP session with the FIDO applet selected. [holdAgainMessage] is what a lost
     * answer to a clientPIN request says (5.1.0, L-8).
     */
    class Session(private val isoDep: IsoDep, private val holdAgainMessage: String) : CtapSession {
        private val fidoAid = byteArrayOf(
            0xA0.toByte(), 0x00, 0x00, 0x06, 0x47, 0x2F, 0x00, 0x01
        )

        fun selectApplet() {
            val select = buildApdu(0x00, 0xA4, 0x04, 0x00, fidoAid, le = 256)
            val (data, sw) = transceiveRetry(select, NfcResendPolicy.mayResend(select))
            if (sw != 0x9000) throw NfcException("applet select failed: SW=%04x".format(sw), reason = NfcException.Reason.SELECT_FAILED, sw = sw)
            if (data.isEmpty()) { /* some keys return no FCI; acceptable */ }
        }

        /**
         * Block until the key has been taken off the phone, or [timeoutMs] passes (5.3.0). A
         * key counts one NFC tap as one show of user presence, so a flow that needs presence
         * twice has to see the key leave the field and come back; a tag that is merely found
         * again while it sits there has not been powered off. Selecting the applet is the probe:
         * it changes nothing on the key, and it fails once the key is out of range.
         */
        fun awaitRemoval(timeoutMs: Long = 60_000) {
            val deadline = System.nanoTime() + timeoutMs * 1_000_000
            val select = buildApdu(0x00, 0xA4, 0x04, 0x00, fidoAid, le = 256)
            while (System.nanoTime() < deadline) {
                try {
                    if (!isoDep.isConnected) return
                    isoDep.transceive(select)
                } catch (e: IOException) {
                    return
                } catch (e: IllegalStateException) {
                    return
                }
                try {
                    Thread.sleep(150)
                } catch (e: InterruptedException) {
                    Thread.currentThread().interrupt()
                    return
                }
            }
        }

        /**
         * Send a CTAP2 frame (command byte + CBOR) and return the full CTAP response
         * (status byte + CBOR). Handles keepalive and response chaining.
         */
        override fun ctap(frame: ByteArray): ByteArray {
            val msg = buildApdu(0x80, 0x10, 0x00, 0x00, frame, le = 65536)
            // Never resend clientPIN: a lost answer may already have spent a PIN try (5.1.0, L-8).
            val resendable = NfcResendPolicy.mayResendCtap(frame)
            var (data, sw) = transceiveRetry(msg, resendable, isPinCheck = !resendable)
            val acc = ByteArrayOutputStream()
            acc.write(data)
            // Bounds against a hostile or broken authenticator (audit L-11): a key that answers
            // 9100 forever, chains 61xx forever, or streams an endless response must fail with an
            // NfcException rather than hang the app or run it out of memory.
            val keepaliveDeadline = System.nanoTime() + MAX_KEEPALIVE_NANOS
            var chained = 0
            while (true) {
                if (acc.size() > MAX_RESPONSE_BYTES) {
                    throw NfcException("security key response is too large", reason = NfcException.Reason.TOO_LARGE)
                }
                when {
                    sw == 0x9000 -> {
                        val resp = acc.toByteArray()
                        // The ISO layer succeeded; surface a CTAP-level error status (the first
                        // byte of the response) as a CtapError here so callers can act on it,
                        // notably the clientPin / PIN-prompt path in SecurityKeyService.runCommand.
                        // Previously the status byte was returned buried in the payload and only
                        // thrown later by the parsers, which bypassed the PIN flow entirely (an
                        // authenticator asking for a PIN with 0x36 surfaced as a raw error with
                        // no prompt).
                        val status = if (resp.isNotEmpty()) resp[0].toInt() and 0xff else Ctap2.STATUS_OK
                        if (status != Ctap2.STATUS_OK) throw Ctap2.CtapError(status)
                        return resp
                    }
                    sw == 0x9100 -> {
                        // keepalive: poll for the result
                        if (System.nanoTime() - keepaliveDeadline > 0) {
                            throw NfcException("security key did not answer in time", reason = NfcException.Reason.TIMED_OUT)
                        }
                        val poll = buildApdu(0x80, 0x11, 0x00, 0x00, ByteArray(0), le = 65536)
                        val r = transceiveRetry(poll, mayResend = true); data = r.first; sw = r.second
                        acc.reset(); acc.write(data)
                    }
                    sw shr 8 == 0x61 -> {
                        // ISO chaining: GET RESPONSE for the remaining (sw and 0xff) bytes
                        if (++chained > MAX_CHAINED_RESPONSES) {
                            throw NfcException("security key kept chaining its response", reason = NfcException.Reason.CHAINING)
                        }
                        val remaining = sw and 0xff
                        val get = byteArrayOf(0x00, 0xC0.toByte(), 0x00, 0x00, remaining.toByte())
                        // GET RESPONSE moves the card on to the next chunk: not safe to resend.
                        val r = transceiveRetry(get, NfcResendPolicy.mayResend(get)); sw = r.second
                        acc.write(r.first)
                    }
                    else -> throw NfcException("CTAP transport error: SW=%04x".format(sw), reason = NfcException.Reason.TRANSPORT, sw = sw)
                }
            }
        }

        /**
         * One transient retry on a dropped transceive, then give up. Only when [mayResend]: a
         * command that isn't safe to run twice fails at once (5.1.0, L-8), and a clientPIN
         * request asks the user to hold the key again.
         */
        private fun transceiveRetry(apdu: ByteArray, mayResend: Boolean, isPinCheck: Boolean = false): Pair<ByteArray, Int> = try {
            split(isoDep.transceive(apdu))
        } catch (e: IOException) {
            if (isPinCheck) throw NfcException(holdAgainMessage, e, NfcException.Reason.HOLD_AGAIN)
            if (!mayResend) throw NfcException("transceive failed", e)
            if (!isoDep.isConnected) runCatching { isoDep.connect() }
            try {
                split(isoDep.transceive(apdu))
            } catch (e2: IOException) {
                throw NfcException("transceive failed after retry", e2)
            }
        }

        private fun split(response: ByteArray): Pair<ByteArray, Int> {
            if (response.size < 2) throw NfcException("APDU response too short", reason = NfcException.Reason.TRANSPORT)
            val sw = ((response[response.size - 2].toInt() and 0xff) shl 8) or
                (response[response.size - 1].toInt() and 0xff)
            return response.copyOfRange(0, response.size - 2) to sw
        }

        /** Build a short or extended-length APDU as the data size requires. */
        private fun buildApdu(cla: Int, ins: Int, p1: Int, p2: Int, data: ByteArray, le: Int): ByteArray {
            val out = ByteArrayOutputStream()
            out.write(cla); out.write(ins); out.write(p1); out.write(p2)
            val extended = data.size > 255 || le > 256
            if (data.isNotEmpty()) {
                if (extended) {
                    out.write(0x00)
                    out.write((data.size ushr 8) and 0xff)
                    out.write(data.size and 0xff)
                } else {
                    out.write(data.size and 0xff)
                }
                out.write(data)
            }
            if (le > 0) {
                if (extended) {
                    if (data.isEmpty()) out.write(0x00)
                    if (le >= 65536) { out.write(0x00); out.write(0x00) }
                    else { out.write((le ushr 8) and 0xff); out.write(le and 0xff) }
                } else {
                    out.write(if (le >= 256) 0x00 else le and 0xff)
                }
            }
            return out.toByteArray()
        }
    }
}
