package com.agepony.app.security

import android.os.Looper
import androidx.fragment.app.FragmentActivity
import com.agepony.app.security.piv.YubiKeyBroker
import com.agepony.core.piv.Piv
import com.agepony.core.recipients.Fido2Hmac
import com.agepony.core.recipients.Fido2HmacKey
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.runBlocking
import java.lang.ref.WeakReference
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * A FIDO2 security key as an age decryption key (5.3.0, age-plugin-fido2-hmac): asks the key
 * for the hmac-secret output of a credential and salt, over NFC or USB-C.
 *
 * Decrypts run on worker threads deep inside the age code, so [secret] blocks its thread while
 * the UI (SecurityKeyPromptHost) asks for the PIN, when the identity was made to need one, and
 * then for the key. The PIN comes first because over NFC the PIN handshake and the request it
 * authorizes have to share one tap. A wrong PIN asks again. The PIN lives only for that tap.
 *
 * Same shape as [YubiKeyBroker], and a cancelled prompt throws the same
 * [YubiKeyBroker.YubiKeyCancelled], which every screen already treats as "say nothing".
 */
object Fido2HmacBroker {
    sealed class Prompt {
        /** [wrongPin] is true when the PIN is being asked again. */
        data class Pin(val wrongPin: Boolean) : Prompt()
        data object Tap : Prompt()
    }

    private val _prompt = MutableStateFlow<Prompt?>(null)
    val prompt: StateFlow<Prompt?> = _prompt.asStateFlow()

    @Volatile private var current: WeakReference<FragmentActivity>? = null
    @Volatile private var pinReply: ((String?) -> Unit)? = null
    @Volatile private var cancelTap: (() -> Unit)? = null

    fun attach(activity: FragmentActivity) { current = WeakReference(activity) }
    fun detach(activity: FragmentActivity) { if (current?.get() === activity) current = null }

    // ---- called from the prompt UI ----

    fun submitPin(pin: String) { pinReply?.invoke(pin) }

    fun cancel() {
        pinReply?.invoke(null)
        cancelTap?.invoke()
    }

    // ---- operations (worker thread only) ----

    /** The key as the age code sees it: one call, one tap. */
    val key: Fido2HmacKey = Fido2HmacKey { challenge -> secret(challenge) }

    /**
     * The 32-byte hmac-secret output for [challenge]. This is the long-term age key: the caller
     * wipes it as soon as it has what it needs.
     */
    fun secret(challenge: Fido2Hmac.Challenge): ByteArray {
        check(Looper.myLooper() != Looper.getMainLooper()) { "security key I/O must run off the main thread" }
        val activity = current?.get()
            ?: throw Piv.PivException("no foreground activity", reason = Piv.PivException.Reason.APP_NOT_OPEN)
        var wrongPin = false
        while (true) {
            val pin = if (challenge.requirePin) askPin(wrongPin) else null
            try {
                return tap(activity, challenge, pin)
            } catch (e: SecurityKeyService.WrongPinException) {
                // Only a PIN that was sent can be wrong, so this never loops without a prompt.
                if (pin == null) throw e
                wrongPin = true
            }
        }
    }

    private fun tap(activity: FragmentActivity, challenge: Fido2Hmac.Challenge, pin: String?): ByteArray {
        val work = CoroutineScope(Dispatchers.IO).async { SecurityKeyService(activity).hmacSecret(challenge, pin) }
        cancelTap = { work.cancel() }
        _prompt.value = Prompt.Tap
        try {
            return runBlocking { work.await() }
        } catch (e: CancellationException) {
            throw YubiKeyBroker.YubiKeyCancelled()
        } finally {
            cancelTap = null
            _prompt.value = null
            work.cancel()
        }
    }

    private fun askPin(wrongPin: Boolean): String {
        val latch = CountDownLatch(1)
        var answer: String? = null
        pinReply = { answer = it; pinReply = null; latch.countDown() }
        _prompt.value = Prompt.Pin(wrongPin)
        try {
            if (!latch.await(5, TimeUnit.MINUTES)) throw YubiKeyBroker.YubiKeyCancelled()
        } finally {
            pinReply = null
            _prompt.value = null
        }
        return answer ?: throw YubiKeyBroker.YubiKeyCancelled()
    }
}
