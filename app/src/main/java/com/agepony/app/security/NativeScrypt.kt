package com.agepony.app.security

import android.app.ActivityManager
import android.content.Context
import com.agepony.core.crypto.Scrypt
import com.agepony.core.signing.Minisign

/**
 * scrypt with its memory-hard part in native memory (5.4.0), for opening a secret key that
 * minisign wrote with a password. minisign locks keys with N = 2^20, r = 8: one 1 GiB block,
 * which can't be had on the Java heap. The block is mapped outside it by `libagepony_scrypt`,
 * wiped and unmapped when done. The password itself stays in Kotlin ([Scrypt.deriveWith]).
 *
 * Android doesn't fail a large mapping politely: it lets the app touch the pages and may then
 * kill it. So the phone's memory is checked first and the key refused, with a message that says
 * what to do, when the phone is too small for it or already under pressure ([fits]).
 */
object NativeScrypt {
    /** The phone doesn't have the memory this derivation needs right now. */
    class NotEnoughMemoryException(val needed: Long, val available: Long) :
        Exception("scrypt needs $needed bytes, $available available")

    private const val RC_OK = 0
    private const val RC_NO_MEMORY = 1


    private val loaded: Boolean by lazy {
        try {
            System.loadLibrary("agepony_scrypt")
            true
        } catch (e: UnsatisfiedLinkError) {
            false
        }
    }

    @JvmStatic
    private external fun romix(block: ByteArray, logN: Int, r: Int, p: Int): Int

    private fun memoryInfo(context: Context): ActivityManager.MemoryInfo {
        val manager = context.getSystemService(Context.ACTIVITY_SERVICE) as ActivityManager
        return ActivityManager.MemoryInfo().also { manager.getMemoryInfo(it) }
    }

    /** Memory the phone says is free for apps right now. */
    fun availableBytes(context: Context): Long = memoryInfo(context).availMem

    /**
     * Whether a derivation needing [needed] bytes should be tried on a phone with [total] bytes
     * of memory, [available] of them free. Pure, for tests.
     *
     * "Free" on Android leaves out what the system can take back from apps in the background,
     * so asking for the whole block to be free refused a 4 GB phone that can do it (the first
     * RC2 device pass: 1024 MB needed, 895 MB free). The rule is two-part instead: the block
     * may be at most two fifths of the phone's memory, and at least half of it has to be free
     * already, so a phone that is already struggling is left alone.
     */
    fun fits(needed: Long, available: Long, total: Long): Boolean =
        needed <= total / 5 * 2 && needed / 2 <= available

    /**
     * The KDF to hand to [Minisign.SecretKeyFile.open] and [Minisign.writeSecretKey]. Throws
     * [NotEnoughMemoryException] before deriving when the phone is short, and when the mapping
     * itself is refused.
     */
    fun kdf(context: Context): Minisign.PasswordKdf {
        val app = context.applicationContext
        return Minisign.PasswordKdf { password, salt, logN, r, p, length ->
            val needed = 128L * r * (1L shl logN)
            val memory = memoryInfo(app)
            val available = memory.availMem
            if (!fits(needed, available, memory.totalMem)) throw NotEnoughMemoryException(needed, available)
            if (!loaded) {
                // No native library in this build (a unit test, an unusual ABI): the heap
                // version is right for small settings and fails cleanly for large ones.
                return@PasswordKdf heapDerive(password, salt, logN, r, p, length, needed, available)
            }
            Scrypt.deriveWith(password, salt, logN, r, p, length) { block, n, rr, pp ->
                when (romix(block, n, rr, pp)) {
                    RC_OK -> Unit
                    RC_NO_MEMORY -> throw NotEnoughMemoryException(needed, availableBytes(app))
                    else -> throw IllegalStateException("scrypt parameters refused")
                }
            }
        }
    }

    private fun heapDerive(
        password: ByteArray, salt: ByteArray, logN: Int, r: Int, p: Int, length: Int, needed: Long, available: Long,
    ): ByteArray = try {
        Scrypt.derive(password, salt, 1 shl logN, r, p, length)
    } catch (e: OutOfMemoryError) {
        throw NotEnoughMemoryException(needed, available)
    }
}
