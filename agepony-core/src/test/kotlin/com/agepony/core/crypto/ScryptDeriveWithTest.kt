package com.agepony.core.crypto

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * [Scrypt.deriveWith] hands the memory-hard part of scrypt to a mixer (5.4.0). The app's mixer is
 * native; this one is the same algorithm in plain Kotlin, so the PBKDF2 on either side and the
 * contract between the two are checked against BouncyCastle's whole scrypt and RFC 7914.
 */
class ScryptDeriveWithTest {
    @Test
    fun matchesBouncyCastleScrypt() {
        val password = "correct horse battery staple".toByteArray()
        val salt = ByteArray(32) { (it * 7 + 1).toByte() }
        for ((logN, r, p) in listOf(Triple(1, 1, 1), Triple(4, 1, 1), Triple(10, 8, 1), Triple(8, 3, 2), Triple(12, 8, 1))) {
            val expected = Scrypt.derive(password, salt, 1 shl logN, r, p, 104)
            assertArrayEquals(expected, Scrypt.deriveWith(password, salt, logN, r, p, 104, KotlinMixer), "N=2^$logN r=$r p=$p")
        }
    }

    @Test
    fun matchesTheRfc7914Vector() {
        val derived = Scrypt.deriveWith("pleaseletmein".toByteArray(), "SodiumChloride".toByteArray(), 14, 8, 1, 64, KotlinMixer)
        val expected = "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2" +
            "d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887"
        assertEquals(expected, derived.joinToString("") { "%02x".format(it) })
    }

    /** RFC 7914 ROMix, straightforwardly. */
    private object KotlinMixer : Scrypt.Mixer {
        override fun mix(block: ByteArray, logN: Int, r: Int, p: Int) {
            val words = 32 * r
            val n = 1 shl logN
            val buffer = ByteBuffer.wrap(block).order(ByteOrder.LITTLE_ENDIAN)
            for (i in 0 until p) {
                var x = IntArray(words) { buffer.getInt((i * words + it) * 4) }
                val v = Array(n) { IntArray(0) }
                for (k in 0 until n) {
                    v[k] = x
                    x = blockMix(x, r)
                }
                for (k in 0 until n) {
                    val j = x[(2 * r - 1) * 16] and (n - 1)
                    x = blockMix(IntArray(words) { x[it] xor v[j][it] }, r)
                }
                for (k in 0 until words) buffer.putInt((i * words + k) * 4, x[k])
            }
        }

        private fun blockMix(input: IntArray, r: Int): IntArray {
            val out = IntArray(input.size)
            var x = input.copyOfRange((2 * r - 1) * 16, 2 * r * 16)
            for (i in 0 until 2 * r) {
                x = salsa208(IntArray(16) { x[it] xor input[i * 16 + it] })
                x.copyInto(out, ((i / 2) + (i and 1) * r) * 16)
            }
            return out
        }

        private fun salsa208(b: IntArray): IntArray {
            val x = b.copyOf()
            fun qr(a: Int, bb: Int, c: Int, d: Int) {
                x[bb] = x[bb] xor Integer.rotateLeft(x[a] + x[d], 7)
                x[c] = x[c] xor Integer.rotateLeft(x[bb] + x[a], 9)
                x[d] = x[d] xor Integer.rotateLeft(x[c] + x[bb], 13)
                x[a] = x[a] xor Integer.rotateLeft(x[d] + x[c], 18)
            }
            repeat(4) {
                qr(0, 4, 8, 12); qr(5, 9, 13, 1); qr(10, 14, 2, 6); qr(15, 3, 7, 11)
                qr(0, 1, 2, 3); qr(5, 6, 7, 4); qr(10, 11, 8, 9); qr(15, 12, 13, 14)
            }
            return IntArray(16) { b[it] + x[it] }
        }
    }
}
