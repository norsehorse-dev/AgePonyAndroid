package com.agepony.core.recipients

import com.agepony.core.Age
import com.agepony.core.Stanza
import com.agepony.core.crypto.P256KeyAgreement
import com.agepony.core.crypto.P256SoftwareKey
import com.agepony.core.interop.AgeCli
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import java.security.SecureRandom

/**
 * A tag recipient that writes the given stanza version, whatever [TagRecipient.wrap] writes by
 * default, so whole files with either version can be made in tests.
 */
internal class VersionedTagRecipient(
    private val inner: TagRecipient,
    private val version: TagStanzaVersion,
) : LabeledAgeRecipient {
    override fun labels(): Set<String> = inner.labels()
    override fun wrap(fileKey: ByteArray): Stanza = inner.wrap(fileKey, null, version)
}

/**
 * The v2 tag stanzas (`p256tagv2`, `mlkem768p256tagv2`) that age 1.4 writes for age1tag1 and
 * age1tagpq1 recipients, read alongside the legacy ones under the same key. AgePonyAndroid #19.
 */
class TagStanzaV2Test {

    private val kat = TagRecipientTest()
    private val fileKey = ByteArray(16).also { SecureRandom().nextBytes(it) }

    private fun identities() = listOf(kat.tagtestClassicIdentity(), kat.tagtestHybridIdentity())

    private fun other(version: TagStanzaVersion) =
        if (version == TagStanzaVersion.V1) TagStanzaVersion.V2 else TagStanzaVersion.V1

    private fun stanza(v: TagStanzaV2Vectors.Vector) =
        Stanza(v.stanzaType, listOf(v.tag, v.enc), Stanza.base64Decode(v.body))

    private fun headerTypes(ciphertext: ByteArray): List<String> =
        Age.parseHeaderStream(ciphertext.inputStream()).stanzas.map { it.type }

    // Spec and reference vectors

    @Test
    fun specExamplesTagMatchesAndLegacyTagDiffers() {
        for (v in TagStanzaV2Vectors.all) {
            val r = TagRecipient(v.recipient)
            val enc = Stanza.base64Decode(v.enc)
            assertEquals(v.stanzaType, r.stanzaType(TagStanzaVersion.V2))
            assertEquals(v.legacyStanzaType, r.stanzaType(TagStanzaVersion.V1))
            assertEquals(TagStanzaVersion.V2, r.versionOf(v.stanzaType))
            assertEquals(TagStanzaVersion.V1, r.versionOf(v.legacyStanzaType))
            assertEquals(v.tag, Stanza.base64NoPad(r.tag(enc, TagStanzaVersion.V2)), v.stanzaType)
            assertFalse(r.tag(enc, TagStanzaVersion.V1).contentEquals(r.tag(enc, TagStanzaVersion.V2)), v.stanzaType)
            assertArrayEquals(r.tag(enc, TagStanzaVersion.V1), r.tag(enc), "tag(enc) stays the legacy tag")
        }
        assertEquals(33, TagRecipient(TagStanzaV2Vectors.classic.recipient).publicKey.size)
        assertEquals(1249, TagRecipient(TagStanzaV2Vectors.hybrid.recipient).publicKey.size)
    }

    @Test
    fun specExampleIsRecognisedFromPublicDataAlone() {
        val v = TagStanzaV2Vectors.classic
        val s = stanza(v)
        assertEquals(32, s.body.size)
        // The public key is all that is known for this recipient: the key agreement must not run.
        val mine = TagIdentity.classic(TagRecipient(v.recipient).publicKey, P256KeyAgreement { error("no private key") })
        assertTrue(mine.matches(s))

        // The same tag under the legacy name is not this recipient's legacy tag.
        assertFalse(mine.matches(Stanza(v.legacyStanzaType, s.args, s.body)))

        // Other keys don't claim either example, and the two families stay apart.
        for (example in TagStanzaV2Vectors.all) {
            for (id in identities()) {
                assertFalse(id.matches(stanza(example)), example.stanzaType)
                assertNull(id.unwrap(stanza(example)), example.stanzaType)
            }
        }
        assertFalse(mine.matches(stanza(TagStanzaV2Vectors.hybrid)))
        assertNull(mine.recipient.versionOf("mlkem768p256tagv2"))
        assertNull(mine.recipient.versionOf("piv-p256"))
    }

    // Both versions under one key

    @Test
    fun bothVersionsWrapAndUnwrapUnderOneKey() {
        val expected = listOf(
            Triple("p256tag", "p256tagv2", 65),
            Triple("mlkem768p256tag", "mlkem768p256tagv2", 1153),
        )
        for ((id, names) in identities().zip(expected)) {
            val (v1Name, v2Name, encSize) = names
            val v1 = id.recipient.wrap(fileKey, null, TagStanzaVersion.V1)
            val v2 = id.recipient.wrap(fileKey, null, TagStanzaVersion.V2)
            assertEquals(v1Name, v1.type)
            assertEquals(v2Name, v2.type)
            for (s in listOf(v1, v2)) {
                assertEquals(2, s.args.size, s.type)
                assertEquals(4, Stanza.base64Decode(s.args[0]).size, s.type)
                assertEquals(encSize, Stanza.base64Decode(s.args[1]).size, s.type)
                assertEquals(32, s.body.size, s.type)
                assertTrue(id.matches(s), s.type)
                assertArrayEquals(fileKey, id.unwrap(s), s.type)
            }
        }
    }

    @Test
    fun tagIsSpecificToTheStanzaVersion() {
        for (id in identities()) {
            for (version in TagStanzaVersion.entries) {
                val s = id.recipient.wrap(fileKey, null, version)
                val enc = Stanza.base64Decode(s.args[1])
                val swapped = Stanza(s.type, listOf(Stanza.base64NoPad(id.recipient.tag(enc, other(version))), s.args[1]), s.body)
                assertFalse(id.matches(swapped), s.type)
                assertNull(id.unwrap(swapped), s.type)
            }
        }
    }

    @Test
    fun hpkeInfoFollowsTheStanzaName() {
        // A stanza moved to the other version's name, with a correct tag for that name, is
        // recognised but doesn't open: the HPKE info is the stanza name too.
        for (id in identities()) {
            for (version in TagStanzaVersion.entries) {
                val s = id.recipient.wrap(fileKey, null, version)
                val enc = Stanza.base64Decode(s.args[1])
                val moved = Stanza(
                    id.recipient.stanzaType(other(version)),
                    listOf(Stanza.base64NoPad(id.recipient.tag(enc, other(version))), s.args[1]),
                    s.body,
                )
                assertTrue(id.matches(moved), s.type)
                assertNull(id.unwrap(moved), s.type)
            }
        }
    }

    @Test
    fun v2StanzaForAnotherKeyNeverTouchesItsKey() {
        val mine = kat.tagtestClassicIdentity()
        var calls = 0
        val otherKey = P256SoftwareKey.generate()
        val theirs = TagIdentity.classic(otherKey.publicUncompressed, P256KeyAgreement { calls++; otherKey.sharedX(it) })
        val s = mine.recipient.wrap(fileKey, null, TagStanzaVersion.V2)
        assertFalse(theirs.matches(s))
        assertNull(theirs.unwrap(s))
        assertEquals(0, calls, "a v2 stanza for another key must be rejected on the tag, before ECDH")
    }

    @Test
    fun malformedV2StanzasAreNotClaimed() {
        val id = kat.tagtestClassicIdentity()
        val s = id.recipient.wrap(fileKey, null, TagStanzaVersion.V2)
        val enc = Stanza.base64Decode(s.args[1])
        val shortEnc = Stanza.base64NoPad(enc.copyOf(enc.size - 1))
        val malformed = listOf(
            Stanza(s.type, listOf(s.args[0]), s.body),
            Stanza(s.type, s.args + "extra", s.body),
            Stanza(s.type, s.args, s.body.copyOf(31)),
            Stanza(s.type, s.args, s.body + 0.toByte()),
            Stanza(s.type, listOf(s.args[0], shortEnc), s.body),
            Stanza(s.type, listOf("idJm", s.args[1]), s.body),
        )
        for ((i, bad) in malformed.withIndex()) {
            assertFalse(id.matches(bad), "case $i")
            assertNull(id.unwrap(bad), "case $i")
        }
    }

    // Whole files

    @Test
    fun v2FullFileRoundTripClassicAndHybrid() {
        val pt = "written by age 1.4".toByteArray()
        for (id in identities()) {
            val ct = Age.encrypt(pt, listOf(VersionedTagRecipient(id.recipient, TagStanzaVersion.V2)))
            assertEquals(listOf(id.recipient.stanzaType(TagStanzaVersion.V2)), headerTypes(ct))
            assertArrayEquals(pt, Age.decrypt(ct, listOf(id)))
            assertTrue(Age.canDecryptStream(ct.inputStream(), listOf(id)))
        }
    }

    @Test
    fun fileWithBothVersionsOpensWithTheOneKey() {
        val pt = "old and new readers".toByteArray()
        val id = kat.tagtestClassicIdentity()
        val ct = Age.encrypt(
            pt,
            listOf(
                VersionedTagRecipient(id.recipient, TagStanzaVersion.V1),
                VersionedTagRecipient(id.recipient, TagStanzaVersion.V2),
            ),
        )
        assertEquals(listOf("p256tag", "p256tagv2"), headerTypes(ct))
        assertArrayEquals(pt, Age.decrypt(ct, listOf(id)))
    }

    @Test
    fun hybridV2StillRefusesMixingWithClassicRecipients() {
        val h = VersionedTagRecipient(kat.tagtestHybridIdentity().recipient, TagStanzaVersion.V2)
        val x = X25519Recipient(X25519Identity.generate().publicKey)
        org.junit.jupiter.api.assertThrows<Exception> { Age.encrypt("x".toByteArray(), listOf(h, x)) }
    }

    @Test
    fun wrapStillWritesTheVersionInWriteVersion() {
        for (id in identities()) {
            val r = id.recipient
            assertEquals(r.stanzaType(TagRecipient.WRITE_VERSION), r.wrap(fileKey).type)
            assertEquals(r.stanzaType(TagRecipient.WRITE_VERSION), r.stanzaType)
        }
    }

    // The reference implementation. Point AGE_BIN at an age 1.4 binary to run this.

    @Test
    fun age14WritesV2StanzasAndAgePonyOpensThem() {
        val age = AgeCli.find(); assumeTrue(age != null && age.atLeast(1, 4), "needs age >= 1.4.0")
        val pt = "from age 1.4".toByteArray()
        for (id in identities()) {
            val ct = age!!.encrypt(pt, id.recipient.toBech32())
            assertEquals(listOf(id.recipient.stanzaType(TagStanzaVersion.V2)), headerTypes(ct))
            assertArrayEquals(pt, Age.decrypt(ct, listOf(id)), id.recipient.stanzaType(TagStanzaVersion.V2))
        }
    }
}
