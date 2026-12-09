package com.agepony.app.vault

import com.agepony.core.portability.BackupFile
import com.agepony.core.portability.KeyTransfer
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put
import java.time.LocalDate

//
// 5.3.0 item 7 (#21): one backup file for everything. The wire format lives in agepony-core
// (BackupFile); this file decides what AgePony puts in it and how what comes back is merged
// into the vault. The two JSON entries below are the same on Android and iOS.
//
//   notes.json      {"notes":[{"id","title","bodyCiphertextB64","createdAt","updatedAt"}]}
//                   Times are milliseconds since 1970. Each body is still the age file the note
//                   was saved as, under its own passphrase.
//   settings.json   one object, every field optional; a reader applies the ones it has a
//                   setting for and ignores the rest:
//                     language                BCP-47 tag; left out when following the system
//                     theme                   iOS
//                     clipboardClearSeconds   iOS
//                     autoLockSeconds
//                     encryptToSelf
//                     armor
//                     hideFileName
//                     passphraseMode
//                     scryptWorkFactor        applied only on the platform that wrote it
//                     proxy                   {"type","host","port"}: no user name or password
//                     alsoEncryptTo           [{"type","publicKeyB64"}]: saved recipients by key,
//                                             since ids are made new on restore
//
// Never in the file: the app password, the duress password, lock mode, biometric settings,
// screenshots, erase after failed attempts, proxy credentials, or anything in Recently deleted.
//

/** A saved recipient named by its key: record ids don't survive a restore. */
data class BackupKeyRef(val type: String, val publicKeyB64: String)

data class BackupProxy(val type: String, val host: String, val port: Int)

/** settings.json. Null means the backup doesn't say, and the setting is left alone. */
data class BackupSettings(
    val language: String? = null,
    val autoLockSeconds: Int? = null,
    val encryptToSelf: Boolean? = null,
    val armor: Boolean? = null,
    val hideFileName: Boolean? = null,
    val passphraseMode: Boolean? = null,
    val scryptWorkFactor: Int? = null,
    val proxy: BackupProxy? = null,
    val alsoEncryptTo: List<BackupKeyRef>? = null,
) {
    /** Nothing this app has a setting for. */
    val isEmpty: Boolean get() = this == BackupSettings()
}

object FullBackup {
    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }

    @Serializable
    private data class NotesFile(val notes: List<StoredNote> = emptyList())

    /** `AgePony-backup-2026-12-08.age` */
    fun fileName(date: LocalDate = LocalDate.now()): String = "AgePony-backup-$date.age"

    /** Identities that stay behind: bound to this device's secure hardware. */
    fun notIncluded(identities: List<StoredIdentity>): List<StoredIdentity> =
        identities.filterNot(KeyPortability::isTransferable)

    // ---- Writing ----

    fun contents(
        identities: List<StoredIdentity>,
        recipients: List<StoredRecipient>,
        signers: List<StoredSigner>,
        notes: List<StoredNote>,
        settings: BackupSettings,
    ): BackupFile.Contents = BackupFile.Contents(
        keys = KeyPortability.buildBundle(identities, recipients, signers),
        notesJson = json.encodeToString(NotesFile.serializer(), NotesFile(notes)),
        settingsJson = settingsJson(settings),
    )

    /** The vault's settings that are safe to carry. [language] is the chosen tag, null for the system's. */
    fun settingsOf(vault: Vault, language: String?): BackupSettings {
        val chosen = vault.alsoEncryptToIds.toSet()
        return BackupSettings(
            language = language,
            autoLockSeconds = vault.autoLockGraceSeconds,
            encryptToSelf = vault.encryptToSelfDefault,
            armor = vault.armorDefault,
            hideFileName = vault.hideFileNameDefault,
            passphraseMode = vault.passphraseModeDefault,
            scryptWorkFactor = vault.scryptWorkFactor,
            proxy = BackupProxy(vault.proxyType.key, vault.proxyHost, vault.proxyPort),
            alsoEncryptTo = vault.recipients.filter { it.id in chosen }.map(::keyRef),
        )
    }

    fun contentsOf(vault: Vault, language: String?): BackupFile.Contents =
        contents(vault.identities, vault.recipients, vault.signers, vault.notes, settingsOf(vault, language))

    /** The backup file: a binary age file under [passphrase]. */
    fun seal(contents: BackupFile.Contents, passphrase: String, workFactor: Int): ByteArray =
        FileEncryptor.encrypt(BackupFile.pack(contents), emptyList(), passphrase, armor = false, workFactor = workFactor)

    internal fun settingsJson(s: BackupSettings): String = buildJsonObject {
        s.language?.let { put("language", it) }
        s.autoLockSeconds?.let { put("autoLockSeconds", it) }
        s.encryptToSelf?.let { put("encryptToSelf", it) }
        s.armor?.let { put("armor", it) }
        s.hideFileName?.let { put("hideFileName", it) }
        s.passphraseMode?.let { put("passphraseMode", it) }
        s.scryptWorkFactor?.let { put("scryptWorkFactor", it) }
        s.proxy?.let { p ->
            put("proxy", buildJsonObject { put("type", p.type); put("host", p.host); put("port", p.port) })
        }
        s.alsoEncryptTo?.let { refs ->
            put("alsoEncryptTo", buildJsonArray {
                refs.forEach { add(buildJsonObject { put("type", it.type); put("publicKeyB64", it.publicKeyB64) }) }
            })
        }
    }.toString()

    // ---- Reading ----

    /** What a backup holds, before anything is written. */
    class Incoming(
        val keys: KeyPortability.Incoming,
        val notes: List<StoredNote>,
        val settings: BackupSettings,
        /** Written by a later version of the format: read as far as this version understands. */
        val newerFormat: Boolean,
    )

    /**
     * Decrypt a backup file (binary or armored). Throws [WrongPassphraseException] for a wrong
     * passphrase or a file that isn't under a passphrase, and [BackupFile.BackupException] for a
     * file that opens but isn't a backup. A work factor this device can't hold is refused before
     * the passphrase is tried, as for any passphrase file.
     */
    fun open(raw: ByteArray, passphrase: String): BackupFile.Contents =
        BackupFile.unpack(FileEncryptor.decryptWithPassphrase(FileEncryptor.toBinary(raw), passphrase))

    /**
     * Read what [contents] holds. Each record is decoded on its own, so one this version doesn't
     * understand is skipped and the rest still restore. Keys are checked as a transfer's are.
     */
    fun read(contents: BackupFile.Contents, names: DefaultKeyNames): Incoming {
        val settings = readSettings(contents.settingsJson)
        return Incoming(
            keys = KeyPortability.readBundle(contents.keys, names),
            notes = readNotes(contents.notesJson),
            // The work factor is tuned per platform (iOS runs a lower default), so it is only
            // restored from a backup this platform made.
            settings = if (writer(contents.keys.metadataJson) == APP_NAME) settings else settings.copy(scryptWorkFactor = null),
            newerFormat = contents.newerFormat,
        )
    }

    /** What `agepony.json` says wrote it. */
    private val APP_NAME = TransferMetadata().app

    /** The `app` field of agepony.json: which AgePony wrote the backup. */
    internal fun writer(metadataJson: String): String? = runCatching {
        (json.parseToJsonElement(metadataJson).jsonObject["app"] as? JsonPrimitive)?.takeIf { it.isString }?.content
    }.getOrNull()

    internal fun readNotes(notesJson: String): List<StoredNote> {
        val root = runCatching { json.parseToJsonElement(notesJson).jsonObject }.getOrNull() ?: return emptyList()
        val seen = HashSet<String>()
        return (root["notes"] as? JsonArray).orEmpty()
            .mapNotNull { runCatching { json.decodeFromJsonElement(StoredNote.serializer(), it) }.getOrNull() }
            // A note is an age file under its own passphrase: one that isn't can never be opened.
            .filter { it.id.isNotBlank() && looksLikeAgeFile(it.bodyCiphertextB64) }
            .filter { seen.add(it.id.lowercase()) }
    }

    private fun looksLikeAgeFile(bodyB64: String): Boolean = runCatching {
        val head = String(b64d(bodyB64).take(64).toByteArray(), Charsets.ISO_8859_1).trimStart()
        head.startsWith("age-encryption.org/v1") || head.startsWith("-----BEGIN AGE ENCRYPTED FILE-----")
    }.getOrDefault(false)

    internal fun readSettings(settingsJson: String): BackupSettings {
        val root = runCatching { json.parseToJsonElement(settingsJson).jsonObject }.getOrNull() ?: return BackupSettings()
        fun text(o: JsonObject, key: String): String? = (o[key] as? JsonPrimitive)?.takeIf { it.isString }?.content
        fun int(o: JsonObject, key: String): Int? = (o[key] as? JsonPrimitive)?.takeIf { !it.isString }?.intOrNull
        fun flag(o: JsonObject, key: String): Boolean? = (o[key] as? JsonPrimitive)?.takeIf { !it.isString }?.booleanOrNull
        val proxy = (root["proxy"] as? JsonObject)?.let { p ->
            val type = text(p, "type") ?: return@let null
            BackupProxy(type, text(p, "host").orEmpty(), int(p, "port") ?: 0)
        }
        val refs = (root["alsoEncryptTo"] as? JsonArray)?.mapNotNull { e: JsonElement ->
            val o = e as? JsonObject ?: return@mapNotNull null
            val type = text(o, "type") ?: return@mapNotNull null
            val key = text(o, "publicKeyB64") ?: return@mapNotNull null
            BackupKeyRef(type, key)
        }
        return BackupSettings(
            language = text(root, "language"),
            autoLockSeconds = int(root, "autoLockSeconds"),
            encryptToSelf = flag(root, "encryptToSelf"),
            armor = flag(root, "armor"),
            hideFileName = flag(root, "hideFileName"),
            passphraseMode = flag(root, "passphraseMode"),
            scryptWorkFactor = int(root, "scryptWorkFactor"),
            proxy = proxy,
            alsoEncryptTo = refs,
        )
    }

    // ---- Merging ----

    /** [incoming] notes the vault doesn't hold yet. Same id means same note: it is skipped. */
    internal fun newNotes(existing: List<StoredNote>, incoming: List<StoredNote>): List<StoredNote> {
        val held = existing.mapTo(HashSet()) { it.id.lowercase() }
        return incoming.filter { held.add(it.id.lowercase()) }
    }

    /**
     * The Also encrypt to list after a restore: what was chosen already, then each saved
     * recipient the backup names by key, once each.
     */
    internal fun mergedAlsoEncryptTo(current: List<String>, recipients: List<StoredRecipient>, refs: List<BackupKeyRef>): List<String> {
        val wanted = refs.toSet()
        val added = recipients.filter { keyRef(it) in wanted }.map { it.id }
        return (current + added).distinct()
    }

    internal fun keyRef(r: StoredRecipient): BackupKeyRef =
        BackupKeyRef(json.encodeToJsonElement(StoredRecipientType.serializer(), r.type).let { (it as JsonPrimitive).content }, r.publicKeyB64)

    class Summary(
        val identitiesAdded: Int,
        val recipientsAdded: Int,
        val signersAdded: Int,
        val notesAdded: Int,
        val skipped: Int,
        val settingsApplied: Boolean,
        /** The language the backup asks for, for the caller to apply; null to leave it alone. */
        val language: String?,
    )

    /**
     * Merge [incoming] into [vault]. Nothing already in the vault is replaced: keys, recipients
     * and signers are skipped by key, as in a transfer, and notes by id. A restored key never
     * becomes the encrypt-to-self key on its own. Settings are the one thing that is overwritten,
     * and only when [applySettings] is on.
     */
    fun restore(vault: Vault, incoming: Incoming, applySettings: Boolean): Summary {
        val keys = KeyPortability.import(vault, incoming.keys, activate = false)
        val notes = newNotes(vault.notes, incoming.notes)
        notes.forEach(vault::addNote)
        val settings = incoming.settings
        val apply = applySettings && !settings.isEmpty
        if (apply) {
            settings.autoLockSeconds?.let { vault.autoLockGraceSeconds = it.coerceIn(0, MAX_AUTO_LOCK_SECONDS) }
            settings.encryptToSelf?.let { vault.encryptToSelfDefault = it }
            settings.armor?.let { vault.armorDefault = it }
            settings.hideFileName?.let { vault.hideFileNameDefault = it }
            settings.passphraseMode?.let { vault.passphraseModeDefault = it }
            settings.scryptWorkFactor?.let { vault.scryptWorkFactor = it }
            settings.proxy?.let { p ->
                // The user name and password don't travel, so a proxy that needs them is set up
                // again by hand; the choice, host and port come back.
                val type = ProxyType.fromKey(p.type)
                vault.proxyType = type
                vault.proxyHost = if (type == ProxyType.NONE) "" else p.host.take(MAX_PROXY_HOST)
                vault.proxyPort = if (type == ProxyType.NONE) 0 else p.port.coerceIn(0, 65535)
            }
            settings.alsoEncryptTo?.let { refs ->
                vault.alsoEncryptToIds = mergedAlsoEncryptTo(vault.alsoEncryptToIds, vault.recipients, refs)
            }
        }
        return Summary(
            identitiesAdded = keys.identitiesAdded,
            recipientsAdded = keys.recipientsAdded,
            signersAdded = keys.signersAdded,
            notesAdded = notes.size,
            skipped = keys.skipped + (incoming.notes.size - notes.size),
            settingsApplied = apply,
            language = if (apply) settings.language else null,
        )
    }

    private const val MAX_AUTO_LOCK_SECONDS = 24 * 60 * 60
    private const val MAX_PROXY_HOST = 253
}
