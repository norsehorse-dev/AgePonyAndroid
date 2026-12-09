# AgePony Android 5.3.0 plan (Rev 1)

5.3.0 is the folder release: pick a folder on the Encrypt screen and get one `.tar.age` with the
subfolder layout kept, and unpack it back to a folder on decrypt. It is the same release as iOS
5.3.0, with the same nine items in the same six RCs. versionName 5.3.0, versionCode 22. Line
numbers are at `2df18bf` (`v5.2.1`).

One RC at a time, and one platform at a time inside an RC. RC1 is built here first, then on iOS. The next RC starts when the current
one is built and device-tested on both platforms.

Keep reporter correspondence out of this plan. Credit is by issue number.

## Status

| Item | Source | RC | State |
| --- | --- | --- | --- |
| 1. Encrypt a whole folder | User request, 2026-12-04 | RC1 | Done, green Dec 7 (`3061e6a`) |
| 2. Long paths in the tar writer and reader | Needed by 1 | RC1 | Done, green Dec 7 (`3061e6a`) |
| 3. Unpack to a folder on decrypt | Needed by 1 | RC2 | Done, green Dec 8 (`37ebca3`) |
| 4. Decrypt with a hybrid YubiKey key (age-plugin-yubikey 0.6.0) | #10 | RC3 | Done, green Dec 8 |
| 5. Import a passphrase-encrypted identity file | #18 | RC3 | Done, green Dec 8 |
| 6. FIDO2 hmac-secret identities (age-plugin-fido2-hmac) | #10 | RC4 | Done, green Dec 8 |
| 7. Full backup file (keys, recipients, signers, notes, settings) | #21 | RC5 | Done, green Dec 8 |
| 8. Ukrainian | Decided Dec 6 | RC6 | Done, green Dec 8 |
| 9. Right-to-left layout, with Persian and Arabic | Decided Dec 6 | RC6 | Done, green Dec 8 |
| 10. Settings in six category pages, like PGPony | Decided Dec 8 | RC7 | Done, green Dec 8 |
| 11. More from NorseHorse: TapPony, HashPony and StegPony | Decided Dec 8 | RC7 | Done, green Dec 8 |

RC1 is the encrypt side and can be checked against `age -d | tar -x` on a computer before the app
unpacks folders itself. RC2 is unpacking. RC3 and RC4 are the key items and do not depend on the
folder work. RC5 is the backup file and reuses the passphrase file import from item 5. RC6 is
languages and comes last, so every string from RC1 to RC5 exists before it is translated.

## Shared with iOS: the tar rules

Both apps keep their own tar code (`agepony-core/.../archive/TarArchive.kt` here,
`AgePonyCore/Archive/TarArchive.swift` on iOS). From 5.3.0 they follow the same rules, and each
app reads prefix paths and PAX path records no later than the first release of the other that
writes them. Both land in 5.3.0 RC1.

**Write.**

- A path of 100 bytes or less (UTF-8) goes in the `name` field alone. Archives that only hold
  short names come out byte for byte as they do in 5.2.x.
- A longer path is split at a `/` into `prefix` (155 bytes at most) and `name` (100 at most).
  When more than one split fits, the last one that fits is used, so the prefix is as long as it
  can be.
- A path that cannot be split that way gets a PAX extended header ahead of its entry: typeflag
  `x`, one record `path=<full path>`, and the entry's own header carries the path cut to fit.
- A directory is its own entry: typeflag `5`, the path ending in `/`, size 0, mode 0755. Files
  stay mode 0644. uid, gid and mtime stay 0, and the archive stays compact (two zero blocks, no
  record padding).
- Entries are written folder by folder: a directory, then what is inside it, with the names in
  each folder sorted by their UTF-8 bytes.
- The pax header block is named `PaxHeader`. The entry header that follows it carries the last
  path component, cut to 100 bytes on a character boundary (99 and a `/` for a directory).
- GNU long-name entries are never written.

**Read, for folder archives and the multi-file bundle.**

- Regular files (typeflag `0` or NUL) and directories (`5`).
- `prefix` joined to `name` with a `/` when the header says `ustar`.
- PAX `x` headers: the `path` record replaces the next entry's path. Other records are ignored.
  A PAX global header (`g`) is skipped.
- GNU long names (`L`) are read.
- Links, devices, FIFOs and anything else stop the run.

**Read, for AgePony's own small wrappers.** The signed bundle, the named bundle and the key
transfer bundle keep today's strict parse: regular files with short names only. Nothing about
their formats changes in 5.3.0.

**Fixtures.** One set of archives, checked into both test suites
(`agepony-core/src/test/resources/fixtures/tar/` here), with a manifest of every path, size and
SHA-256 that both suites assert against:

- `bsdtar-ustar.tar` and `bsdtar-pax.tar`, made by macOS `tar` from one tree with paths of 100,
  101, 255 and 256+ bytes, an empty folder, same-named files in different folders and non-ASCII
  names.
- `gnutar-ustar.tar`, `gnutar-pax.tar` and `gnutar-gnu.tar` (GNU long names), the same tree
  from GNU tar.
- `android-folder.tar`, the same tree written by this app. The iOS writer follows the same rules
  and its tests hold it to this file byte for byte, so there is no separate iOS archive.
- From RC2, `hostile.tar`: `../`, an absolute path, a symlink entry.

`tools/make-tar-fixtures.sh` makes the tree, the manifest and the tar ones, and is run once on
a Mac and once with GNU tar. The outputs are committed, so the tests need no tools installed.
The ustar archives leave out the three folders whose paths only fit a pax record.

## RC1

### 1. Encrypt a whole folder

**The request.** Selecting several files and bundling them works, but a large folder with many
nested subfolders means selecting everything by hand. Zipping first is slow and needs about as
much free space again as the data. Encrypt a folder directly and keep its structure.

**Now.**

- The Encrypt picker takes files only: `OpenMultipleDocuments` at `ui/files/EncryptFlow.kt:217`.
  The screen already has an `OpenDocumentTree` launcher (`:284`), but it picks the folder that
  one-file-each output is written into, not a source.
- "One archive" is flat. The entries are built from each file's display name through
  `SafIo.uniqueName` (`EncryptFlow.kt:834`), so the layout is lost and same-named files are
  renamed `name-1`.
- Batch re-encrypt and batch verify, new in 5.2.0, already walk a picked tree:
  `BatchWalk.walk` (`batch/Batch.kt:70`) over `SafTree` (`ui/files/SafTree.kt`). It skips names
  that start with a dot, visits a folder once, stops at 32 levels and at 5000 files, and reports
  a cut-off walk as `truncated`.
- The archive is never built on disk. `TarArchive.source` streams it into the encryptor, so the
  only extra space is the `.age` output. The exception is a file whose provider reports no
  size: `SafIo.prepare` (`ui/files/SafIo.kt:141`) copies it into the app cache first, because
  the tar header needs the size before the bytes.

**Change.**

- "Choose a folder" next to the file picker on the Encrypt screen. One folder per run.
- Walk it with `FolderArchive.plan` (`batch/FolderArchive.kt`), which follows the batch walk's
  rules: hidden entries skipped, a folder never entered twice. The walk
  totals sizes before the first byte, because the tar length has to be known up front. For
  folder encryption a walk that hits a limit fails the run with a message. It never encrypts
  part of a folder.
- Entry names are paths relative to the picked folder, with the folder's own name as the top
  level. Empty subfolders get directory entries so the layout round-trips.
- Output is `<folder>.tar.age`. The multi-file choice ("One archive" or one each) is not shown
  for a folder pick.
- Hide file name, signing and "Also encrypt to" apply to the folder archive the way they apply
  to "One archive" now.
- Read permission on the tree is held for the whole run. A file whose size turns out different
  from what the walk recorded stops the run and removes the output.
- Wording on the screen matches iOS.

**Tests.** Folder walk into entries, over an in-memory `BatchWalk.Source`: nested folders, an
empty folder, same-named files in different subfolders, hidden files, a folder reachable twice,
a walk over the limit. Byte-identical output between the streaming and in-memory tar paths for
the same tree.

**Device.** A folder of a few hundred files several levels deep, encrypted on the phone, moved
to a computer, decrypted with `age -d | tar -x`, compared with `diff -r`. Once from internal
storage and once from a cloud provider in the system picker.

### 2. Long paths in the tar writer and reader

**Now.** `TarArchive.header` (`archive/TarArchive.kt:355`) writes the 100-byte `name` field only
and throws on anything longer. `parseHeaderBlock` (`:241`) reads `name` only and refuses every
typeflag but a regular file, so a directory entry or a PAX header stops the read. Entries cap at
just under 8 GiB (`MAX_ENTRY_SIZE`, `:38`).

**Change.** The shared rules above. The writer (`writeEntry`, `writeDirectory`, `source`,
`sizeOf`) takes any path. The strict reader keeps its names (`parseHeaderBlock`, `extract`,
`forEachEntry`, `looksLikeTar`), so the wrappers (`NamedBundle`, `SignedBundle`, `KeyTransfer`)
and the flat bundle extract are untouched. Folder archives are read by the new
`forEachPathEntry`, `extractPaths` and `startsPathArchive`. Until RC2 the decrypt screen does
not offer to extract a folder archive; it saves the `.tar`. The 8 GiB entry cap stays. A file over it fails the run
before any output with a message naming the file.

**Tests.** Paths of 100, 101, 255 and 256+ bytes round-trip through the streaming and in-memory
paths. The shared fixtures read to their manifest. Non-ASCII path components. The existing
`TarArchiveStreamTests`, `TarHardeningTest`, `NamedBundleTest` and `SignedBundle*` tests pass
unchanged, which shows short-name archives and the wrappers did not move. One test in
`TarArchiveTest` changed: a 101-byte name used to be refused and is now written with a pax
record.

## RC2

### 3. Unpack to a folder on decrypt

**Now.** Android already offers to extract a decrypted bundle: `peekIsBundle`
(`ui/files/DecryptFlow.kt:812`) and `extractBundleToTree` (`:833`). It is flat. Every entry name
is cut to its last path component (`sanitizeEntryName`, `:853`) and collisions are renamed, and
it reads the saved `.tar`, so the archive is on storage before anything is unpacked.

**Change.**

- The result screen offers "Unpack to a folder" beside saving the `.tar` as is, with the layout
  kept. Folders are made with `SafTree`'s directory writer (`SafTree.kt:78`).
- Entries stream from the decrypt straight to the picked location. No intermediate `.tar`.
- Refused on unpack: absolute paths, `..` components, link entries, device entries. One bad
  entry stops the run and nothing is written outside the chosen folder.
- An existing file at the destination is never replaced. The unpack goes into a new folder
  named after the archive, numbered if that name is taken.
- Cancel removes what the run wrote.
- Applies to multi-file "One archive" bundles too, since it is the same reader.

**Decided Dec 7.**

- The choice comes before the save picker. The probe already decrypts the first chunk to read a
  hidden name (`peekHidden`, `ui/files/DecryptFlow.kt:611`). It also checks whether the plaintext,
  with any wrapper stripped, starts a folder archive (`TarArchive.startsPathArchive`), and then
  offers "Unpack to a folder" or "Save the .tar". Nothing is written before that choice.
- Signed files sent to key recipients are decrypted in memory today
  (`FileEncryptor.decryptSignedBytes`), so a large signed folder archive cannot be opened. RC2
  makes that decrypt streaming: the plaintext is hashed as it is written, the signature is
  checked at the end, and a failed check removes what was written. iOS is checked for the same
  limit when its RC2 starts.
- With Hide file name on, the outer name stays `.age` only, for folders as for files. Adding
  `.tar` would tell an onlooker it is an archive.

**As built.**

- The choice screen reuses the wording the app already had: "This is a bundle of files. You can
  extract them into a folder.", "Extract files into a folder…", and a new "Save as one .tar
  file…". iOS takes its wording from here.
- `FolderUnpack.Sink` (`batch/FolderUnpack.kt`) joins the decrypt, which pushes plaintext, to
  the tar reader, which pulls it, with a pipe and a reader thread. `SafUnpackTarget` writes the
  entries. Each top-level folder of the archive is created new, and the provider numbers it
  when the name is taken. Files at the top of a flat bundle go into one new folder named after
  the archive.
- A run that fails removes what it created. So does a run whose signature fails: a signed
  file's verdict only exists after the last byte, so the files are written and then taken back.
- A signed file saved as one file is kept when its signature fails, with the verdict saying it
  was saved before the check, as a signed bundle always has been.
- The peek uses software keys and a key in the phone's own hardware that was made without
  per-use unlock (`HardwareIdentity.opensSilently`, set in `HardwareTagKeyService` from the
  Keystore's own answer). Before this the default key type got no peek at all, so neither the
  choice screen nor the hidden name showed before the save picker.
- A file opened with a YubiKey, or with a phone key that asks for unlock on each use, gets no
  peek: it would cost a second tap or prompt. It is saved whole as before, and its "Extract
  files into a folder…" button keeps the layout and follows the same rules.
- There is no cancel during the run. Back is held while a decrypt works, as it was.
- The hostile fixtures are three files: `hostile-dotdot.tar`, `hostile-absolute.tar`,
  `hostile-symlink.tar`.

**Tests.** Round trip of the RC1 tree. `hostile.tar`. Truncated archive. Cancel mid-entry leaves
nothing behind.

**Device.** A folder archive made on iOS unpacks on Android and the other way round. The RC1
folder encrypted and unpacked on the phone, then compared with `diff -r` against the original
on a computer. A folder larger than half the free space still encrypts and unpacks.

## RC3

### 4. Decrypt with a hybrid YubiKey key

**The request.** age-plugin-yubikey 0.6.0 generates hybrid keys on the YubiKey and prints an
`age1tagpq1` recipient for them. Decrypting with one was promised for the next Android release
on #10.

**Now.**

- Encrypting to any `age1tagpq1` recipient works and writes `mlkem768p256tagv2`.
- `YubiKeyIdentity` (`recipients/YubiKey.kt:110`) answers `piv-p256`, `p256tag` and `p256tagv2`
  only. A file sent to a hybrid YubiKey key finds no identity.
- `YubiKeyIdentityFile.parse` (`piv/YubiKeyIdentityFile.kt:27`) expects the 0.5.x identity line.
- The PIV session runs over NFC and over USB-C (`security/usb/UsbCcidCard.kt`), behind one
  prompt.

**Spike first.** Read the 0.6.0 source before any code: the new stub layout, where the ML-KEM
seed is kept on the key, and what reading it takes, over NFC and over USB-C. The spike settles
whether it is one tap or two (Q6).

**Change.**

- Parse both stub versions. A 0.6.0 identity file imports with its type (tag or tagpq) and its
  recipient.
- A tagpq YubiKey identity reads the ML-KEM seed from the key in the same session as the P-256
  key agreement, after the PIN, and answers `mlkem768p256tag` and `mlkem768p256tagv2`. The seed
  is used for the one decrypt and is not kept in the vault.
- The identity shows its `age1tagpq1` recipient, and encrypting to yourself uses it.
- Classic keys keep working unchanged, including ones made by 0.5.x.

**Spike result (Dec 8, from the 0.6.0 source, released Dec 3).**

- Three stub layouts. Legacy, 9 bytes, as before. Typed classic: serial, slot, `01`, SHA-256 of
  the compressed point. Typed hybrid: serial, slot, `02`, SHA-256 of the hybrid public key,
  then the first 4 bytes of SHA-256 of the uncompressed point. 0.6.0 writes typed stubs for
  classic keys too, and 5.2.x misread those as a key mismatch, so this fixes classic 0.6.0
  identities as well.
- The seed is not in the certificate. It is in a data object beside the slot, `5FA1xx`, in the
  C2SP piv-data layout, bound to the slot key by a hash of its SubjectPublicKeyInfo. The
  entry `c2sp.org/piv-hybrid` holds a seed-only ML-KEM-768 private key, sealed with
  AES-256-GCM unless the slot's PIN policy is "never". The sealing key is one per YubiKey, in
  the Printed Information object, which the card gives out only after the PIN.
- The slot certificate is unsigned (RFC 9925) and carries the ML-KEM public key in a critical
  extension, `1.3.6.1.4.1.64829.3.1`.
- Q6: one tap. The PIN, the ECDH, then the two object reads, all in one session. The order
  matters: a PIN-always slot spends its PIN check on the next private-key operation.
- The seed can be read off the YubiKey by anyone who has the PIN, and touch does not protect
  it. That is the plugin's design for keys without post-quantum hardware.
- A classic key still decrypts `piv-p256`, so "encrypt to yourself" keeps writing that for
  classic keys. A hybrid key takes only the hybrid tag stanzas.

**As built.**

- `YubiKeyStub` reads and writes all three layouts and gives a stub back in the layout it came
  in. `PivData` (`piv/PivData.kt`) parses the data object, the sealing key and the seed, and
  `SlotCertificate` reads the two public keys with a small DER walk of its own, so nothing
  depends on how an Android version treats an unsigned certificate or an unknown critical
  extension.
- `YubiKeyHybridIdentity` checks the stanza's tag first, taps once, and wipes the seed when
  the unwrap is done. A seed that is not this key's is refused.
- A hybrid key is stored as a `yubikeyPiv` record whose public key is the whole 1249-byte
  `age1tagpq1` key and whose stub is the typed hybrid one. No new record type, so the vault
  and transfer formats are unchanged. A 5.2.x app that receives such a record cannot use it.
- Import takes the recipient from the identity file when it is there (`age1yubikey1`,
  `age1tag1` or `age1tagpq1`), and otherwise taps once to read the certificate.
- The fixed test data for the data object, the sealing key and the certificate was made
  outside the app's code, with Python, from the specification. No session with a real 0.6.0
  key was recorded. The device pass on Dec 8 used a real one: a hybrid key made by 0.6.0
  opened a file from `age` on the phone, and `age` opened a file from the phone.
- Not checked: the plugin refuses a seed whose sealing does not match the slot's PIN policy.
  AgePony reads whichever form is there.

**Tests.** Stub round trips for both versions. A recorded session for a tagpq slot decrypts
fixtures made by age 1.4 and by the plugin. Wrong PIN and a missing seed fail with a clear
message.

**Device.** A YubiKey with a 0.6.0 tagpq key in a spare slot: a file made by `age` on a computer
opens on the phone over NFC and over USB-C, and a file made on the phone opens with `age -d`.
The existing 0.5.1 slot still decrypts.

### 5. Import a passphrase-encrypted identity file

**The request.** A key made with `age-keygen -pq -o key.txt` and wrapped with
`age -p -o key.age key.txt`. Picking the `.age` file from storage was promised on #18.

**Now.** Import identity takes pasted text only (`ui/identities/IdentitiesScreen.kt`, the import
dialog around `:831`); it has no file picker. Restore from a paper backup opens an armored
passphrase file pasted as text, so a binary `key.age` cannot be brought in at all.

**Change.**

- A file picker on Import identity and on setup's import step. A plain identity or key file
  goes down the existing paste path.
- A picked file that is an age file with a scrypt stanza, binary or armored, asks for its
  passphrase and then goes down the same path as a sealed paper backup: show what was found,
  then add it. Every identity line in the file is offered.
- The scrypt memory guard (`FileEncryptor.ensurePassphraseFileFits`) applies before the
  passphrase is tried.

**As built.**

- "Choose a file…" on Import identity. A passphrase file swaps the key field for the file's
  name and asks for its passphrase; the keys inside are listed with a tick each before
  anything is added. A plain key file or OpenSSH key fills the key field, as if pasted.
- A key file pasted or picked whole now imports: comment lines are skipped, and several keys
  are listed the same way. One pasted key is added straight away, as before.
- A file encrypted to a key, not a passphrase, says to decrypt it first. A file over 1 MiB is
  refused as not a key file.
- Setup has no import step of its own on Android: it uses the same Import identity screen.

**Tests.** Binary and armored `key.age` for an X25519 and a post-quantum key. A file with two
identities. Wrong passphrase. A work factor over the cap is refused before allocation.

**Device.** The two commands above run on a computer, `key.age` moved to the phone, imported
from storage, and a file encrypted to that key on the computer opens.

## RC4

### 6. FIDO2 hmac-secret identities

**The request.** Support for age-plugin-fido2-hmac, asked for on #10 and planned there after the
YubiKey work. The plugin calls itself experimental until its 1.0.

**Now.** Security keys are signing only. `fido/Ctap2.kt` builds makeCredential (`:82`),
getAssertion (`:115`) and the clientPin key agreement and PIN token (`:169`, `:180`) with PIN
protocol 1, and sends no extensions. It runs over NFC (`security/nfc/SecurityKeyTransport.kt`)
and USB-C (`security/usb/CtapHidTransport.kt`).

**Spike first.** Read the plugin's spec: the recipient and identity encodings, the stanza, and
how the credential id and salt travel. Check that the test keys return hmac-secret over NFC and
over USB-C.

**Change.**

- CTAP2: the hmac-secret extension on getAssertion, using the key agreement that is already
  there.
- Import an `AGE-PLUGIN-FIDO2-HMAC-1` identity and decrypt its stanzas with a tap or a touch.
- Encrypt to the plugin's recipients where that needs no key present.
- Generating new identities in the app is decided after the spike (Q7).

**Tests.** The plugin's own test vectors if it ships any, otherwise fixtures made with the
plugin on a computer and a recorded CTAP session.

**Device.** An identity made with the plugin on a computer: a file encrypted there opens on the
phone over NFC and over USB-C, and the other way round.

**Spike result (Dec 8, age-plugin-fido2-hmac 0.6.0).**

- The key is the 32-byte output of the FIDO2 hmac-secret extension for one credential and one
  32-byte salt, under the relying party `age-encryption.org`. Those 32 bytes are used directly
  as a native age secret: an X25519 scalar, or the seed of a post-quantum `mlkem768x25519`
  identity, which is the plugin's default since 0.6.0. The same output serves as either, and
  the identity string does not say which.
- A credential answers from a different secret when the assertion is made with user
  verification. So "needs the PIN" is fixed when the identity is made, and the PIN is sent only
  for an identity made that way.
- Layouts, each with a big-endian u16 version first. Identity `AGE-PLUGIN-FIDO2-HMAC-1`, v2:
  `pin flag || salt || credential id`. Recipient `age1fido2-hmac1`, v2:
  `X25519 key || pin flag || salt || credential id`; v3: the same with the 1216-byte hybrid
  key. Stanza `fido2-hmac`, v2: five arguments, `b64(00 02)`, the native share (an X25519
  share of 43 characters, or a `mlkem768x25519` enc), `b64(pin flag)`, `b64(salt)`,
  `b64(credential id)`, with the native stanza's body.
- Two ways to use it. With a separate identity, files are made for the native recipient
  (`age1...` or `age1pq1...`) and carry ordinary `X25519` or `mlkem768x25519` stanzas: nothing
  in the file says a security key is involved, and the identity string is needed to decrypt.
  Without one, files are made for the `age1fido2-hmac1` recipient and the stanza itself
  carries the credential id and salt, so the key alone opens them.
- The plugin's identity file states the public key in comments: `# public key:` for X25519,
  `# public key (pq safe):` for post-quantum.
- Version 1 of all three (a symmetric scheme, salt in the stanza) is the plugin's old format.
  Decided Dec 8: not supported; each place it can turn up says so in words.
- The plugin ships no literal test vectors and needs libfido2 to build, so the fixtures are
  made by a script that follows the layouts above, with the age CLI for the file. The two
  fixed "no identity" strings the plugin accepts came out of that script's Bech32 unchanged,
  which checks the encoding against the plugin's.

**As built.**

- Core. `recipients/Fido2Hmac.kt`: the three encodings; `Fido2HmacRecipient` (wraps to the
  native key and writes the `fido2-hmac` stanza); `Fido2HmacIdentity`, a hardware identity
  that answers only for `fido2-hmac` stanzas naming its credential and salt (any of them when
  it has none), asks the key once per credential and keeps the answer for that decrypt;
  `Fido2HmacUnlocked`, the key after a tap, an ordinary identity that also opens native
  stanzas. `fido/HmacSecret.kt`: the extension with PIN protocol 1, salt and output encrypted
  under the key agreement's shared secret. `Ctap2` takes the extension on makeCredential and
  getAssertion; `AuthenticatorData` reads extension outputs.
- Vault. A new identity type and a new recipient type, both `fido2Hmac` on the wire (iOS uses
  the same name). The identity record holds the native public key and the identity payload; no
  secret. The recipient record holds the recipient payload. A version of AgePony before 5.3.0
  can't read a vault or a transfer that holds either.
- Decrypting. A `fido2-hmac` stanza for a vault identity is opened like a YubiKey stanza: PIN
  prompt if the identity needs it, then the tap or touch (`security/Fido2HmacBroker.kt`, with
  its dialogs in `ui/security/SecurityKeyPromptHost.kt`). A file that no vault key opens goes
  to the passphrase screen as before; there, decided Dec 8, a "Try a security key" button
  shows when the file has a `fido2-hmac` stanza, or has native stanzas and the vault holds a
  security-key identity. Nothing asks for a tap before that button is pressed. When the vault holds more
  than one security-key identity that could be behind a native stanza, the button asks which
  key to try: each try costs a tap and perhaps a PIN, so they are never tried in turn (the
  first build did that, capped at four, and looped through PIN and tap on device). After the tap
  the key is an ordinary identity for the rest of that decrypt, so the hidden name and the
  folder choice work as for any key file, and it is wiped when the screen is left.
- Importing. An identity line, alone or as the plugin's file, costs one tap to work out the
  public key. With only the post-quantum comment the record is post-quantum; otherwise X25519,
  which every version of the plugin decrypts. A stated public key that the security key
  doesn't give is refused. `age1fido2-hmac1` recipients are accepted wherever recipients are
  pasted.
- Generating (Q7). A new key type, "Security key for decryption": makeCredential (not
  resident, hmac-secret on, a random user name as the plugin writes) and then one
  getAssertion. Post-quantum by default, as in the plugin. "Ask for the key's PIN to decrypt"
  is set here and can't be changed. The two steps both need user presence, and over NFC a tap
  counts as presence once: a YubiKey answers the second request in the same tap with CTAP
  0x34 (seen on device Dec 8, with no PIN involved). So the steps run in separate sessions,
  and over NFC the app waits for the key to be lifted and asks for it again.
- Encrypting to one of these identities uses its native recipient, as the plugin's
  separate-identity mode does.

**Limits in 5.3.0.**

- PIN protocol 1 only, as for signing. A key that offers only protocol 2 isn't supported yet.
- The "Try a security key" button is on the file decrypt screen. Text decrypt, the share
  sheet and Inspect open `fido2-hmac` stanzas for vault identities, and nothing else.
- The quantum-safe badge in the lists goes by key type, so a post-quantum security key shows
  no badge; its public key starts `age1pq1`.
- The decrypted long-term key is in memory for the length of a decrypt, as it is in the plugin.

## RC5

### 7. Full backup file

**The request.** The only backup is for keys. Notes and settings stay behind. One encrypted
backup of everything, protected by a key or a passphrase (#21).

**Now.**

- Send keys to another device moves identities, recipients and signers: the
  `agepony.com/transfer v1` tar (`portability/KeyTransfer.kt`), packed and merged by
  `KeyPortability.buildBundle` and `import` (`vault/KeyPortability.kt:77`, `:234`). It is live,
  phone to phone, and leaves no file to keep.
- Paper backup covers age identities only.
- Notes live in the vault as `StoredNote` (`vault/VaultModels.kt:152`), each one already an age
  file under its own passphrase. Nothing exports them, and nothing exports settings.

**Change.**

- Settings > Back up everything writes one file, `AgePony-backup-<date>.age`. It is a standard
  age file, so `age -d` opens it without AgePony.
- Inside is the key transfer bundle with two more entries: the notes, still sealed under their
  own passphrases, and the settings that are safe to carry (theme, language, clipboard,
  auto-lock time, encrypt-to-self, armor, proxy choice, Also encrypt to). Recently deleted
  items are left out.
- Protected by a passphrase (scrypt, the same work factor and memory guard as passphrase
  files), with the diceware generator offered. The passphrase is asked for twice.
- Settings > Restore from a backup picks the file, asks for the passphrase, shows what it
  holds, and merges: nothing already in the vault is replaced, duplicates are skipped by key,
  notes with the same id are skipped. Restored keys never become the encrypt-to-self key on
  their own, as with a transfer.
- Keystore-bound keys cannot leave the device and are listed on the export screen as not
  included. YubiKey and security key entries are pointers and are included.
- Never in the file: the app password, the duress password, lock mode, biometric settings.
- The same file restores on either platform.

**Tests.** Round trip of a vault with every identity type. Merge into a non-empty vault. A
backup from the other platform. Wrong passphrase. A file with an unknown entry or a newer
format line is read as far as it is understood. `age -d` on a computer yields the bundle.

**Device.** Back up on the phone, erase the vault, restore, and compare identities, recipients,
signers, notes and settings. Restore the same file on iOS.

**As built.**

- Core: `portability/BackupFile.kt`, format `agepony.com/backup v1`. The tar holds `FORMAT`,
  the key transfer's own entries (`identities.txt`, `ssh/<name>`, `agepony.json`), `notes.json`
  and `settings.json`. `KeyTransfer` shares its entry writer and reader with it and is
  otherwise unchanged. Reading is forgiving: an unknown entry is ignored, a missing one reads
  as empty, and a later format version is read as far as it is understood and the screen says
  so. A key transfer is named as one.
- `notes.json` is `{"notes":[{"id","title","bodyCiphertextB64","createdAt","updatedAt"}]}`,
  times in milliseconds. A note whose body is not an age file is dropped.
- `settings.json` is one object with every field optional: `language`, `autoLockSeconds`,
  `encryptToSelf`, `armor`, `hideFileName`, `passphraseMode`, `scryptWorkFactor`,
  `proxy` (`type`, `host`, `port`) and `alsoEncryptTo` (saved recipients as `type` and
  `publicKeyB64`, because ids are made new on restore). `clipboardClearSeconds` is iOS's. A
  reader applies the fields it has a setting for and ignores the rest. `scryptWorkFactor` is
  only restored from a backup the same platform wrote (the `app` field of `agepony.json`):
  iOS runs a lower default, and a restore should not move either app onto the other's.
- App: `vault/FullBackup.kt` builds, seals, opens, reads and merges. The file is a binary age
  file under the passphrase at the work factor from Settings, with the same memory guard as
  any passphrase file. `ui/portability/BackupScreens.kt` has the two screens, reached from
  Settings under "Move and back up keys".
- Backing up asks for the owner check first, as sending keys does.
- Restore shows what the file holds and how much of it is new, then merges. Keys, recipients
  and signers go through the transfer's own import, so the same consistency checks apply and a
  restored key never becomes the encrypt-to-self key. Notes are skipped by id. Settings are
  the one thing that is overwritten, behind a switch that is on by default.

**Decided while building.**

- Proxy user name and password are not in the file. The choice, host and port are.
- Allow screenshots and erase after failed attempts are treated as lock settings and stay out.
- Every trusted signer in the backup that AgePony can enforce is restored, without the
  per-signer ticks a key transfer asks for: the file is the user's own, under their passphrase.
- A backup over 32 MiB is refused on restore, since it is decrypted in memory.

## RC6

The app has seven languages besides English: German, Spanish, French, Italian, Brazilian
Portuguese, Russian and Simplified Chinese. RC6 adds three.

### 8. Ukrainian

**Now.** Eight entries in `AppLanguageOption` (`i18n/AppLanguage.kt:17`) and in
`res/xml/locales_config.xml`, seven `values-xx` folders, 1256 strings and 51 plurals across six
`strings*.xml` files. The Play listing has eight locale folders under `fastlane/metadata/android`.

**Change.**

- `values-uk`, the picker entry and the locale config line.
- Translated from English, not from the Russian set. Ukrainian plurals need `one`, `few`,
  `many` and `other`.
- Play listing in Ukrainian: title, short and full description, What's new `22.txt`, and the
  captioned screenshot set from `tools/play-frames.py`.

**Check.** The script pass used for the other seven: every key present, none left equal to
English without a reason, format specifiers matching, no dashes. Plural forms checked by key.

### 9. Right-to-left layout, with Persian and Arabic

**Now.** `android:supportsRtl="true"` is set in the manifest, and Compose mirrors rows, lists
and navigation on its own. No screen has been looked at mirrored. Back arrows already use the
auto-mirrored icons.

**Layout pass, before any translation.** Android's own pass, separate from the iOS one.

- Run every screen with "Force RTL layout direction" from developer options and fix what
  breaks: `left`/`right` and absolute padding or alignment where `start`/`end` is meant,
  hand-placed offsets, custom rows, the onboarding pages, the tab bar.
- Directional icons mirror. Icons that are not directional do not.
- Keys, recipients, fingerprints, file names, hashes, commands and URLs stay left-to-right
  inside right-to-left text, in monospaced runs with an explicit left-to-right direction, so
  an `age1...` string never reorders.
- Numbers: Western digits everywhere a value can be copied or compared. Localized digits only
  in plain prose, if at all (Q13).
- QR screens, the paper backup sheet and the printed page keep their layout.
- The screenshot script gets one right-to-left run so regressions show.

**Languages.**

- `values-fa` and `values-ar`, the picker entries and the locale config lines.
- Arabic has six plural forms. Every plural needs all six, and the check script has to know
  that.
- The caption frames need a Persian and an Arabic font and right-aligned captions in
  `tools/play-frames.py`.
- Play listing in Arabic and, if Play Console offers it for the app, Persian.

**Review.** No native reader is on hand for any of the three. Translations are done in several
passes with a separate check pass, and the release notes ask for corrections by issue. The
lock, duress, erase and backup strings get a second independent pass.

**Device.** Each new language switched live in the picker and through setup, encrypt, decrypt,
sign, the YubiKey and security key prompts over NFC and USB-C, and Settings.

### RC6 as built (Android)

- `values-uk`, `values-fa` and `values-ar`: all 1392 translatable strings and plurals, with the
  picker entries (`AppLanguageOption`), the `locales_config.xml` lines and the three languages
  in `tools/check_strings.py` (Ukrainian four plural forms, Persian two, Arabic six).
- How they were made: one agreed glossary and style note per language first, then the strings
  in parallel batches, then a separate reviewing pass over every batch against the English,
  then one pass that makes sentences naming a button, tab or setting match that label. The
  check script reports nothing for the three languages.
- Western digits throughout Persian and Arabic (Q13). Ukrainian uses ʼ (U+02BC) as its
  apostrophe, which needs no escaping.
- Layout: a search of the Compose code found no absolute left or right padding, alignment or
  offsets, and the directional icons already use the auto-mirrored set, so nothing had to
  change there. The monospaced styles (`Typography.mono` and `Typography.code`) now carry a
  left-to-right text direction, so keys, fingerprints, codes and commands never reorder inside
  right-to-left text.
- Play listing text (title, short and full description, What's new) for `uk`, `fa` and `ar`
  under `fastlane/metadata/android`.

Decided Dec 8: no new screenshots for 5.3.0, so the captioned sets and the screenshot run
below are put off.

**Not done in RC6, left for the release.** The captioned screenshot sets and the right-to-left
run of the screenshot script (`tools/play-frames.py` needs a Persian and Arabic font and
right-aligned captions), a line about the new languages in the other eight What's new files
(they are at the 500 character limit), and the release-note request for corrections by issue.

**Known weak spots to look at on the device.** A file name or extension dropped into a
right-to-left sentence through a placeholder (".sig", "%1$s") can show its punctuation on the
wrong side. Nothing was added to force direction there.

## RC7

Added Dec 8, as the last RC.

### 10. Settings in six category pages

**Now.** Settings is one long scroll of sections and has grown with every release.

**Change.** The top level becomes six rows, each with a title, a one-line subtitle and an icon,
and each opens its own page, the way PGPony's Settings does. Nothing is removed and no setting
changes its behaviour or its stored value.

| Page | Holds |
| --- | --- |
| Security & Privacy | Lock mode and app password, duress password, biometrics, auto-lock, screenshots or screen recording, erase after failed attempts, clipboard |
| Encryption | Armor, hide file name, encrypt to self, Also encrypt to, passphrase mode, work factor |
| Keys & Signers | Active identity, trusted signers, Recently deleted, proxy |
| Backup & Transfer | Send and receive keys, paper restore, back up everything, restore from a backup, temporary files, and Reset AgePony last, in the error color |
| Appearance & Language | Theme where there is one, language |
| Help & About | Help, security, the walkthrough, rate, feedback, version, website, source, licenses, AgePony Desktop, More from NorseHorse |

- System back and the app bar arrow return from a page to the list. The language picker and
  the other full screens open from their page and return to it.
- A language switch must leave the person on the page they were on.
- Same six pages and the same titles and subtitles on both platforms.

**Tests.** None of the settings logic moves, so this is a device pass: every row from the old
screen is found on a page, and each one still does what it did.

### 11. More from NorseHorse

Add the apps the list is missing, each with a one-line description and a link to its product
site. Android gains TapPony, HashPony and StegPony.

- TapPony: "Tap an NFC tag and send it to your own server" (tappony.app).
- HashPony: "Hash and verify files the way sha256sum does" (hashpony.app).
- StegPony: "Hide encrypted messages in ordinary images" (stegpony.app).

New strings in every language the app has by then, the three from RC6 included.


### RC7 as built (Android)

Written without a build, so the first look is on the device.

- `SettingsScreen` opens on six rows and each opens a page under the same app bar: the title
  and the back arrow follow the page, and system back returns to the list. The pages are
  branches of one `when` inside the old function, so no setting, state or dialog moved out of
  it and nothing was threaded through parameters.
- Titles are in sentence case like the rest of the app: Security & privacy, Encryption, Keys &
  signers, Backup & transfer, Appearance & language, Help & about.
- The rows have a title, one line of what is on the page and a chevron, and no icon. The app
  ships only the core icon set, which has nothing fitting for most of the six, and a second
  icon library for six glyphs was not worth it.
- What is on each page, as built:

| Page | Holds |
| --- | --- |
| Security & privacy | Lock mode, password or PIN, duress, erase after failed attempts, screenshots, auto-lock |
| Encryption | Encrypt to self, Also encrypt to, armor, passphrase-only, forget the remembered passphrase, work factor |
| Keys & signers | Active identity, the proxy for the GitHub key fetch, Recently deleted |
| Backup & transfer | Send and receive keys, restore from paper, back up everything, restore a backup, then Reset AgePony last in the error color |
| Appearance & language | App language |
| Help & about | Help, security, the walkthrough, rate, feedback, version, website, source, age spec, licenses, AgePony for Desktop, More from NorseHorse |

- Lock vault now stays on the first screen, under the six rows.
- The open page is saved the same way the open sub-screen is, so a language switch returns to
  the page it was made from.
- More from NorseHorse gains HashPony, StegPony and TapPony, linking to their sites.
- 15 new strings in all ten languages, checked with `tools/check_strings.py`.
- No unit tests: no logic moved. This is a device pass.

## Out of scope

PGP for the backup file (suggested on #21). AgePony has no OpenPGP code. A passphrase, or an age
key if Q9 goes that way, does the same job.

age-plugin-relay (asked on #10). It sends decrypt requests over HTTP to a server that holds the
key. Decryption in AgePony stays offline.

## Strings

Every new or changed string lands in all seven languages in the RC that adds it, with the same
wording as iOS for the same screen, checked by script: every key present in every `values-xx`
folder, nothing left in English, format specifiers matching. The three new languages are
translated once, in RC6, over the whole set.

## Open questions

Q numbers match the iOS plan. A numbers are Android only.

| # | Question | Proposed |
| --- | --- | --- |
| Q1 | Packages inside a folder: directories or flattened? | iOS only, decided Dec 6: kept as directories. Android has no packages; a folder is a folder. |
| Q3 | More than one folder, or files plus a folder, in one run? | Decided Dec 6: not in 5.3.0. One folder per run. |
| Q4 | Passphrase files with Hide file name already use a tar wrapper. A folder archive inside it is a tar in a tar. | Decided Dec 6: keep the two layers. The 5.2.x reader treats a wrapper with more than one payload entry as damaged (`archive/NamedBundle.kt:292`), and "One archive" with Hide file name and a passphrase is already a tar in the wrapper. One wrapper would be a format change. |
| Q6 | Does a tagpq YubiKey decrypt take one tap or two? | One, if the seed read and the ECDH fit one session. The spike in item 4 settles it. |
| Q7 | Generate fido2-hmac identities in the app, or import only? | Decided Dec 8: both. The app makes credentials as well as importing them. |
| Q9 | Backup file: passphrase only, or also "encrypt to one of my age keys"? | Passphrase in 5.3.0. The key option needs a clear warning and can follow. |
| Q10 | Restore: merge only, or also "replace everything"? | Merge only. |
| Q11 | Scheduled or automatic backups? | No. Manual only. |
| Q12 | Right-to-left: Persian, Arabic, or both? | Both. Drop one if RC6 runs long. |
| Q13 | Localized digits in Persian and Arabic prose? | Western digits throughout. |
| Q14 | Does RC6 hold the release if the right-to-left pass is not clean? | No. Ukrainian ships, and Persian and Arabic move to 5.3.1. |
| A1 | A file in the folder whose provider reports no size, or a virtual document with no bytes of its own. | Decided Dec 6: no-size files are copied to the app cache one at a time as they are today, and the free space is checked first. Virtual documents are skipped and named on the result screen. |
| A2 | The batch walk stops at 5000 files and 32 levels. | Decided Dec 6: 50,000 files and 32 levels for folder encryption. A folder over either fails before any output, with a message. It never writes a partial archive. |

## Release

- `versionName` 5.3.0 and `versionCode` 22 in `app/build.gradle.kts` when RC1 starts.
- What's new is `fastlane/metadata/android/<locale>/changelogs/22.txt`, in every listing
  language, and grows with each RC. Draft: "Encrypt a whole folder in one step, with its
  subfolders kept. Unpack an encrypted folder straight back to a folder when you decrypt it.
  Decrypt with a post-quantum key on a YubiKey. Import a key from a passphrase-protected file."
- Play listing text and screenshots with `fastlane metadata`; What's new alone with
  `fastlane whats_new version_code:22`. Ukrainian and Arabic (and Persian, if offered) are new
  listing languages and need the full listing, not only What's new.
- GitHub release from tag `v5.3.0` with the signed APK, its `.asc` and `.sha256`. F-Droid picks
  the release up from the tag.
- Unit tests: `./gradlew :agepony-core:test :app:testFossDebugUnitTest`.
