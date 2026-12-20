# AgePony Android 5.4.0 plan (Rev 1)

5.4.0 is the Minisign release: AgePony signs and verifies files the way `minisign` does, with
classic Ed25519 signatures (`.minisig`) and the post-quantum SLH-DSA signatures from Minisign 2
(`.minisig2`), next to the SSH signatures it already makes. It also carries the two follow-ups
promised on #10. It is the same release as iOS 5.4.0. versionName 5.4.0, versionCode 24 (5.3.1
is 23). Line numbers are at `5ece5ac` (5.3.1).

One RC at a time, and one platform at a time inside an RC. The next RC starts when the current
one is built and device-tested on both platforms.

Keep reporter correspondence out of this plan. Credit is by issue number; the Minisign request
came by email.

## Status

| Item | Source | RC | State |
| --- | --- | --- | --- |
| 1. Use a plugged-in security key when NFC is off | #10 | RC1 | Green 2026-12-18 (build and device pass) |
| 2. Say which part of a key leaves the key | #10 | RC1 | Green 2026-12-18 (build and device pass) |
| 3. Minisign format spike: pin Minisign 2's exact format | Needed by 4, 5 | RC2 | Done 2026-12-18: format written down, vectors made and checked |
| 4. Minisign keys and signatures (Ed25519, `.minisig`) | Email request, 2026-12-14 | RC2 | Green 2026-12-18 on both (build and device pass) |
| 5. Minisign 2 keys and signatures (SLH-DSA, `.minisig2`) | Email request, 2026-12-14 | RC3 | Android written 2026-12-18; unit tests next |
| 6. Minisign keys in backups, paper and transfer | Needed by 4, 5 | RC3 | Android written 2026-12-18; unit tests next |
| 7. New strings in all eleven languages | Every release | RC4 | Android written 2026-12-19: 103 new and 12 reworded keys in all ten languages, `check_strings.py` clean for them |
| 8. `ssh-mldsa44-ed25519` keys: import, sign, verify | #23 | RC3 | Android written 2026-12-18 from ssh-keygen 10.6p2 fixtures; unit tests next (iOS 5.4.0 carries it too) |
| 9. Passphrase files refused for lack of memory | Email report, 2026-12-17 | RC1 | Green 2026-12-18 (build and device pass; Android only) |

RC1 also carries item 9, placed there on 2026-12-18, and the same wait-on-USB fix for YubiKey
PIV. Item 8 goes in RC3 with SLH-DSA, on both platforms.

RC1 is small and fixes what #10 found, so it can go out on its own as a GitHub RC for the
reporter. RC2 is classic Minisign, which can be checked against `minisign` on the Mac before
any post-quantum code exists. RC3 adds SLH-DSA on top of the same screens. RC4 translates every
string from RC1 to RC3 at once, multi-agent, checked by `tools/check_strings.py`.

## RC1

### 1. Use a plugged-in security key when NFC is off

Reported on #10: importing an age-plugin-fido2-hmac identity with the key plugged in over USB-C
and NFC switched off asked to turn NFC on. The key was an ESP32-S3 dongle running fidont.

Where it goes wrong, `security/SecurityKeyLink.kt` line 39: with NFC off, AgePony only waits on
USB when `UsbKeys.fidoCandidates` finds a device, and `UsbKeyFilter.mayBeSecurityKey` drops any
device with an interface that isn't HID, smart card or vendor-specific. A composite dongle that
also exposes a CDC serial interface fails that, so the NFC-only path runs and says to turn NFC on.

Changes:

- `UsbKeyFilter.mayBeSecurityKey`: a device qualifies when it has at least one FIDO-candidate HID
  interface and no audio, mass storage or network interface. CDC (0x02, 0x0A) is allowed. Unit
  tests in `UsbKeyFilterTest` for a YubiKey (HID + CCID), a composite dongle (HID + CDC), a
  keyboard (boot HID only) and a headset (audio + HID).
- `SecurityKeyLink.withSecurityKey`: with NFC off and USB host available, wait on USB instead of
  falling to the NFC-only error, and show "Plug in your security key, or turn on NFC to tap it."
  The NFC-off message stays only for phones with no USB host.
- The same wait covers create, import, decrypt and signing, since they all go through
  `withSecurityKey`.

Check: import and decrypt with the YubiKey over USB-C with NFC off; the same with NFC on and the
key tapped; a USB keyboard plugged in must not bring up a permission prompt.

### 2. Say which part of a key leaves the key

Also from #10. No behavior change, only text. The facts, from the code:

- FIDO2 (age-plugin-fido2-hmac): the hmac-secret output is the age key, so it is in the phone's
  memory for each decrypt and wiped afterwards. Nothing secret is stored.
- Hybrid YubiKey (age-plugin-yubikey 0.6.0): the P-256 half never leaves the YubiKey; the ML-KEM
  seed is stored on it behind the PIN and read by the phone for each decrypt.
- Hardware quantum-safe key (`HARDWARE_TAG_PQ`): the P-256 half is in the Keystore; the ML-KEM
  half is in the vault.

Changes: `identities_gen_fido2_body` loses "Nothing secret is kept on this phone" and gets the
first fact; one line each on the identity detail screen for the three types (new strings);
`identities_device_bound_note` is not used for the PQ type any more, since its ML-KEM half isn't
in secure hardware.

### RC1 as written (2026-12-18)

Reported green 2026-12-18. versionCode 24 and versionName 5.4.0 were set after the pass.

Item 1:

- `UsbKeyFilter.mayBeSecurityKey` keeps its allow-list instead of becoming a block-list: next to
  HID, smart card and vendor interfaces it now accepts a CDC serial port (class 0x02 with the ACM
  subclass only, and CDC data 0x0A) and firmware update (0xFE, DFU). CDC with any other subclass
  is a network adapter or modem and stays out, as do audio, storage and wireless. Stricter than
  "no audio, storage or network", so a webcam or printer with a HID interface still gets no
  permission dialog. New cases in `UsbKeyFilterTest`.
- `SecurityKeyLink.withSecurityKey`: the NFC-only path is now only for phones with no USB host.
  With NFC off the wait runs on USB whether or not a key is plugged in yet, and it starts NFC
  reader mode if NFC is switched on during the wait. A phone with USB host and no NFC hardware
  waits on USB too, where it used to say the phone has no NFC.
- `securityKeyWorkingText` shows `sign_working_security_key_plug` ("Plug in your security key, or
  turn on NFC to tap it.") while NFC is off, and `sign_working_security_key_plug_only` on a phone
  with no NFC. Both follow NFC being switched on while the line shows.
- YubiKey PIV had the same gap and is fixed the same way (decided 2026-12-18):
  `YubiKeyBroker.withCard` refuses for NFC only on a phone with no USB host; otherwise it waits
  on USB, starts reader mode if NFC comes on during the wait, and shows
  `core_yubikey_plug_nfc_off` or, with no NFC hardware, `core_yubikey_plug_only`.

Item 2:

- `identities_gen_fido2_body` reworded (English). Its ten translations still carry the old last
  sentence until RC4, so RC4 has to redo this key, not only add the new ones.
- New `identities_note_fido2`, `identities_note_yubikey_hybrid`, `identities_note_hardware_pq`,
  shown on the identity detail screen through `keyCustodyNote` in `IdentityDetail.kt`. The
  hybrid YubiKey line shows only for a hybrid stub; a classic PIV key gets no line.
  `identities_device_bound_note` is now only for `HARDWARE_KEY` and `HARDWARE_TAG`.

Item 9:

- Likely cause, read from the code and not reproduced: checking which key opens a file
  (`DecryptFlow.headerOpensWith`) runs scrypt once, and the decrypt runs it again. The first
  256 MiB block is garbage by then but not collected, and the free-heap figure counts it as
  used, so in a 512 MiB heap the check comes up about 30 MB short. That matches the report.
- `FileEncryptor.scryptFitsInMemory` now collects garbage and measures again (twice at most)
  before it refuses. Pure form `scryptFitsAfterCollecting`, tested in
  `FileEncryptorScryptGuardTest`.
- `ScryptMemoryException` carries the heap's limit. A work factor that can't fit even in an
  empty heap gets `error_scrypt_memory_decrypt_limit` (encrypt it again lower); one that didn't
  fit at that moment gets the reworded `error_scrypt_memory_decrypt` (close the app, open it,
  decrypt first). Both, and `error_scrypt_memory_encrypt`, now say this is the app's working
  memory and not storage. The two reworded keys keep their arguments; their translations are
  stale until RC4.
- Still open: a phone whose large heap is under 288 MiB can't open a work factor 18 file while
  scrypt is on the Java heap. It now gets the "at most" message.

Device pass for RC1:

- FIDO2 over USB-C with NFC off: import an age-plugin-fido2-hmac identity and decrypt, key
  plugged in before and after starting; then with NFC on and the key tapped; then NFC switched
  on during the wait.
- A USB keyboard plugged in during the wait brings up no permission dialog.
- YubiKey PIV decrypt with NFC off, key plugged in after starting.
- Identity detail lines for a FIDO2 key, a hybrid YubiKey key, a quantum-safe hardware key, and
  none on a classic YubiKey key.
- Passphrase file at work factor 18: encrypt, then decrypt, several times in a row without
  closing the app.

## RC2

### 3. Minisign format spike

Before writing code, read the Minisign 2 source (jedisct1/minisign 2.0.0 and go-minisign
`aead.dev/minisign` v0.4.0) and write down in this section:

- the SLH-DSA parameter set (128-bit, 32-byte public key: SHA2-128s or SHAKE-128s) and whether
  signing is the pure or pre-hash variant;
- the algorithm bytes in keys and signatures, and the secret key file layout for `minisign2.key`;
- what the global signature over the trusted comment uses;
- three test vectors per algorithm (key, message, `.minisig`/`.minisig2`) made with `minisign`
  on the Mac, kept under `agepony-core/src/test/resources/minisign/` and shared with iOS.

Classic Minisign, for reference: public key `Ed` + key id (8) + Ed25519 key (32), base64 under an
untrusted comment. Secret key `Ed` `Sc` `B2` + scrypt salt (32), opslimit (8), memlimit (8), then
key id, secret key and BLAKE2b checksum XORed with the scrypt output. Signature `ED` (BLAKE2b-512
pre-hash, the default) or `Ed` (legacy, whole file), key id, 64-byte signature, then the trusted
comment and a global signature over signature + comment. Verify the spike against this too.

### 3. Minisign format spike: answers (2026-12-18)

Read from the C source of jedisct1/minisign at tag 2.0.1 (commit b9f8a10, 2026-12-08):
`src/minisign.c`, `src/minisign.h`, `src/slh-dsa.h`. 2.0.0 came out on 2026-12-04. go-minisign
was not read; it stays a cross-check for the vectors.

Algorithm:

- SLH-DSA-SHA2-128s (FIPS 205, category 1). Public key 32 bytes (PK.seed, PK.root), secret key
  64 bytes (SK.seed, SK.prf, PK.seed, PK.root), signature 7856 bytes. The same sizes as
  Ed25519's 32 and 64, and minisign stores both kinds in the same structures.
- Pure SLH-DSA, not the pre-hash variant, with the context string `minisign` (8 bytes).
- Hedged: 16 random bytes go in with each signature, so two signatures of one file differ.
  Vectors can be verified, not reproduced byte for byte.
- A key pair comes from a 48-byte seed (SK.seed, SK.prf, PK.seed); the root is computed.

What is signed:

- SLH-DSA (`SL`): SHA-256 of the file (32 bytes) followed by the trusted comment's bytes, no
  separator. One signature covers both. There is no global signature line.
- Ed25519 pre-hashed (`ED`, the default): Ed25519 over BLAKE2b-512 of the file. Then a global
  signature: Ed25519 over the 64-byte signature followed by the trusted comment's bytes.
- Ed25519 legacy (`Ed`): Ed25519 over the whole file, same global signature. `minisign -V`
  refuses these unless it is told to allow them; `-l` makes one.

Bytes, all base64 on one line under an `untrusted comment: ` line:

- Public key, 42 bytes: algorithm (2) + key id (8) + key (32). Algorithm is `Ed` or `SL`. The
  comment minisign writes is `minisign public key <ID>` or `minisign2 public key <ID>`, the id
  as 16 upper-case hex digits of the little-endian number.
- Secret key, 158 bytes: algorithm `Ed` or `SL` (2) + KDF `Sc`, or two zero bytes for no
  password (2) + checksum `B2` (2) + scrypt salt (32) + opslimit (8, LE) + memlimit (8, LE) +
  key id (8) + secret key (64) + checksum (32). The checksum is BLAKE2b-256 over algorithm, key
  id and secret key. With a password, the last 104 bytes (key id, secret key, checksum) are
  XORed with 104 bytes of scrypt output; a wrong password shows as a checksum mismatch. Without
  one, an SLH-DSA key's checksum is checked and an Ed25519 key's is not (old unencrypted
  Ed25519 keys have none). Default comments: `minisign encrypted secret key`,
  `minisign2 encrypted secret key`.
- Signature: algorithm (2) + key id (8) + signature. 74 bytes for Ed25519 (`ED` or `Ed`),
  7866 for SLH-DSA (`SL`). Next line `trusted comment: <text>`. For Ed25519 a last line with
  the base64 global signature (64 bytes); for SLH-DSA nothing more.
- The signature's algorithm has to match the key's kind and its key id the key's, or
  verification stops before any cryptography.
- Trusted comment: printable text on one line, at most about 8170 bytes. Default
  `timestamp:<unix>` TAB `file:<basename>` TAB `hashed`; the legacy format leaves `hashed` off.
  The separators are tabs, not spaces (the plan above wrote spaces).
- Default untrusted comment on a signature: `signature from minisign secret key`, or
  `signature from minisign2 secret key`.
- File names: `minisign.pub`, `minisign.key`, `<file>.minisig`; `minisign2.pub`,
  `minisign2.key`, `<file>.minisig2`.

The password KDF is the problem:

- minisign encrypts a secret key with libsodium's scrypt at the SENSITIVE limits (opslimit
  33554432, memlimit 1073741824), which works out to N = 2^20, r = 8, p = 1: one 1 GiB block. It
  only goes lower when the computer making the key can't allocate that.
- Android runs scrypt on the Java heap (512 MiB at most with largeHeap), so a `minisign.key`
  made on a computer with its password can't be opened on Android as things stand. The limits
  are stored in the key file, so a key AgePony writes at a lower setting opens in minisign.
  iOS allocates outside a managed heap, but 1 GiB is still a large ask on older iPhones.
- A key made with `minisign -G -W`, or stripped with `minisign -C -W`, has no KDF and imports
  anywhere.
- Decided 2026-12-18: Android gets a small native (C) scrypt so these keys open on phones with
  enough memory, refusing cleanly when the allocation fails. Android releases stay on the plain
  build path: the Android build isn't reproducible, so no Docker harness comes with it.
- Decided 2026-12-18: a password-protected `minisign.key` that AgePony exports uses the
  passphrase work factor from Settings (default 2^18), written into the file as libsodium
  limits so minisign opens it.

Sizes for item 6: the paper backup of an SLH-DSA key needs the 48-byte seed and the 8-byte key
id (56 bytes); an Ed25519 key needs its 32-byte seed and the key id (40 bytes).

Not checked yet: that BouncyCastle 1.79's `slhdsa` package takes a context and a caller-given
16 random bytes (RC3); CryptoKit's SLH-DSA on iOS 26 (RC3).

Vectors: made with `minisign` 2.0.x on the Mac into `agepony-core/src/test/resources/minisign/`
(commands given 2026-12-18). Per algorithm: a password-protected key, a key without a password,
three messages (empty, short text, 1 MiB of bytes) signed with fixed trusted comments, and for
Ed25519 one legacy signature.

Vectors, state on 2026-12-18: made with minisign 2.0.1 and checked against the notes above
with an independent script: both key layouts, the unencrypted keys' checksums, and all five
Ed25519 signatures with their comment signatures. The two password keys were made with a
password other than the test one and are being remade with `agepony-test`; their scrypt output
then goes in `*.kdf-stream.hex` so unit tests don't run 1 GiB of scrypt. SLH-DSA signatures are
only parsed so far.

RC2 on Android, written so far (uncommitted, not built):

- `agepony-core/.../signing/Minisign.kt`: public keys, secret keys with and without a password,
  signatures in all three formats, Ed25519 signing and verification with the global signature,
  libsodium's choice of scrypt parameters, and the password KDF behind an interface so the app
  can run it natively. `MinisignTest` covers it against the vectors, including signing that
  matches minisign's files byte for byte.
- Core tests green on the Mac 2026-12-18 (`MinisignTest`, 19 tests).
- Second part, written 2026-12-18, not built: native scrypt (`app/src/main/cpp`, ROMix only,
  checked here against OpenSSL's scrypt up to 2^20 and the RFC 7914 vector; PBKDF2 stays in
  Kotlin through `Scrypt.deriveWith`), wired with CMake in `app/build.gradle.kts`;
  `NativeScrypt` checks the phone's free memory first and refuses with a message; the
  `MINISIGN_ED25519` identity type through every `when`; Minisign trusted signers as
  `StoredSigner` records with key type `minisign-ed25519` (and `minisign-slh-dsa`, saved now,
  checked in RC3); `MinisignKeys` for identities, export, signing and verifying with trust.
  `ScryptDeriveWithTest` and `MinisignKeysTest` cover it.
- A Minisign identity already travels in `agepony.json` (transfer, full backup) because the
  record is transferable and its consistency check is in; item 6's minisign files in the backup
  tar and the paper backup are still RC3.
- The build now needs the NDK and CMake 3.22.1. F-Droid's recipe has to name an NDK (`ndk:`)
  before a 5.4.0 tag, or its build of the tag fails.
- Second part built and its tests green on the Mac 2026-12-18 (NDK 28.2.13676358 installed by
  the build).
- Third part, the screens, written 2026-12-18, not built:
  - Identities, New: "Minisign signing key (Ed25519)" (`GenerateMinisign`).
  - Identities, Import: a pasted or picked `minisign.key` is recognised; the passphrase field
    is its password. A Minisign 2 key is refused with "can't use those yet".
  - Identity detail: save `minisign.pub`, and save `minisign.key` after the owner check and a
    password typed twice (`MinisignExportSection`). No export without a password.
  - Trusted signers: a Minisign public key pasted, or picked as a `.pub` file, is saved under a
    name. It is left out of the allowed_signers export.
  - Sign a file: Minisign keys are in the list; with one picked there is an optional trusted
    comment, the output is `<name>.minisig`, and Done shows the `minisign -Vm` line.
  - Verify a file: a `.minisig` picked as the signature is checked against your Minisign keys
    and signers. With no key of that id the screen asks for the signer's public key; a good
    signature from a pasted key offers "Add this signer". A legacy signature is held until
    "Check it anyway". A `.minisig2` reads as not checked.
- Screens built and device pass green 2026-12-18, except importing the 1 GiB password key,
  which the memory check refused on the test phone (4 GB plus 4 GB extended RAM: 1024 MB
  needed, 895 MB reported free).
- Fourth part, written 2026-12-18 after that pass, not built:
  - The memory rule (`NativeScrypt.fits`): Android's "free" figure leaves out what it can take
    back from background apps, so the block no longer has to be wholly free. It may be at most
    two fifths of the phone's memory and half of it has to be free. Unproven on a device until
    the 1 GiB import is tried again; if Android closes the app instead, the rule is too loose.
  - Added to RC2 on request: signing text with a Minisign key (Sign text, with the trusted
    comment field; Verify text takes a pasted `.minisig`), and `.minisig` / `.minisig2` in batch
    verify. `BatchPairing` now pairs X with X.sig, X.minisig and X.minisig2, one row per
    signature. In a batch a signature from a key that isn't in the vault, a legacy one and a
    Minisign 2 one are notes that say to verify the file on its own, not failures.

Device pass for RC2 (Android):

- Make a Minisign key; sign a file with the default comment and with a typed one; check both on
  the Mac with the `minisign -Vm` line the Done screen shows.
- Save `minisign.pub` and `minisign.key`; on the Mac sign with that `.key` (`minisign -S -s`),
  then verify that signature in AgePony: "Signed by" with the key's name.
- Import `ed-pw.key` from the vectors with `agepony-test` (the 1 GiB key), then with a wrong
  password; import `ed-nopw.key`; try `slh-nopw.key` (refused, "can't use those yet").
- Verify `short.txt` with `short.txt.minisig` before adding any signer: asked for the key; paste
  the line from `ed-nopw.pub`; valid, unknown signer; add the signer; verify again: named.
- Verify with `short.txt.legacy.minisig` (held, then "Check it anyway"), with the wrong file
  (invalid), and with `short.txt.minisig2` after adding `slh-nopw.pub` as a signer (not checked).
- Trusted signers: add `ed-nopw.pub` from a file and by pasting; export allowed_signers and see
  no Minisign line in it.
- An SSH `.sig` still verifies as before.

### 4. Minisign keys and signatures (Ed25519)

- Core: `agepony-core/.../signing/Minisign.kt` parses and writes public keys, secret keys and
  signatures, signs (pre-hashed by default), verifies both `ED` and `Ed`, and checks the trusted
  comment's global signature. BLAKE2b from BouncyCastle (already a dependency). scrypt for the
  secret key from the existing scrypt code, with the memory guard.
- New identity type `MINISIGN_ED25519` (`@SerialName("minisignEd25519")`), signing only, not a
  recipient. Made in the app, or imported from a `minisign.key` with its password.
- Export the public key as `minisign.pub` and the secret key as a password-protected
  `minisign.key`, so the same key works with `minisign` on a computer.
- Trusted signers: a Minisign public key (pasted, scanned or from a `.pub`) can be saved as a
  signer, like an SSH key today.
- Sign a file: choosing a Minisign key writes `<file>.minisig` with a trusted comment
  (`timestamp:<unix> file:<name>` by default, editable). Verify a file: a `.minisig` next to the
  file, or picked, is checked against saved signers or a pasted key, and shows the trusted
  comment.
- Out of scope here: Minisign signatures inside encrypted files. The signature stanza stays SSHSIG.

Check: every vector from item 3; a file signed in AgePony verifies with `minisign -V` on the Mac
and the reverse; a wrong password on import; a tampered trusted comment fails.

- Fifth part, written 2026-12-18 after the text-signing pass, not built. Reported from the
  device: Verify text asked for a pasted public key when the key was already stored, and the
  screen should offer stored keys.
  - When no stored key has the signature's key id, the verify screens (file and text) now list
    the vault's Minisign keys, own keys first, each with its key id. Picking one tries it
    whatever its id (`checkKeyId = false` in core; the key id is a label, not signed), and
    the name comes from whichever stored key holds the same key bytes. A picked key that
    didn't sign gives "The key you picked didn't make this signature", not a failed verdict.
  - A public key can also be chosen from a `.pub` file there, as well as pasted.
  - A pasted key that the vault already holds now reads as trusted under its name.
  - The stored key was never mismatched: see the sixth part.

- The 1 GiB password key imports on the 4 GB test phone with the looser memory rule (device
  pass 2026-12-18).
- Sixth part, written 2026-12-18 from a screenshot of Verify text, not built. The "stored key
  not used" report was the form, not the matching: the signature had been pasted into the
  Signed text field, the signature field's label only named SSH, and Verify stays off while
  the signature field is empty, so the check never ran. Changes to Verify text:
  - The signature field is labelled "Signature (SSH or Minisign)".
  - A signature pasted into the text field is recognised, with a line saying where it goes and
    a button that moves it.
  - With a Minisign signature in the signature field the form says, before Verify, which
    stored key it will be checked with, or lists the stored Minisign keys to pick from.

## RC3

### 5. Minisign 2 keys and signatures (SLH-DSA)

- Core: SLH-DSA from BouncyCastle 1.79 (`org.bouncycastle.pqc.crypto.slhdsa`) with the parameter
  set from item 3; confirm 1.79 has it, else move to the first release that does.
- New identity type `MINISIGN_SLHDSA` (`minisignSlhDsa`), signing only. Files are
  `minisign2.pub`, `minisign2.key`, `<file>.minisig2`.
- Signing is slower than Ed25519: sign off the main thread with the existing progress row.
  Signatures are around 8 KB to 10 KB, fine for files and too long for a QR code, so the public
  key keeps the QR and the signature doesn't get one.
- Making a new Minisign key offers both, SLH-DSA first, with a line that `minisign` 0.12 and
  older can only check Ed25519.

Check: vectors from item 3 both ways with `minisign` 2.0.0 on the Mac.

### 6. Minisign keys in backups, paper and transfer

- Key transfer and the full backup file carry both new types in `agepony.json`. Readers older
  than 5.4.0 skip records they don't know, which the 5.3.0 reader already does.
- `identities.txt` leaves them out (age can't use them); the backup tar gets `minisign/<name>.key`
  and `.pub` files in minisign's own format.
- Paper backup: Ed25519 Minisign keys yes; SLH-DSA keys yes too (the seed form is small).
  Confirm the seed size in item 3.

### RC3 as written so far (2026-12-18, Android)

- Item 5: BouncyCastle 1.79 has what is needed: `SLHDSASigner` takes `ParametersWithContext`
  (context `minisign`) around `ParametersWithRandom` (hedged), and `SLHDSAKeyPairGenerator` reads
  SK.seed, SK.prf and PK.seed from its random in that order, so a 48-byte seed rebuilds a key.
  No library bump. `Minisign.signSlhDsa`, `sha256`, `generateSlhDsa`, `slhDsaFromSeed`; `verify`
  checks `SL` signatures (a changed trusted comment is a bad signature: it is inside what is
  signed). Tests against minisign's `.minisig2` vectors.
- New type `MINISIGN_SLHDSA` (`minisignSlhDsa`), signing only. Create a Minisign key offers
  Minisign 2 first, then Ed25519, with the line about minisign 0.12. Import takes `minisign2.key`.
  Export names the files by kind (`minisign2.pub`, `minisign2.key`). Text and file hints name
  `.minisig2`.
- Item 6: `KeyTransfer.Bundle.minisignFiles` writes `minisign/<name>.key` and `.pub` (no password,
  inside the encrypted transfer or backup), in transfers and backups alike; a bundle with only that
  folder still restores. Signers: `signerKeyReadable` now reads a Minisign signer's key, so
  Minisign signers no longer drop out of a transfer (they did in RC2).
- Paper: both kinds. The page holds the `minisign.key` text without a password rather than a seed
  form: two short lines, and saved as a file it works with minisign as it is. Typed back in groups,
  the lines are joined again.

- Item 8 (#23): fixtures from `ssh-keygen` 10.6p2 in `agepony-core/src/test/resources/sshmldsa`.
  The format is draft-ietf-sshm-composite-sigs-00 and was checked against them before any code
  (Python, dilithium-py and cryptography): type `ssh-mldsa44-ed25519` (no `@openssh.com`);
  public key ML-DSA-44 (1312) then Ed25519 (32); private key the two 32-byte seeds, ML-DSA first
  (FIPS 204 KeyGen_internal); signature ML-DSA-44 (2420) then Ed25519 (64); both sign
  M' = "CompositeAlgorithmSignatures2025" || "COMPSIG-MLDSA44-Ed25519-SHA512" || 0x00 || SHA-512(M),
  ML-DSA with the label as its context. The private key file is the usual openssh-key-v1 with
  `string pub(1344) || string seeds(64) || string comment`. BouncyCastle 1.79 does it:
  `MLDSAPrivateKeyParameters(params, seed)` runs KeyGen_internal, and `MLDSASigner` takes
  `ParametersWithContext`.
- Core: `signing/MlDsa44Ed25519.kt`; SSHSig verify and sign; `OpenSSHPrivateKey.MlDsa44Ed25519`
  (checks the seeds give the public key). App: `SSH_MLDSA44_ED25519` (`sshMlDsa44Ed25519`),
  signing only, imported from its OpenSSH key file (with or without a passphrase), signs files
  and text, verifies, travels in transfers and backups. Pasting its public key as a recipient
  now says it only signs and where it belongs, instead of "unrecognized". A signer line already
  saved fine through the allowed_signers parser; it now verifies.
- Device pass 2026-12-18: checks 1 to 7 green. Found then: picking the file in Verify a file
  opened the signature picker at once with nothing saying what it wanted. Now a step screen sits
  between them ("Step 1 of 2: the file", "Step 2 of 2: its signature", the file's name, and
  "Choose the signature…", which opens the picker only when tapped). A signature that fails to
  read goes back to that step, not to the start. Android only: iOS already shows both rows.
- Added 2026-12-18 after RC3 was committed: making `ssh-mldsa44-ed25519` keys in the app, on
  both platforms, and saving them as ssh's two files: `id_mldsa44_ed25519.pub` and the private key
  file, always locked with a passphrase after the in-app prompt (bcrypt_pbkdf, 16 rounds,
  AES-256-CTR, as ssh-keygen writes it; `OpenSSHKeyWriter`). Android goes in as an RC3 follow-up,
  tested with the iOS RC3 pass.
- iOS: CryptoKit (iOS 26) has ML-DSA-65 and -87 only, and no SLH-DSA (Apple's platform security
  guide). Decided 2026-12-18: vendor PQClean's `clean` ML-DSA-44 and SPHINCS+-SHA2-128s (CC0) as a
  C target in AgePonyCore. Checked in C before use: ML-DSA-44 from the seed gives ssh-keygen's
  public key and verifies its signature with the label as context; SPHINCS+ needs one change to be
  SLH-DSA here (FIPS 205 reads the FORS indices from the digest most significant bit first;
  SPHINCS+ 3.1 read them least significant first), after which minisign's `.minisig2` vectors
  verify. The 48-byte seed gives minisign's key, `PK.seed || PK.root`.

## RC4

### 7. Strings

All new strings from RC1 to RC3 into de, es, fr, it, pt-BR, ru, zh-Hans, uk, fa, ar,
multi-agent, same wording as iOS for the same screens, `tools/check_strings.py` at 0 problems on
the new keys. "Minisign" stays untranslated.

## Added 2026-12-17 (item 8 is in RC3, item 9 in RC1, both placed 2026-12-18)

### 8. OpenSSH `ssh-mldsa44-ed25519` keys (#23)

The issue says OpenSSH 10.6 turns on the hybrid post-quantum key type `ssh-mldsa44-ed25519`, and
that AgePony shows such a key as "line could not be read". A second user confirmed the same on
the issue the same day.

Decided 2026-12-17: signing only, in 5.4.0. AgePony imports these keys, signs with them and
verifies signatures made with OpenSSH. It does not encrypt to them: this is a signature
algorithm, and age's SSH recipients exist only for Ed25519 and RSA. The reply on the issue says
so.

Not looked at yet:

- Which library does ML-DSA-44 here, and the exact key and signature encoding OpenSSH uses.
- Fixtures made with a current `ssh-keygen`, so signatures are checked both ways as the
  Ed25519 and RSA ones are.
- Whether iOS 5.4.0 carries it too (this plan calls 5.4.0 the same release on both).
- Which RC it goes in.

AgePony Desktop has the same request as its #6, where it waits on the `ssh-key` crate.

### 9. Passphrase files refused for lack of memory (email report)

A user encrypted an 800 KB file with a passphrase and could not decrypt it: AgePony said about
30 MB of memory was missing, on a phone with 400 GB of storage free. The user took the message
to be about storage.

Read in the code at `5ece5ac`: before scrypt runs, `FileEncryptor` checks that the memory scrypt
needs at the file's work factor, plus `SCRYPT_HEADROOM` (32 MiB), fits in the free Java heap
(`maxMemory - (totalMemory - freeMemory)`). At work factor 18 that is 256 MiB plus the headroom,
whatever the file's size. `largeHeap` is on. So the check depends on how much of the app's heap
is in use at that moment, and the message does not say that it means the app's memory.

Decided 2026-12-17: fixed in the next Android update, whichever version that is. Both the check
and the wording change. How the check changes is open:

- Whether collecting garbage before measuring is enough.
- Whether a phone whose large heap is under 288 MiB can open a work factor 18 file at all with
  scrypt on the Java heap.
- The message has to say this is the app's working memory, not storage, and what to do.

Not reproduced on a device. The user was told to close AgePony fully, open it again and decrypt
first, and was asked for the version, the phone model and the exact message. No answer yet.

### Follow-ups, 2026-12-18

- Item 8: the reporter asked on the issue for encrypt-only with age and sign-only with SSH. That is how the app
  already works; answered there. No change to the item.
- Item 9: the user wrote back without the version, phone model or message text. He says the phone has 12 GB of
  RAM with 60 percent in use and asks what the peak is. Answered: the limit is the app's own heap, and the peak
  is the one 256 MiB block. Asked again for the three details.
- The same email has two sentences that may say an encrypted file becomes readable when its extension is
  changed back, tried on a .txt. It may only mean the decrypted file needed its extension restored. He was asked
  for exact steps and a test file. Nothing is known until he answers.
- Item 9, 2026-12-19: the same email says his tests ran on Android 17. That is the Android version;
  the AgePony version, phone model and message text are still not given. 5.4.0 (released
  2026-12-19 on GitHub) carries the fix; he gets told so.

## Out of scope

- Minisign signatures inside encrypted files (the signature stanza stays SSHSIG).
- Minisign keys on hardware: neither the Keystore nor security keys do Ed25519 or SLH-DSA here.
- signify compatibility beyond what Minisign already shares with it.

## Open questions

- Item 3 is answered above; the 1 GiB key question is decided there (native scrypt on Android).
- Native scrypt: the NDK and CMake wiring in `agepony-core` or `app`, which ABIs ship, and
  whether passphrase files move to it too (that would also settle item 9's small-heap case).
  To settle when item 4 starts.

## Release

Same steps as 5.3.0: GitHub release with the rotated-signer APK, F-Droid from the tag, Play
bundle by hand, What's new `24.txt` in eleven locales.
