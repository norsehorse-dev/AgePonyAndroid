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
| 3. Minisign format spike: pin Minisign 2's exact format | Needed by 4, 5 | RC2 | Planned |
| 4. Minisign keys and signatures (Ed25519, `.minisig`) | Email request, 2026-12-14 | RC2 | Planned |
| 5. Minisign 2 keys and signatures (SLH-DSA, `.minisig2`) | Email request, 2026-12-14 | RC3 | Planned |
| 6. Minisign keys in backups, paper and transfer | Needed by 4, 5 | RC3 | Planned |
| 7. New strings in all eleven languages | Every release | RC4 | Planned |
| 8. `ssh-mldsa44-ed25519` keys: import, sign, verify | #23 | RC3 | Planned (placed 2026-12-18; iOS 5.4.0 carries it too) |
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

## Out of scope

- Minisign signatures inside encrypted files (the signature stanza stays SSHSIG).
- Minisign keys on hardware: neither the Keystore nor security keys do Ed25519 or SLH-DSA here.
- signify compatibility beyond what Minisign already shares with it.

## Open questions

- Item 3 answers decide the details of 5 and 6; nothing in RC3 is fixed until then.

## Release

Same steps as 5.3.0: GitHub release with the rotated-signer APK, F-Droid from the tag, Play
bundle by hand, What's new `24.txt` in eleven locales.
