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
| 1. Use a plugged-in security key when NFC is off | #10 | RC1 | Planned |
| 2. Say which part of a key leaves the key | #10 | RC1 | Planned |
| 3. Minisign format spike: pin Minisign 2's exact format | Needed by 4, 5 | RC2 | Planned |
| 4. Minisign keys and signatures (Ed25519, `.minisig`) | Email request, 2026-12-14 | RC2 | Planned |
| 5. Minisign 2 keys and signatures (SLH-DSA, `.minisig2`) | Email request, 2026-12-14 | RC3 | Planned |
| 6. Minisign keys in backups, paper and transfer | Needed by 4, 5 | RC3 | Planned |
| 7. New strings in all eleven languages | Every release | RC4 | Planned |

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

## Out of scope

- Minisign signatures inside encrypted files (the signature stanza stays SSHSIG).
- Minisign keys on hardware: neither the Keystore nor security keys do Ed25519 or SLH-DSA here.
- signify compatibility beyond what Minisign already shares with it.

## Open questions

- Item 3 answers decide the details of 5 and 6; nothing in RC3 is fixed until then.

## Release

Same steps as 5.3.0: GitHub release with the rotated-signer APK, F-Droid from the tag, Play
bundle by hand, What's new `24.txt` in eleven locales.
