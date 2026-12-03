# AgePony 5.2.0 plan (Rev 3)

Started Oct 29 2026. Rev 2 (Oct 31): 5.1.1 is folded in and never ships on its own. Everything
built for it (six languages, the language picker, fastlane, the onboarding identity step) ships as
5.2.0. One RC at a time: the next RC's work doesn't start until the current one is built and
tested on device.

Rev 3 (Dec 2): 5.1.2 went out on Dec 1 from the `v5.1.0` tag as versionCode 19 (branch
`release/5.1.2`, the #19 stanza fix), so 5.2.0 is versionCode 20 and its What's new is `20.txt`.
A working YubiKey with USB-C and NFC is on hand, which unblocks item 1. Android 5.2.0 now matches
iOS 5.2.0 feature for feature apart from iPad: batch re-encrypt, batch verify and the hardware key
protection row move in from "a later release" (items 8 to 10). Writing the v2 tag stanzas lands
here too (item 11).

## Status

| Item | State |
| --- | --- |
| 0a. Six languages, live language picker, fastlane and screenshot tooling | Done, RC1 (`4ea469f`, built and device-tested as 5.1.1 RC1). |
| 0b. Onboarding identity step (generate any kind, import, receive, paper restore) | Done, RC2 (`c4a5ae1`). |
| 1. YubiKey PIV over USB-C | Done, RC4. Device pass Dec 2 on a YubiKey over USB-C and NFC, legacy and v2 stanzas. |
| 2. FIDO security keys over USB-C | Done, RC4. Android only. Device pass Dec 2. The PIN path over USB-C was not triggered: a YubiKey signs non-resident credentials on touch alone. |
| 3. Security keys when signing while encrypting | Done, RC3 (built and device-tested Dec 2). |
| 4. Sign text | Done, RC3 (built and device-tested Dec 2). |
| 5. More than one "Also encrypt to" key | Done, RC3 (built and device-tested Dec 2). |
| 6. Hide file name | Done, RC3 (built and device-tested Dec 2, real name restored through the peek in section 6). |
| 7. Files that start with a zero block fail to decrypt | Fixed in RC3 on Android and iOS. |
| 8. Batch re-encrypt | Done, RC5 (built and device-tested Dec 2). |
| 9. Batch verify | Done, RC5 (built and device-tested Dec 2). |
| 10. Show what a hardware key asks for | Done, RC5 (built and device-tested Dec 2). |
| 11. Tag stanzas from age 1.4 | Reading `p256tagv2` and `mlkem768p256tagv2` is done (5.1.2, #19) and is in this tree. Writing them is the release prep switch: `TagRecipient.WRITE_VERSION` to `V2`. |

## RC breakdown

- **RC1 (done):** languages, picker, fastlane, demo seeding, screenshot script.
- **RC2:** the onboarding identity step. Build, device pass, commit.
- **RC3:** items 6, 5, 4 and 3 (encrypt-side features shared with iOS 5.2.0). Strings for the RC
  translated into all six languages with several agents, then the checker.
- **RC4:** item 2 (FIDO over USB-C) and item 1 (YubiKey PIV over USB-C), sharing one USB attach
  listener and permission flow.
- **RC5:** items 8, 9 and 10, the iOS 5.2.0 RC2 features on Android.
- **Release prep:** item 11's write switch; What's new `20.txt` in seven languages grows with each RC; screenshots with
  `bundle exec fastlane screenshots` on an Android 13+ emulator; listing and screenshots with
  `fastlane metadata`; the translated 5.1.0 What's new (`18.txt`) can go up any time with
  `fastlane whats_new version_code:18`; GitHub release notes; signed APK and Play bundle.

---

## 1. YubiKey PIV over USB-C

Moved from 5.1.0 (see `AgePony_5.1.0_Plan.md` section 2 for the full write-up): a USB CCID
transport next to NFC behind the existing `Piv.Card` transceive closure, one prompt for both
("Hold your YubiKey to the phone or plug it in"), reusing PGPony Android's `UsbCcidCardTransport`
and `UsbCardConnection`.

A YubiKey with USB-C and NFC is on hand since Dec 2, so this gets a real-hardware pass in RC4.

## 2. FIDO security keys over USB-C

**Source:** our own planning, Oct 29 2026. 5.1.0 left this as open question Q4.

Today the `sk-ssh-ed25519` and `sk-ecdsa-sha2-nistp256` identities (enrol, sign) only talk to a
key over NFC (`security/nfc/SecurityKeyTransport.kt`, CTAP2 over ISO-DEP). A key plugged into
the USB-C port should work the same way.

### 2.1 Shape

CTAP2 itself doesn't change: `Ctap2`, `Cbor`, `CoseKey` and `PinProtocolV1` in `agepony-core`
already build and parse every message. What's new is a second transport that carries the same
CBOR request and response bytes, and a prompt that offers both: "Hold your security key to the
phone or plug it in". Whichever arrives first wins.

### 2.2 Android

- **CTAPHID transport** (FIDO CTAP 2.1, section 11.2). New `security/usb/CtapHidTransport.kt`:
  64-byte HID reports over the interrupt IN and OUT endpoints; `CTAPHID_INIT` on the broadcast
  channel `0xFFFFFFFF` with an 8-byte nonce to get a channel ID; `CTAPHID_CBOR` (0x10) carrying
  the CTAP2 command; init packet plus continuation packets (sequence 0 to 127) both ways;
  `CTAPHID_KEEPALIVE` (0x3B) handled while the user is asked to touch the key; `CTAPHID_CANCEL`
  when the prompt is dismissed; `CTAPHID_ERROR` mapped into the existing `UserMessage` errors.
- **Finding the key:** match HID interfaces (class `0x03`) and confirm the FIDO usage page
  `0xF1D0` from the report descriptor, rather than a vendor list, so any FIDO2 key works (YubiKey,
  Token2, Nitrokey, SoloKeys). `device_filter.xml` for attach intents, `UsbManager.requestPermission`
  on attach, `android.hardware.usb.host` declared `required="false"`.
- **Same safety rules as NFC:** the response reader is bounded the same way (5.1.0 L-11 caps), a
  lost reply is never answered by resending clientPIN or getAssertion (`NfcResendPolicy` becomes a
  transport-neutral resend policy), and USB is listened for only while a security-key prompt is
  open.
- **Prompt:** `SecurityKeyService` takes a transport chooser instead of opening NFC directly. The
  PIN step (CTAP 0x36 and the clientPin handshake) is unchanged and runs over whichever transport
  answered.
- **Touch:** over USB the key needs a touch for user presence (over NFC the tap is the presence).
  The prompt says so while keepalives report `UPNEEDED`.
- **Share both transports with item 1** where they overlap: one USB attach listener and one
  permission flow serve PIV (CCID) and FIDO (HID).

### 2.2a As built (RC4, Dec 2)

- `agepony-core` `usb/`: `Ccid.kt` and `CcidExchange.kt` (the smart card framing and conversation,
  same code as PGPony Android's), `CtapHid.kt` (CTAPHID packets, reassembly, the channel with its
  INIT nonce check, keepalives, cancel and bounds, and the report-descriptor usage page check),
  `UsbLink.kt` (the one exception type). All pure Kotlin with JVM tests.
- App `security/usb/`: `UsbKeys` (find a key, ask Android's permission), `UsbCcidCard` (PIV),
  `CtapHidTransport` (FIDO), `UsbKeyFilter` (which devices are worth a permission dialog),
  `UsbKeyState` (the touch-needed flag the working line reads).
- `SecurityKeyLink` races the NFC tap against a plugged-in key for FIDO; `YubiKeyBroker.withCard`
  does the same for PIV. Whichever arrives first is used.
- Two differences from 2.2. No `device_filter.xml` and no attach intent: the device list is polled
  only while a key prompt is open, so plugging in a keyboard or headset never offers AgePony.
  And `NfcResendPolicy` keeps its name: nothing is ever resent over USB (a failed transfer means
  the key is gone), so there is no shared policy to rename.
- A plugged-in device is asked about only if all its interfaces are HID, smart card or vendor
  class and one HID interface isn't a boot keyboard or mouse. If it then turns out not to be FIDO
  it is skipped and the wait goes on, so an NFC tap still works.

### 2.3 iOS

Not possible: iOS gives apps no raw USB HID access to a security key (only the system WebAuthn
APIs, which don't produce SSHSIG). iOS stays NFC for FIDO. Say so in the iOS plan so the two
apps' notes stay honest.

### 2.4 Acceptance

- Enrol a new `sk-ssh-ed25519` identity with a key plugged into USB-C, with and without a FIDO2
  PIN set on the key.
- Sign a file with it over USB-C; the signature verifies with `ssh-keygen -Y verify -n agepony`
  and in the app.
- The same identity signs over NFC and over USB-C interchangeably.
- Unplugging mid-request gives a whole-sentence error, nothing hangs, and the prompt can be
  retried.
- Wrong PIN shows tries left; a blocked PIN gives the existing message.
- Unit tests: CTAPHID packet split and reassembly (including a response that needs continuation
  packets), INIT nonce check, keepalive handling, error frames, and the report-descriptor usage
  page check.
- Tested on real hardware: the Token2 on hand if it has a USB connector, plus any second FIDO2
  key available.

## 3. Security keys when signing while encrypting

See iOS `PLANNED_FEATURES.md` item 5. On Android `FileSigner.ENCRYPT_SIGNING_TYPES` leaves out
`sk-*`; the tap (or, with item 2, the touch over USB) goes between the hashing pass and the encrypt
pass. Needs a hashed entry point on `SecurityKeyService`.

## 4. Sign text

See iOS `PLANNED_FEATURES.md` item 5: a Sign mode on the Text screen producing an armored SSHSIG,
the matching text verify, and "Sign as" on Text encrypt. Android and iOS together.

## 5. More than one "Also encrypt to" key

See iOS `PLANNED_FEATURES.md` item 4. Android has no "Also encrypt to" setting yet, so it lands
here in the multi-key shape from the start: a list of recipient IDs applied by Files encrypt, Text
encrypt and the share sheet.

## 6. Hide file name

See iOS `PLANNED_FEATURES.md` item 6 for the decisions and the format (`agepony.com/name v1`
stanza for public-key recipients, a small tar wrapper for unsigned passphrase files, random hex
outer name or a typed one, numbered for one-file-each batches). Android mirrors it byte for byte:
`agepony-core` gets `naming/NameStanza.kt` (the iOS file already names it as its mirror) and the
named bundle, both pinned by the same test vector as iOS. A file iOS encrypts with a hidden name
must open under its real name on Android and the other way round; that is the RC3 acceptance test.

Android asks where to save before it decrypts, so the real name has to be known before the save
picker opens. The decrypt flow reads the header and the first payload chunk first
(`Age.peekStream`, `NamedBundle.peekName`) and offers the real name in the picker. Hardware
identities are skipped there so a peek never costs a second tap; for those files the picker offers
the outer name and the document is renamed after the decrypt, which works only where the provider
supports rename. RC3 device pass found the rename-only version didn't restore the name.

## 7. Files that start with a zero block fail to decrypt

Found while porting the named bundle (Oct 31). Every decrypt runs the plaintext through the signed
bundle sink, which sniffs the first 512 bytes for a tar header. An all-zero first block parsed as
the tar end marker, so the sink took the file for a bundle and then failed it as damaged; nothing
was written. Disk images (ISO files open with 32 KiB of zeros) and some other binary formats hit
it. Same code on iOS.

Fix, both platforms: an end marker as the very first block means "not a bundle", so the sink
passes the plaintext through. The named bundle sink gets the same rule. Regression tests on both:
512 bytes, 1 KiB and 32 KiB of zeros before data, an all-zero file, uneven write sizes, and the two
sinks chained as the passphrase decrypt chains them.

## 8. Batch re-encrypt

iOS 5.2.0 item 2 on Android. "Upgrade files to quantum-safe" already took several files and a
destination folder, so this adds what it lacked.

- **Folder pick.** "Choose a folder of files…" walks the folder for `.age` files, subfolders
  included, skipping hidden entries. At most 5000 files and 32 levels (`BatchWalk`); a folder over
  the limit is cut and the screen says so. The count and total size show before anything runs.
- **Output.** Into the destination folder, with the same subfolders made there (`SafTree.Mirror`).
  Documents are always created new, so an original is never replaced.
- **One at a time** through `BatchRunner`, as before. "Stop after this file" lets the file in hand
  finish and leaves the rest untouched.
- **Results** on the shared list (`BatchResultList`): a count line, an "Only show failed" switch,
  one row per file with the sentence the single flow would show. "Retry failed" goes back to the
  first step with only those files, the identity and destination kept and the passphrase asked for
  again. Nothing about a run is kept after the screen closes.
- **YubiKey files.** In a run of several they are skipped and listed ("Needs a YubiKey. Upgrade
  this one on its own."), decided from the header without a tap. A run of one file asks for the
  tap as before.
- **Keystore keys that ask for a prompt** have a 30 second window, so a long run prompts again
  when it lapses and carries on.
- A file is still held in memory while it is re-encrypted. One that doesn't fit fails with its
  own sentence and the run continues.

**Different from iOS.** The target is still one of your quantum-safe identities, not a free
choice of recipients. Open question for a later release, not RC5.

**Tests.** `BatchTest`: runner order, a failure mid-run, stop after the current item, results
reported as they arrive; the walk with nested folders, hidden entries, a loop and the two limits.

**Device.** A folder with a subfolder holding X25519, quantum-safe, hardware key, passphrase,
hidden-name and damaged files, plus one YubiKey file. The damaged file fails, the YubiKey file is
skipped, the rest land in the destination with the subfolder made, and open with `age -d`. Retry
failed with a second passphrase. Stop part way through a larger run.

## 9. Batch verify

iOS 5.2.0 item 3 on Android. The single flow (file, then its `.sig`) is unchanged. Under it:
"Choose several files…" (files and their `.sig` files picked together) and "Choose a folder…".

- **Pairing** (`BatchPairing`): `X` with `X.sig` in the same folder. An exact name wins; a single
  file differing only by case is taken; two such files leave the signature unplaced.
- **Rows**: signed by a trusted signer or one of your own keys, valid from an unknown key (with
  "Add this signer…" on the row, which then re-checks the rows that key signed), valid but not
  trusted by its entry, failed with the reason, "No signature found.", "Signature with no file.".
  An `.age` file with no `.sig` says its inner signature is checked on decrypt; nothing is
  decrypted here.
- No private key is used, so there is no prompt. Same stop button and results list as item 8.
  There is nothing to retry.

**Tests.** `BatchTest` pairing cases: the plain pair, a lone file and a lone signature, two files
with one signature, exact over case-only, a single case-only match, an ambiguous one, pairing
kept inside a folder.

**Device.** A folder of 10 files signed on the Mac with `ssh-keygen -Y sign -n agepony`, one
edited after signing. Before the signer is added: nine valid from an unknown key, one failed. Add
the signer from a row: the nine turn into "Signed by" with the name.

## 10. Show what a hardware key asks for

iOS 5.2.0 item 1 on Android. The Keystore reports this for an existing key (`KeyInfo`), so
nothing is added to the vault and keys made before 5.2.0 show their row too.

- **Identity detail** for a hardware signing key or hardware decryption key: a "Protection" block
  and a "Stored in" row (StrongBox, TEE or software).
  - No prompt: opens with the vault, not affected by fingerprint or face changes.
  - Asks each use: fingerprint, face or screen lock; not affected by biometric changes; removing
    the screen lock destroys it.
  - Tied to current biometrics: adding a fingerprint or face destroys it. Only a signing key made
    with the prompt on Android 10 or earlier lands here, since from Android 11 the key also
    accepts the screen lock and is bound to that.
  - Gone: Android removed it (the screen lock was removed). Delete is already on the screen.
- **Identity list**: a one-line caption on keys tied to current biometrics and on keys that are
  gone.
- **Generate**: the hardware signing key form now shows the screen lock warning the decryption
  key form already had.
- **Help**, "How AgePony protects your files": one entry on hardware keys and what removes them.

**Tests.** `KeystoreProtectionTest`: the kind for each combination `KeyInfo` can report, and which
kinds the list flags.

**Device.** One hardware decryption key with the prompt and one without, one hardware signing key
with the prompt: each detail shows the right block and where the key is stored.

## Credit

User reports by email and GitHub issues by number. No personal names in anything shipped or
committed.
