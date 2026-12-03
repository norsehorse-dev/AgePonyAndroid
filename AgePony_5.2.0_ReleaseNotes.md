# AgePony 5.2.0

A feature release. It follows 5.1.2 and includes everything planned for 5.1.1, which never
shipped on its own. Your existing files, keys and vault are not changed.

## New

- **Seven more languages.** German, Spanish, French, Italian, Brazilian Portuguese, Russian and
  Simplified Chinese, in the app and on the store listing. Settings, Language switches at once
  without a restart, and the first setup screen asks too.
- **Hide file name.** A switch on Encrypt. The file is saved under a random name, or one you
  type, and the real name goes inside the encrypted file: in an encrypted header stanza for key
  recipients, in a small wrapper for passphrase files. Decrypt puts the real name back. Plain
  `age -d` still opens the file.
- **Sign text.** Sign text on its own and verify a text signature, next to Sign a file.
- **Security keys can sign while you encrypt.** "Sign as" on Encrypt now takes a FIDO security
  key identity as well as the other signing keys.
- **YubiKeys and security keys over USB-C.** A YubiKey with an age-plugin-yubikey identity
  decrypts plugged in as well as held to the phone, and a FIDO security key enrolls and signs
  plugged in. Android asks once whether AgePony may use the key. NFC works as before, and the
  prompt offers both.
- **Upgrade a whole folder to quantum-safe.** "Upgrade files to quantum-safe" takes a folder,
  subfolders included, and makes the same subfolders in the destination. It shows the count and
  size first, can stop after the current file, and ends on a list of what was done, what failed
  and what was skipped, with "Retry failed" for a second passphrase. Originals are never
  replaced. In a run of several files, one that needs a YubiKey is skipped and listed.
- **Verify many signatures at once.** Pick files together with their `.sig` files, or a folder.
  `X` is checked against `X.sig` in the same folder and every file gets its own verdict. A valid
  signature from an unknown key can be added as a signer from its row.
- **Hardware keys show what they ask for.** A hardware key's page has a Protection block: no
  prompt, a fingerprint, face or screen lock on use, or tied to the fingerprints set up now. It
  says what destroys the key and where it is stored (StrongBox or TEE). The identity list flags
  a key that a fingerprint change would destroy and one Android has already removed.
- **More than one "Also encrypt to" key.**
- **Setup can create or bring in any kind of key.** Generate any type, import, receive from
  another phone or restore a paper backup, from the first run.

## Changed

- **Files encrypted to a hardware key or tag recipient now use the age 1.4 stanzas.** AgePony
  writes `p256tagv2` and `mlkem768p256tagv2` for `age1tag1...` and `age1tagpq1...` recipients, as
  the age specification now requires. The other side needs age 1.4, AgePony 5.1.2 or later, or a
  plugin updated for them. AgePony still opens files with the older stanzas, and keys do not
  change (#19).

## Fixed

- A file whose contents start with a block of zeros, such as a disk image, failed to decrypt as
  a damaged signed bundle. It decrypts again.

## Tests

- The USB CCID and CTAPHID framing, the folder walk, the signature pairing and the batch runner
  have their own unit tests. The age 1.4 interop tests still pass with AgePony writing v2.

## Verification

- Signing certificate, SHA-256:
  `1B:28:44:FA:FC:B9:B1:71:97:B8:8E:AD:54:E4:22:79:56:1C:D4:F9:A3:3E:C8:F1:E8:0A:AD:DA:9A:06:83:58`
- SHA-256 of `AgePony-5.2.0-foss.apk`:
  `dffb250f0cfd63f6696748539f24f2ec32c2dcb102c28cbba7db36a6888357d8`
