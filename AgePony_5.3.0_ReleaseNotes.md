# AgePony 5.3.0

A feature release. It follows 5.2.1. Your existing files, keys and vault are not changed, and
files made by 5.3.0 still open with plain `age`.

## New

- **Encrypt a whole folder.** Pick a folder on Encrypt and it goes into one `.age` file with its
  subfolders kept. Inside is an ordinary tar, so `age -d | tar -x` opens it on a computer. A
  folder can hold up to 50,000 files and 32 levels.
- **Unpack to a folder on decrypt.** When a decrypted file is a folder archive, AgePony offers
  "Unpack to a folder" or "Save the .tar" before anything is written. Long paths are read and
  written the same way on Android and iPhone.
- **Hybrid YubiKey keys.** A quantum-safe `age1tagpq1...` identity made by age-plugin-yubikey
  0.6.0 decrypts, over NFC or USB-C (#10).
- **Import an identity from a file.** Import identity takes a key file from storage, including
  one encrypted with a passphrase (`age -p`) (#18).
- **FIDO2 security keys for decryption.** A security key with hmac-secret can hold an identity
  that decrypts, compatible with age-plugin-fido2-hmac, over NFC or USB-C. Identities made by
  the plugin import, and ones made in AgePony work with the plugin (#10).
- **Back up everything to one file.** Settings, Backup & transfer, Back up everything writes
  one passphrase-encrypted file with keys, recipients, signers, notes and settings. Restore
  merges it into the vault and can be read by AgePony on iPhone as well. Hardware keys stay on
  their device, and the lock settings, app password and proxy credentials are never in the
  file (#21).
- **Three more languages.** Ukrainian, Persian and Arabic, in the app and on the store listing.
  Persian and Arabic lay the app out right to left; keys, codes and numbers stay left to right
  with Western digits. No native reader has checked these three yet, so corrections are
  welcome as an issue.

## Changed

- **Settings is six pages.** Security & privacy, Encryption, Keys & signers, Backup & transfer,
  Appearance & language, Help & about. Every setting is where its page name says, and Reset is
  at the bottom of Backup & transfer. Nothing was removed.
- **Signed files decrypt as a stream.** A large signed file to a key recipient no longer has to
  fit in memory.
- More from NorseHorse lists HashPony, StegPony and TapPony.

## Fixed

- A decrypt that finished and saved its file could still end on "AgePony isn't allowed to use
  that file any more" when only the name restore failed. It now reports the decrypt as done.

## Verification

- Signing certificate, SHA-256:
  `1B:28:44:FA:FC:B9:B1:71:97:B8:8E:AD:54:E4:22:79:56:1C:D4:F9:A3:3E:C8:F1:E8:0A:AD:DA:9A:06:83:58`
- SHA-256 of `AgePony-5.3.0-foss.apk`:
  `c67cc562ddbf11ebc799dcf947becf57dfebde61deb894e2da070ab1701d9b20`
