# AgePony 5.4.0

A feature release. It follows 5.3.1. Your existing files, keys and vault are not changed, and
files made by 5.4.0 still open with plain `age`.

## New

- **Minisign keys and signatures.** Make a Minisign signing key or import a `minisign.key`,
  including a password-protected one made on a computer. Sign files and text as `.minisig`,
  and check them with `minisign -V`. Verify `.minisig` files from other people, one at a time
  or in batch verify, and save their public keys as trusted signers. A key exports as
  `minisign.pub` and a password-protected `minisign.key`.
- **Minisign 2 (SLH-DSA).** Minisign 2 keys sign with SLH-DSA-SHA2-128s, a hash-based scheme
  that holds up against a future quantum computer. Their signatures are `.minisig2` files of
  about 10 KB, checked with minisign 2.0 or newer. New Minisign keys default to Minisign 2;
  Ed25519 is still offered for anyone checking with an older minisign.
- **Quantum-safe SSH keys (#23).** `ssh-mldsa44-ed25519` keys from OpenSSH 10.6 import, with
  their passphrase, and can be made in the app. They sign SSHSIG files and text that
  `ssh-keygen -Y verify` accepts, and signatures made with them verify. A key exports as the
  two files ssh-keygen writes, the private one locked with a passphrase. These keys only sign:
  age has no recipient type for them.
- **Minisign keys move with the rest.** Key transfer and the full backup carry Minisign keys.
  Inside the encrypted backup they are also written as `minisign/<name>.key` and `.pub` in
  minisign's own format. A paper backup takes a Minisign key too.

## Changed

- **Security keys plugged in over USB work with NFC off (#10).** Importing or using a FIDO2 key
  or a YubiKey plugged into USB-C no longer asks to turn NFC on, including composite dongles
  that also show a serial interface.
- **Which part of a key leaves the key (#10).** The pages for FIDO2 decryption keys, hybrid
  YubiKey keys and quantum-safe hardware keys say what stays in hardware and what the phone
  holds.
- **Verify a file in two steps.** After picking the file, a step screen says which signature to
  pick next (`.sig`, `.minisig` or `.minisig2`) before the picker opens.
- The app now includes a small native library for scrypt, so a `minisign.key` made on a
  computer, which needs a 1 GiB block, opens outside the Java heap.

## Fixed

- A passphrase file could be refused for lack of memory on a phone with plenty of it, because
  the memory left over from checking which key opens the file was still counted as used.
  AgePony now frees it and measures again before refusing, and the message says it is about
  the app's working memory, not storage.

## Verification

- Signing certificate, SHA-256:
  `1B:28:44:FA:FC:B9:B1:71:97:B8:8E:AD:54:E4:22:79:56:1C:D4:F9:A3:3E:C8:F1:E8:0A:AD:DA:9A:06:83:58`
- SHA-256 of `AgePony-5.4.0-foss.apk`:
  `e5e4903b7277472294b77269392a10862c95b0fc6699379b5cb265a176b6ce57`
