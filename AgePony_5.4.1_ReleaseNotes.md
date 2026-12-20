# AgePony 5.4.1

A small fix for 5.4.0. Your existing files, keys and vault are not changed.

## Fixed

- **Quantum-safe SSH keys come in as trusted signers (#23).** 5.4.0 signed and verified with
  `ssh-mldsa44-ed25519` keys, but the trusted signers screen still left them out: importing an
  allowed_signers file dropped their lines, and pasting one as a public key was refused as not an
  SSH key line. Both now bring the key in, with its principal, any `namespaces=` and other options,
  and its comment. Signatures made with the key in OpenSSH then show as signed by that signer.

## Verification

- Signing certificate, SHA-256:
  `1B:28:44:FA:FC:B9:B1:71:97:B8:8E:AD:54:E4:22:79:56:1C:D4:F9:A3:3E:C8:F1:E8:0A:AD:DA:9A:06:83:58`
- SHA-256 of `AgePony-5.4.1-foss.apk`:
  `d219920fb10561878de44bb65845539902ae6a69eccabad1cf15ba0c49c7cae9`
