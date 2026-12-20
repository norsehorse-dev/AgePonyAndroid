# AgePony Android 5.4.1 plan

Status: plan only (19 December 2026). Nothing here is built. A hotfix on 5.4.0 (versionCode 24),
taking versionCode 25.

## 1. ssh-mldsa44-ed25519 lines in an allowed_signers file (#23)

Reported on #23 on 5.4.0, with a screenshot: importing an allowed_signers file that lists an
`ssh-mldsa44-ed25519` key does not bring the key in.

Read in the code at `0e6c4f8` (5.4.0): `AllowedSigners` in agepony-core keeps its own
`knownKeyTypes` set (`agepony-core/src/main/kotlin/com/agepony/core/ssh/AllowedSigners.kt`), and
`ssh-mldsa44-ed25519` is not in it. `parseLine` returns null for a key type it does not know, and
`parse` skips unparseable lines, so the line is dropped. The key-line builder further down the same
file checks the same set. `MlDsa44Ed25519.KEY_TYPE` is the name to add.

Decided 19 December 2026: fixed in a 5.4.1 hotfix. The reply on #23 says so.

To check:

- Every place that matches on `keyType` after parsing (verify, the signer list, transfers and
  backups) knows the new type, so a parsed line is not dropped later instead.
- A test with an allowed_signers file made by a current `ssh-keygen`, with options and a
  namespace, next to the existing ed25519 and RSA cases in `AllowedSignersTests`.
- A file signed with that key in OpenSSH verifies in AgePony against the imported entry.
- iOS: whether its allowed_signers reader has the same gap.

Written 19 December 2026, not built:

- `AllowedSigners.knownKeyTypes` takes `MlDsa44Ed25519.KEY_TYPE`. The same set gates
  `makeSigner`, so a pasted `ssh-mldsa44-ed25519` public line on the trusted signers screen was
  refused in 5.4.0 too ("That doesn't look like an SSH public key line"); both are fixed by it.
- After parsing, nothing else filters on the key type: `StoredSigner.fromAllowedSigner` copies it,
  verification matches signers by wire blob, and the transfer check compares the wire's own type.
- Tests in `MlDsa44Ed25519Test`: an allowed_signers file with the key, a `namespaces=` option and
  a comment parses next to an ed25519 line; the entry accepts ssh-keygen 10.6p2's signatures in
  both its namespaces and refuses one outside them; it survives serialize and parse; a pasted
  `.pub` line makes a signer.
- versionName 5.4.1, versionCode 25.
- iOS: `AllowedSigners.knownKeyTypes` in AgePonyCore has the same gap (no `ssh-mldsa44-ed25519`).
  iOS 5.4.0 was already submitted to App Review, so the iOS fix ships as iOS 5.4.1, after Android.

## Noted 19 December 2026, not in 5.4.1

From the user who asked for Minisign, after 5.4.0:

- An imported password-protected Minisign 2 key is stored without its file password. That is how
  every imported key works: it goes into the vault behind the app lock. Answered, no change.
- Minisign signatures inside an encrypted file (sign-then-encrypt). Out of scope for 5.4.0, where
  the signature stanza stays SSHSIG. Decided 19 December 2026: planned, no version yet. The user was
  pointed to `ssh-mldsa44-ed25519` keys, which already sign inside an encrypted file.
