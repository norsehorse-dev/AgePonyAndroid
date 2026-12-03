# AgePony 5.2.1

A small follow-up to 5.2.0. Your existing files, keys and vault are not changed.

## Fixed

- **A detached signature made under another namespace now verifies.** Verify a signature and
  Verify text only accepted the namespace AgePony signs with, `agepony`, so a file someone signed
  with `ssh-keygen -Y sign -n file` failed with a message naming the namespace and no way past
  it. There is no standard namespace for signing a file, so Verify now accepts any and shows
  which one the signature carries. This covers single files, text, and the batch verify from
  5.2.0 (#20).
  - A trusted signer imported from an `allowed_signers` file with a `namespaces=` restriction
    still only vouches for the namespaces its entry lists, as ssh-keygen applies it.
  - The two namespaces AgePony uses for signatures inside encrypted files are still refused on
    a detached signature. They sign something other than the file's bytes.
  - AgePony still signs with `agepony`.
- **Tab names stay on one line.** In German, Portuguese and Russian the longest tab name broke
  in the middle of the word on narrower phones.

## Verification

- Signing certificate, SHA-256:
  `1B:28:44:FA:FC:B9:B1:71:97:B8:8E:AD:54:E4:22:79:56:1C:D4:F9:A3:3E:C8:F1:E8:0A:AD:DA:9A:06:83:58`
- SHA-256 of `AgePony-5.2.1-foss.apk`:
  `2dbe06362a8a95cf2b373ba500fc9f2558f1f9e80fb5afaa929d8bdaa2e9378c`
