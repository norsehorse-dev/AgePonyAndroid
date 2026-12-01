# AgePony 5.1.2

A compatibility release for age 1.4. It follows 5.1.0 directly; there was no 5.1.1 on Android.
None of it changes your existing files, keys or vault.

## Fixed

- **Files that age 1.4 encrypts to a hardware key now open.** age 1.4.0 and rage 0.13.0 write
  new stanzas, `p256tagv2` and `mlkem768p256tagv2`, for `age1tag1...` and `age1tagpq1...`
  recipients. AgePony 5.1.0 only knew the older `p256tag` and `mlkem768p256tag`, so it could not
  open those files. It now reads both versions under the same key. This covers Keystore hardware
  keys, quantum-safe hardware keys and YubiKeys, and Inspect shows the new stanzas as hardware
  key recipients (#19).
- Keys do not change. Nothing has to be generated again, and files written by older versions of
  age open as before.

## Not changed yet

- AgePony still writes the older stanzas when you encrypt to a tag recipient, so that apps and
  plugins that have not been updated can open the files. Writing moves to the v2 stanzas in a
  following release.

## Tests

- The v2 tag computation is checked against the example stanzas in the age specification
  change (C2SP/C2SP#402), which are also the vectors in age's own tests.
- The interop tests decrypt files written by the age 1.4.0 command line tool, for both the
  classic and the quantum-safe recipient.

## Verification

- Signing certificate, SHA-256:
  `1B:28:44:FA:FC:B9:B1:71:97:B8:8E:AD:54:E4:22:79:56:1C:D4:F9:A3:3E:C8:F1:E8:0A:AD:DA:9A:06:83:58`
- SHA-256 of `AgePony-5.1.2-foss.apk`:
  `ddb8f34e3762fe4b7943de260fc389dec76f4e9aaf28359d8fe1ce978947b60f`
