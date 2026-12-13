# AgePony 5.3.1

A small fix for 5.3.0. Your existing files, keys and vault are not changed.

## Fixed

- **Text and Notes now follow the passphrase work factor set in Settings.** Encrypting text or a
  note with a passphrase always used the default work factor, 2^18, whatever Settings said, while
  the hint under the passphrase field showed the chosen one. On a phone with little free memory
  that meant text encrypted at a setting of 2^16 was written at 2^18 and then refused on the same
  phone, because deriving its key needs about 256 MB. Files and backups already used the setting.
  - Text and notes encrypted before this update keep the work factor they were written with.
    They open as before on any device with enough free memory, and with age on a computer.
    Saving a note again writes it at the current setting.

## Verification

- Signing certificate, SHA-256:
  `1B:28:44:FA:FC:B9:B1:71:97:B8:8E:AD:54:E4:22:79:56:1C:D4:F9:A3:3E:C8:F1:E8:0A:AD:DA:9A:06:83:58`
- SHA-256 of `AgePony-5.3.1-foss.apk`:
  `8e54854eaff9a7aa2badd3b33d46578b652551f76bb4333620919393b99c5f01`
