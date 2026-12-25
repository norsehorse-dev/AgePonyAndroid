# AgePony 5.4.2 plan

5.4.2 adds Czech, asked for in a Play review on 2026-12-25. No other changes. versionCode 26,
versionName 5.4.2.

## Status

| Item | Source | State |
| --- | --- | --- |
| 1. Czech app strings and Play listing | Play review, 2026-12-25 | Green 2026-12-25 (tests and device pass) |

## 1. Czech

- `values-cs`: all seven strings files, translated one file per agent from the English, with the
  shared glossary, and checked by script (names, placeholders, all four Czech plural forms,
  escapes). `translatable="false"` strings are left out, as in the other languages.
- `AppLanguageOption.CS` ("Čeština") in `i18n/AppLanguage.kt`, with `cs` in `resolve`, and `cs`
  in `res/xml/locales_config.xml`. The picker in Settings and on the first setup slide lists it.
- Play listing `cs-CZ`: title, short and full description. What's new `26.txt` in all twelve
  locales.
- No Czech screenshots or feature graphic in this release.

Device pass:

1. Settings, Appearance & language, Language: pick Čeština. The app switches live.
2. Walk the five tabs, Settings pages and an encrypt and decrypt for text that runs off the edge
   or is cut short.
3. Android's own app language settings list Čeština for AgePony.

## iOS

Not decided whether iOS gets Czech too.
