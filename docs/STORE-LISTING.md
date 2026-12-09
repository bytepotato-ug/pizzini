# Store listing

Name and short texts for the App Store and Google Play. Neither store has a
Pizzini entry yet (checked 2026-12-09); use these when the entries are created.

| Field | Limit | Text | Length |
|---|---:|---|---:|
| App Store name | 30 | Pizzini: Secure PQC Messenger | 29 |
| App Store subtitle | 30 | Encrypted Private Chat via Tor | 30 |
| Google Play title | 30 | Pizzini: Secure PQC Messenger | 29 |
| Google Play short description | 80 | End-to-end encrypted private chat over Tor. Post-quantum. No phone number. | 74 |

The name under the icon on the home screen stays `Pizzini`
(`CFBundleDisplayName`, Android `app_name`); only the store entry carries the
long name.

## Why these words

Apple indexes name, subtitle and keyword field together and counts each word
once. The subtitle therefore repeats nothing from the name: the name covers
`secure`, `PQC` and `messenger`, the subtitle adds `encrypted`, `private`,
`chat` and `Tor`. The keyword field should then add the remaining search terms
without repeating either, for example
`e2ee,quantum,post-quantum,anonymous,onion,no phone number,metadata,privacy` (no competitor names: Guideline 2.3.7).

Google Play has no keyword field; it reads the title, the short description and
the full description, so the short description spells out the terms (end-to-end
encrypted, post-quantum, no phone number) in plain words.

## Rules for these texts

- No Apple trademarks (iPhone, iPad, Mac, iOS, Face ID …) in name, subtitle or
  keywords; no other mobile platform (Android, Google Play) in Apple texts.
- `Tor` is used only descriptively ("via Tor", "over Tor"), never as part of
  the product name.
- Subtitle and short description go into all 24 app languages when the entries
  are created; the name stays the same in every language.
