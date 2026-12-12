# Store listing

Name and short texts for the App Store and Google Play. The full texts in all 24 app
languages are in `docs/store/texts/<code>.json` (one file per language, English is the
source); this table is the English summary.

## Store entries (created 2026-12-09)

| Store | Entry | Price |
|---|---|---|
| App Store | app 6844949173, SKU `pizzini`, iOS and macOS 1.0, primary language English (U.S.) | paid app, 99.00 EUR (base territory Germany); one purchase covers iPhone, iPad and Mac (same bundle ID) |
| Google Play | app 4975993663475665913, `com.bytepotato.pizzini`, default language en-US | paid app (cannot become paid later once published free); see "Play prices" |

Upload and read back:

- App Store: `python3 tools/store/upload-appstore.py` (name and subtitle on the app info; description,
  keywords, promotional text and URLs on every editable iOS and macOS version), `--dry-run` to see what
  it would set.
- Google Play: `bash tools/store/upload-play.sh` (`--validate-only` first). Runs through social-1 like the
  other apps. The service account needs "Manage store presence" for Pizzini in Play Console
  (Users and permissions).
- Before either: `python3 tools/store/check-texts.py` (lengths, dashes, other platforms, Apple marks in
  subtitle and keywords, exact company name, "Göttingen" with country).

### Play prices

Play has no API for the price of a paid app. A bulk price in Play Console is a net price and gets
rounded ("99" became 119.99 EUR in Germany); the bulk was therefore set to 83.19 EUR net, which gives
99.99 EUR in most euro countries and converted prices elsewhere. Each euro country then has to be set to
99.00 EUR by hand in its row (Germany done 2026-12-09); the row editor only opens while the browser is
visible.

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
- Subtitle, keywords, promotional text, short and full description exist in all 24
  app languages (each translated, then read by a separate reviewer); the name stays
  the same in every language.
- The texts make no claim the code does not back: no audit is claimed, done or in progress; the texts invite
  independent review of the public source code and point to SECURITY.md, the relays are described by what they see (connection ID,
  recipient, time, size; never content) and never as unable to link a sender to a
  recipient, files are described as received and stored automatically but never opened or
  previewed by themselves (Apple: previews off by default), no relay count or location is
  named, and the
  note that Pizzini keeps no archive (not for communication that must be recorded,
  such as order-related securities trading) stays in every language.
