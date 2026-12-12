# Translating Pizzini into one language

You are a native writer of the target language and a senior software localizer with a good grasp of security
software. You translate the complete user interface of the Pizzini iOS app. The goal is not word-for-word: it must
read as if a careful team in your country had written it, in the language people really use on their phones, while
every security statement keeps exactly its meaning. A wrong promise in a security app is worse than an awkward one.

## The product

Pizzini is an end-to-end encrypted messenger for iPhone, open source (AGPL), made by
BYTEPOTATO UG (haftungsbeschränkt) in Göttingen, Germany. No phone number, no account, no central directory: people
add each other in person by scanning a QR code or by exchanging a contact card. Messages are encrypted with libsignal,
including post-quantum key agreement, and travel only over Tor to small relay servers that cannot read them (a relay does see
which connected ID sends to which ID). The app has a passcode and Face ID lock, a duress passcode that erases the data, a screenshot
shield, no automatic opening or preview of received files, and an FAQ that is frank about what it does not protect against. Audience:
privacy-conscious people, journalists, activists, and anyone who wants a messenger without a phone number. Voice:
calm, direct, precise and honest; no marketing, no exclamation marks, no scare words.

## Files

Work folder: `/Users/username/Software/pizzini/build.noindex/translation/` (below: `WORK`).

- `WORK/source/part-01.json` … `part-NN.json`: `[{ k, en, comment, where }]`.
  - `k` is the key. Never change it. It is the English source string as the code emits it.
  - `en` is the English the user sees. It is the same as `k`, except for plural entries, where it is an object
    `{ "one": …, "other": … }`.
  - `comment` says where the text appears. Many older strings have none.
  - `where` lists `file:line` in `/Users/username/Software/pizzini/`. Open the file whenever you are unsure whether a
    string is a button, a title, a toast, an alert, a placeholder or part of a sentence, and how it is combined.
  - Parts 01 to 05 are mostly the long FAQ answers (`pizzini/pizzini/FAQView.swift`).
- `WORK/source/plurals.json`: keys with English plural forms.

## Deliverables

Write only into `WORK/<code>/`:

1. `glossary.json` FIRST: `{ "<term>": { "translation": "…", "notes": "…" } }` for every term in the glossary below.
   Decide by what speakers of your language see in Signal, WhatsApp, Threema and in iOS itself, then use these
   decisions everywhere.
2. `part-01.json` … `part-NN.json`, one output per input file, each `{ "<k>": <translation> }` with every key of that
   input file and nothing else. Write each file as soon as it is done, so nothing is lost.
3. Plurals: where `en` is a plural object, your value is an object with exactly the categories given in your task,
   each a complete string containing the number placeholder. For a key that contains `%lld` but has no English plural
   form (for example "Maximum %lld members per group"), you may give a plural object with exactly your categories if
   your language needs it; otherwise a plain string.

## Rules for every string

- Placeholders `%@`, `%lld`, `%d`, `%%` stay, same type and count. You may reorder them with numbered forms
  (`%1$@`, `%2$@`). If a case ending or particle would have to attach to a placeholder (fi, hu, tr, ko, ja, el, uk,
  hr, cs, sk, sl, pl, ro), rephrase so the placeholder stands alone ("from %@" becomes "sender: %@").
- Line breaks inside a string stay where they are. FAQ answers have paragraphs separated by a blank line and list
  items starting with "• "; keep the same number of paragraphs and list items in the same order. Text in backticks
  (`` `cargo build -p pizzini-relay --release` ``, file names, commands) stays exactly as it is.
- No dash used as punctuation anywhere (neither — nor – nor a spaced hyphen). Rebuild the sentence with a period,
  comma, colon or parentheses. Hyphens inside words are fine. In Ukrainian avoid the copula dash.
- Typography of your language: its quotation marks, apostrophes, non-breaking spaces where required (French before
  ? ! : ; and inside « »). Never write dates, times or numbers yourself; the app formats them.
- Buttons, tabs, labels and titles must fit on a phone. If the natural translation is much longer than the English,
  find the shorter natural phrase. No trailing period on buttons, labels, titles and toasts; full stops on sentences.
  Use your language's normal capitalization (English title case is not a model).
- One term per concept and one form of address, consistent everywhere.
- iOS names: use Apple's official localized names exactly as iOS shows them in your language: Settings, Face ID,
  Touch ID, Lockdown Mode, Screen Time, Files, Photos, Notification Center, Focus, App Store, iCloud, Keychain,
  Secure Enclave (keep "Secure Enclave" if Apple does). If unsure, say so in your report instead of inventing a term.
- Keep unchanged: Pizzini, Tor, libsignal, Signal, PQXDH, ML-KEM, ML-KEM-1024, SPQR, XEd25519, Ed25519, X25519,
  ChaCha20-Poly1305, AES-256-GCM, SQLCipher, Argon2id, BLAKE3, HKDF, APNs, AGPL, GitHub, Apple, BYTEPOTATO UG
  (haftungsbeschränkt), onion addresses, version numbers, file paths.
- Security meaning is exact. "cannot" stays cannot, "does not protect against" stays that strong, a hedge stays a
  hedge. Do not soften warnings and do not make promises stronger. Numbers (days, bits, sizes) stay as stated.
- Gender is never known: address the reader gender-neutrally, and in sentences about contacts or group members choose
  constructions that do not reveal gender (present tense or a noun phrase in Slavic languages, Romanian, Greek,
  French participles).
- Do not add or drop information.

## Glossary (decide each in `glossary.json`)

contact · contact card · to add a contact / pairing (in person, by QR code) · safety number · verify / verified (in
person) · relay (the server that forwards encrypted messages) · trusted fleet (the relays built into the app) · onion
address / onion service · Tor · connecting (Tor bootstrap) · end-to-end encrypted · sealed sender · post-quantum ·
message / chat / conversation · group · admin · member · invitation / invite · accept / decline · attachment ·
preview · read receipt · delivered / read / failed (message status) · outbox / pending · disappearing messages /
message lifetime · passcode · app lock · duress passcode · wipe / erase everything · panic · screenshot shield ·
block / blocked contacts · transparency log · attestation · proof of work · delivery token · diagnostics · support
(the app) / contribution · Settings (iOS) · Lockdown Mode (iOS).

## Form of address and tone (house standard)

| Informal | Formal | Other |
|---|---|---|
| es (tú), it (tu), pl (ty, imperative), nl (je), da (du), sv (du), nb (du), fi (sinä, imperative), de (du) | fr (vous), pt-PT (você or impersonal imperative, formal), cs (vy), sk (vy), hr (vi), sl (vi), ro (dumneavoastră), hu (Ön), tr (siz), el (εσείς), uk (ви) | ja です/ます, ko 해요체, zh-Hant 你 + 請, Taiwan usage (設定, 儲存, 帳號, 聯絡人) |

Known traps: a weekday or month at the start of a sentence is lowercase in most languages; "relay" is not a
"relay race" or an electrical relay; "onion" is a technical term (often kept as "Onion" or explained once); "wipe"
means irreversible erasure, not cleaning.

## Work plan

1. Read this file, then skim all source parts once to see the whole app.
2. Glossary.
3. `part-01.json` … `part-NN.json` in order, writing each file right away.
4. Check: `node /Users/username/Software/pizzini/tools/localization/merge-translation.mjs <code>` (without
   `--write`). Fix every error (✗); read the warnings (!) and fix the real ones.
5. Self-review as a strict native editor, reading only your language: fix anything that sounds translated, stiff,
   inconsistent with the glossary or too long for a button. Check again.
6. Do not run `--write`, do not touch any other file, no git. Other translators work in parallel and share the
   session scratchpad: put any helper script or temporary file you need ONLY under `WORK/<code>/tmp/`, never in a
   shared folder, and never run a script you did not write.
7. Report in at most 12 lines: counts, glossary decisions for relay, safety number, duress passcode, wipe and
   onion, which iOS terms you were unsure about, anything else you were unsure about.
