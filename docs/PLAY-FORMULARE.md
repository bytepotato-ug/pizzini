# Google Play: answers for the forms the API cannot set

Status: prepared 2026-12-09 for app `com.bytepotato.pizzini` (Play app ID 4975993663475665913). Everything the Android
Publisher API can set is set by `bash tools/store/upload-play.sh` (title, short and full description in 24 languages,
contact email and website, and the **data safety** answers from `docs/store/play-data-safety.csv`). The rest below goes into
the Play Console, section **Policy and programs, App content** and **Grow, Store presence**, in one sitting.
Each answer is backed by the Android code or `docs/ANDROID-APP.md`.

## Store settings (Grow, Store presence, Store settings)

| Field | Answer |
|---|---|
| App category | Application, **Communication** |
| Tags | Messaging, Privacy, Security (pick the three closest in the list) |
| Contact email | `contact@bytepotato.com` (set by the script) |
| Website | `https://pizzini.app` (set by the script) |
| Phone | leave empty (house rule: never add a phone number) |

## App content

| Form | Answer |
|---|---|
| Privacy policy | `https://pizzini.app/privacy/` (with the trailing slash, without it the server answers 308; must show the real policy; on 2026-12-09 it still redirected to the repository page) |
| App access | "All functionality is available without special access." Instructions field (under 1000 characters): "No account or login exists. The first start sets up Tor, about 30 to 60 seconds. Chatting normally needs two devices, so we run an always-on automatic contact: tap Add contact, paste this card text exactly: pizzini1://05d2521514319909f42f12cb1f2b08c0e36b8e3e18c1c7f6262dc3f26e97e96f43@:7777?l=396785ba326d418d928eb9e5f162dec4&q=4dd5acaba545725080c42dca0432bd4e53e9d662ece1ba12dfb102efa73c8399 and wait up to a minute. Then write anything (echo), send a photo or file (confirmation), or create a group and invite it (it joins and confirms). If nothing arrives within two minutes remove the contact and add it again. Nothing sent there is stored." Source and behaviour of the contact: `docs/REVIEW-CONTACT.md`; it is checked from outside with `pizzini-review-probe` |
| Ads | No, the app does not contain ads |
| Content rating (IARC) | Category "Communication, Social Networking" (the closest entry offered). Violence: no. Sexuality: no. Language: no. Controlled substances: no. Gambling: no. **Users can interact or exchange content: yes. Shares user location: no.** **Digital purchases: yes** (one purchase that unlocks the app). Unrestricted internet access: no. Expect an age rating of about 12+ from the user interaction answer |
| Target audience | **18 and over** only (the house standard for security tools; the store text addresses professionals) |
| Data safety | Already set by the script from `docs/store/play-data-safety.csv`; read it back in the console. Answers: collects data: **yes**; all collected data encrypted in transit: **yes**; account creation: none; data deletion: "no, data is deleted automatically"; collected **User IDs** (the peer ID: required, app functionality, not shared, not ephemeral) and **Device or other IDs** (the UnifiedPush endpoint: optional, app functionality, not shared, not ephemeral). Not collected: everything else. Messages, photos, files and voice notes are end-to-end encrypted and unreadable for us, which Google treats as not collected; if you want the cautious label, also tick **Other in-app messages**, **Photos**, **Videos**, **Voice or sound recordings** and **Files and docs** as collected, not shared, optional, app functionality, and regenerate the CSV (`tools/store/play-data-safety.py`) |
| Government apps | No |
| Financial features | None |
| Health apps | No |
| News app | No |
| Advertising ID | **No**, the app does not use it (no `AD_ID` permission in `AndroidManifest.xml`; confirm in the merged manifest of the release bundle) |
| Photo and video permissions | Not used. Photos and files come through the system picker; there is no READ_MEDIA permission |
| Foreground service permissions | Two declarations, type **Special use**. (1) `ReachabilityService`: "Keeps the end-to-end encrypted messenger connected through Tor so messages arrive while the app is closed. Started only when the user turns on Stay reachable." (2) `WakeSyncService`: "Started by a content free push wake-up from the user's UnifiedPush distributor. Connects through Tor for at most two minutes, fetches waiting end-to-end encrypted messages, acknowledges them and stops." Both texts are the manifest `PROPERTY_SPECIAL_USE_FGS_SUBTYPE` values. Google asks for a **short video** per service that shows the user-visible feature (Settings, Stay reachable, switch on; the persistent notification) and for the reason no other service type fits (no `dataSync` because Android 15 limits it, `docs/ANDROID-APP.md`). The video has to be recorded on a device |
| Declared permissions | CAMERA (QR scanning, optional hardware), RECORD_AUDIO (voice notes since 2026-12-12: asked for at the first press of the microphone, optional hardware; the recording is end-to-end encrypted like photos, so the data safety answers do not change), POST_NOTIFICATIONS, INTERNET, ACCESS_NETWORK_STATE, FOREGROUND_SERVICE, FOREGROUND_SERVICE_SPECIAL_USE; nothing sensitive beyond camera and microphone |
| Export laws / encryption | The console asks nothing separate; the app uses encryption (end to end, Tor). Keep the answer consistent with the Apple export decision |

## Pricing

Free download (final once published). One-time product `unlock`, 1.99 EUR (`docs/STORE-LISTING.md`, "Play prices"). The 3-day trial
runs in the app, Google Play has none for one-time products.

## One thing to settle before release (found while preparing)

**The Android versionName is 1.0 since 2026-12-26.** Release it only if the audit status and the feature list in the store text hold
(the text says "Available in 24 languages"; voice messages, the app passcode and the duress passcode exist in the Android app
since 2026-12-12, check each again against the release build). The Play description is the Apple one with two bullets swapped
(key protection and received files, `docs/store/play-android-bullets.json`), because on Android a picture shows a small
thumbnail and the key is held in secure hardware only where the phone has it.
