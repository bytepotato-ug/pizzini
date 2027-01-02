# App Privacy answers for App Store Connect ("nutrition label")

Status: prepared 2026-12-09. Apple has no API for this form: enter it once in App Store Connect, app 6844949173,
**App Privacy**. It covers iPhone, iPad and Mac (one app record). Entered by: _not yet_ (note the date here after entering).
The privacy manifests (`pizzini/pizzini/PrivacyInfo.xcprivacy`, `pizzini/pizziniNotificationService/PrivacyInfo.xcprivacy`)
declare the same data; change all three together.

Privacy Policy URL: `https://pizzini.app/privacy` (English), `https://pizzini.app/datenschutz` (German). Both must show
the real policy before submission (on 2026-12-09 both still redirected to the repository page). The policy has to say
exactly what is below.

## What the app and the relays do with data (the facts behind the answers)

| Fact | Evidence |
|---|---|
| No account, no name, no email address, no phone number. The only identity is a random key pair on the device; its public key (the 33-byte serialized identity key, not a hash and not one per contact) is the **peer ID**. It stays the same for every contact and on every relay. | `docs/PROTOCOL.md` section 1, `OnboardingView.swift` |
| The relay (run by the developer, reachable only over Tor, so it never sees an IP address) learns the peer ID of each connected account, connection times, the destination of each frame, sizes and timing. It routes sealed frames and queues them for an offline recipient for **7 days at most**. | `docs/SECURITY-MODEL.md` section 6, `docs/PROTOCOL.md` 7.9 |
| Message text, voice messages, photos and files are encrypted on the device with keys only the two people have. The relay cannot read them. | `docs/SECURITY-MODEL.md` section 3 |
| If notifications are on, the **APNs device token** is stored at the relay (encrypted at rest) so the relay can send a content-free wake-up. It is removed when the person turns notifications off or removes the device. The visible push text is only "New message". | `docs/PROTOCOL.md` 7.10, `PushNotifications.swift` |
| No analytics, no advertising, no tracking, no crash reporting SDK, no third-party code that sends data. The app does contain open-source libraries (for example libsignal and the Tor client Arti); none of them is analytics, advertising or tracking software. | `Package.swift`, `docs/store/texts/en.json`, section "Your device, locked down" |
| Two requests go to the open internet without Tor, each without any identifier: Apple's captive portal check and the public transparency log file. | `ClearnetSession.swift`, `CaptivePortalProbe.swift`, `TransparencyLog.swift` |
| The free trial and the purchase are StoreKit in-app purchases. StoreKit talks to Apple through the system, outside Tor; the app checks the signed transaction on the device and sends nothing about it to a relay or any server of ours. | `Unlock.swift`, FAQ "Free trial and purchase" |

## Answers

**Do you or your third-party partners collect data from this app?** Yes.

**Data Used to Track You:** none. (No tracking: no data is combined with third-party data, no advertising, no data brokers.)

**Data Linked to You** (collected, because the relay stores it beyond a real-time request; linked, because a peer ID is a
persistent identifier of an account):

| Data type | Category | Purpose | Used for tracking |
|---|---|---|---|
| User ID (the peer ID) | Identifiers | App Functionality | No |
| Device ID (the APNs device token) | Identifiers | App Functionality | No |

**Data Not Linked to You:** none.

**Everything else: not collected.** Specifically, answer "No" or leave unchecked for: Contact Info (name, email, phone,
address), Health and Fitness, Financial Info, Location, Sensitive Info, Contacts (the contact list is Pizzini's own and stays
on the device), User Content (see below), Browsing History, Search History, Usage Data, Diagnostics, Purchases (Apple processes them, we receive and store no purchase data of a person), Other Data.

### The one judgment call: messages, photos, files, voice messages

Apple counts data as collected when it is transmitted off the device so that the developer or a partner can access it.
Message content is sealed end to end and the relay has no key, so the developer cannot access it; Apple's definition does not
call that "collection". The answers above follow it. If you prefer the most cautious label, add **Other User Content**,
**Photos or Videos** and **Audio Data** as collected, linked, App Functionality, not tracking; that is also true (the sealed
bytes sit in the relay queue for up to 7 days) and costs nothing but a longer label. If you change this, change the
privacy manifest and the Google Play data safety answers the same way (`docs/PLAY-FORMULARE.md`).

### After entering

Publish the answers (App Store Connect keeps them as a draft until you press Publish). Read them back on the app page
and note the date in the status line above.
