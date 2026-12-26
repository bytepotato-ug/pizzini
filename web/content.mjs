// Texts of pizzini.app, English (binding) and German. Plain strings, no contact values: the legal pages carry the
// placeholders {{company}}, {{address}} and {{mail}}, which build.mjs fills in on those pages only.
//
// Mini markup inside a string: [text](url) is a link, `code` is code. A block that starts with "- " is a list item.
// Rule of the house: no dash as punctuation (build.mjs stops on it).

export const REPO = "https://github.com/bytepotato-ug/pizzini";
export const UPDATED = { en: "Last updated: 9 December 2026", de: "Stand: 9. Dezember 2026" };

const UI = {
  en: {
    skip: "Skip to content",
    nav: { home: "Pizzini", support: "Support", privacy: "Privacy", terms: "Terms", imprint: "Imprint", source: "Source code" },
    other: "Deutsch",
    otherLabel: "Diese Seite auf Deutsch",
    footer: "Pizzini is open source (AGPL-3.0-or-later).",
    notFoundTitle: "Page not found",
    notFoundText: "This page does not exist.",
    notFoundHome: "Back to the start page",
  },
  de: {
    skip: "Zum Inhalt springen",
    nav: { home: "Pizzini", support: "Hilfe", privacy: "Datenschutz", terms: "Nutzungsbedingungen", imprint: "Impressum", source: "Quellcode" },
    other: "English",
    otherLabel: "This page in English",
    footer: "Pizzini ist Open Source (AGPL-3.0-or-later).",
    notFoundTitle: "Seite nicht gefunden",
    notFoundText: "Diese Seite gibt es nicht.",
    notFoundHome: "Zur Startseite",
  },
};
export { UI };

export const pages = {
  home: {
    en: {
      path: "/",
      title: "Pizzini: private chat over Tor, post-quantum",
      description: "End-to-end encrypted private chat over Tor. Post-quantum. No phone number, no account. Open source.",
      h1: "Pizzini",
      lead: "End-to-end encrypted private chat over Tor. Post-quantum. No phone number.",
      blocks: [
        { h: "What Pizzini is", p: [
          "Pizzini is a messenger for people whose safety can depend on it. There is no phone number and no account: you add a contact by scanning a QR code or pasting a contact card, ideally in person. Messages are end-to-end encrypted, and the app talks to its relay servers only through Tor.",
          "Pizzini is built for iPhone, iPad, Mac and Android. It is open source under the AGPL-3.0-or-later license, and the code, the protocol and the security model are public.",
        ] },
        { h: "How it protects you", p: [
          "- No phone number, no account, no central directory. Contacts are paired out of band.",
          "- Tor only. Every connection to a relay goes through Tor, so the relay never sees your IP address. There is no fallback to the open internet for messages.",
          "- Post-quantum. Message keys are agreed with a hybrid of X25519 and ML-KEM-1024 and renewed with the Triple Ratchet (libsignal), so recorded traffic stays safe against a future quantum computer.",
          "- Relays hold only sealed, encrypted messages and only until they are collected, at most 7 days.",
          "- No analytics, no advertising, no tracking or crash-reporting software in the app. It uses open-source libraries (for example libsignal and the Tor client Arti) whose source is public.",
          "- Relay programs are built reproducibly and their hashes are signed in a public transparency log.",
        ] },
        { h: "No external audit yet, and what is not protected", p: [
          "Pizzini has not had an external security audit yet. The complete source code is public, and we invite security researchers to audit it and to report findings through the [security policy](https://github.com/bytepotato-ug/pizzini/blob/main/SECURITY.md). Do not rely on it for your safety before you have read [what it protects and what it does not](https://github.com/bytepotato-ug/pizzini/blob/main/docs/SECURITY-MODEL.md).",
          "Two limits worth knowing: relays see technical metadata (the random address of a connected account, connection times, the destination, size and timing of each message), and all three relays currently run on one server in Germany that we operate. Spreading them across operators and countries is on the roadmap.",
        ] },
        { h: "Follow along", p: [
          "Pizzini is not in an app store yet. Releases, the roadmap and the full documentation are in the [GitHub repository](https://github.com/bytepotato-ug/pizzini). Questions and problems: see [Support](/support/). How we handle data: see the [privacy policy](/privacy/).",
        ] },
      ],
    },
    de: {
      path: "/de/",
      title: "Pizzini: privater Chat über Tor, post-quantum",
      description: "Ende-zu-Ende-verschlüsselter, privater Chat über Tor. Post-quantum. Keine Telefonnummer, kein Konto. Open Source.",
      h1: "Pizzini",
      lead: "Ende-zu-Ende-verschlüsselter, privater Chat über Tor. Post-quantum. Ohne Telefonnummer.",
      blocks: [
        { h: "Was Pizzini ist", p: [
          "Pizzini ist ein Messenger für Menschen, deren Sicherheit davon abhängen kann. Es gibt keine Telefonnummer und kein Konto: Sie fügen einen Kontakt hinzu, indem Sie einen QR-Code scannen oder eine Kontaktkarte einfügen, am besten persönlich. Nachrichten sind Ende-zu-Ende-verschlüsselt, und die App spricht mit ihren Relay-Servern ausschließlich über Tor.",
          "Pizzini ist für iPhone, iPad, Mac und Android gebaut. Es ist Open Source unter der Lizenz AGPL-3.0-or-later, und Code, Protokoll und Sicherheitsmodell sind öffentlich.",
        ] },
        { h: "Wie Pizzini Sie schützt", p: [
          "- Keine Telefonnummer, kein Konto, kein zentrales Verzeichnis. Kontakte werden außerhalb des Netzes gekoppelt.",
          "- Nur Tor. Jede Verbindung zu einem Relay läuft über Tor, das Relay sieht Ihre IP-Adresse also nie. Für Nachrichten gibt es keinen Rückfall auf das offene Internet.",
          "- Post-quantum. Nachrichtenschlüssel werden mit einer Kombination aus X25519 und ML-KEM-1024 vereinbart und mit der Triple Ratchet (libsignal) erneuert. Mitgeschnittener Datenverkehr bleibt so auch gegen einen künftigen Quantencomputer sicher.",
          "- Relays halten nur versiegelte, verschlüsselte Nachrichten und nur, bis sie abgeholt werden, höchstens 7 Tage.",
          "- Keine Analyse, keine Werbung, keine Tracking- oder Absturzmelde-Software in der App. Sie nutzt quelloffene Bibliotheken (zum Beispiel libsignal und den Tor-Client Arti), deren Quelltext öffentlich ist.",
          "- Relay-Programme werden reproduzierbar gebaut, ihre Prüfsummen stehen signiert in einem öffentlichen Transparenzlog.",
        ] },
        { h: "Noch kein externes Audit, und was nicht geschützt ist", p: [
          "Pizzini hatte noch kein externes Sicherheitsaudit. Der vollständige Quellcode ist öffentlich, und wir laden Sicherheitsforschende ein, ihn zu prüfen und Funde über die [Sicherheitsrichtlinie](https://github.com/bytepotato-ug/pizzini/blob/main/SECURITY.md) (auf Englisch) zu melden. Verlassen Sie sich für Ihre Sicherheit nicht darauf, bevor Sie gelesen haben, [was es schützt und was nicht](https://github.com/bytepotato-ug/pizzini/blob/main/docs/SECURITY-MODEL.md) (auf Englisch).",
          "Zwei Grenzen, die Sie kennen sollten: Relays sehen technische Metadaten (die zufällige Adresse eines verbundenen Kontos, Verbindungszeiten, Ziel, Größe und Zeitpunkt jeder Nachricht), und alle drei Relays laufen derzeit auf einem Server in Deutschland, den wir betreiben. Sie auf mehrere Betreiber und Länder zu verteilen, steht auf der Roadmap.",
        ] },
        { h: "Auf dem Laufenden bleiben", p: [
          "Pizzini ist noch in keinem App-Store. Versionen, Roadmap und die vollständige Dokumentation stehen im [GitHub-Repository](https://github.com/bytepotato-ug/pizzini). Fragen und Probleme: siehe [Hilfe](/hilfe/). Wie wir mit Daten umgehen: siehe die [Datenschutzerklärung](/datenschutz/).",
        ] },
      ],
    },
  },

  support: {
    en: {
      path: "/support/",
      title: "Pizzini support: help and questions",
      description: "How to get help with Pizzini, how to report a problem or a security issue, and answers to common questions.",
      h1: "Support",
      lead: "How to get help, and short answers to the questions people ask most.",
      blocks: [
        { h: "Get help", p: [
          "- Questions, problems and ideas: open an issue at [github.com/bytepotato-ug/pizzini/issues](https://github.com/bytepotato-ug/pizzini/issues). English or German.",
          "- Security problems: please do not open a public issue. Report them privately at [github.com/bytepotato-ug/pizzini/security/advisories/new](https://github.com/bytepotato-ug/pizzini/security/advisories/new). Our [security policy](https://github.com/bytepotato-ug/pizzini/blob/main/SECURITY.md) says what happens next, and [security.txt](/.well-known/security.txt) lists the same contact.",
          "- Please never put message content, safety numbers, recovery keys or passcodes into an issue.",
        ] },
        { h: "Questions and answers", faq: [
          ["Do I need a phone number or an account?", "No. Pizzini has no accounts. You add a contact by scanning a QR code or pasting a contact card, ideally in person."],
          ["Who can read my messages?", "Only you and the person you write to. Messages are end-to-end encrypted. The relay servers see technical metadata (the random address of a connected account, connection times, the destination, size and timing of each message) but not what is written and not your IP address, because the app connects through Tor. The full list is in the [security model](https://github.com/bytepotato-ug/pizzini/blob/main/docs/SECURITY-MODEL.md)."],
          ["Has Pizzini been audited?", "Pizzini has not had an independent security audit yet. The complete source code is public, so anyone can audit it, and we invite security researchers to do so and to report findings through the [security policy](https://github.com/bytepotato-ug/pizzini/blob/main/SECURITY.md). Until then, treat Pizzini as software that can still contain flaws."],
          ["Why does connecting take a moment?", "The app reaches its relays through Tor, which has to build a connection first. That takes longer than a normal connection."],
          ["Which notifications does Pizzini send?", "A wake-up with the fixed text \"New message\". It never names a sender and never contains message content. On iPhone it travels through Apple's push service, on Android through the push app (UnifiedPush) you choose. Details are in the [privacy policy](/privacy/)."],
          ["I got a new phone. How do I move my chats?", "Pizzini can transfer everything directly from your old phone over your local network (you scan a QR code and compare a six digit number on both phones), or you can save an encrypted backup file with a 128-bit recovery key. We hold no copy of your chats and cannot restore them for you. Without a transfer or a backup, you have to pair with your contacts again."],
          ["Can you reset my passcode or recover my messages?", "No. Everything is encrypted on your device, and we have no account and no key of yours. That is the point of the design."],
          ["How do I delete my data?", "Delete the app: this removes the messages, contacts and keys on that device. Pizzini has no account to close. Messages still waiting at a relay expire after at most 7 days, and a stored push registration after 30 days without a refresh. Pizzini also has a duress passcode that wipes the app's data cryptographically."],
          ["Is it free? Are there purchases?", "The download is free, and you can use everything free for 3 days. After that you unlock Pizzini with a single purchase in the app. Without it, sending, adding contacts and creating groups are locked; receiving, reading, backups and deleting always work. No subscription. See the [terms](/terms/)."],
          ["Where is the source code?", "In the [GitHub repository](https://github.com/bytepotato-ug/pizzini), under the AGPL-3.0-or-later license. The relay program is built reproducibly, and its signed hashes are in the transparency log in the same repository."],
        ] },
      ],
    },
    de: {
      path: "/hilfe/",
      title: "Pizzini Hilfe: Fragen und Antworten",
      description: "So bekommen Sie Hilfe zu Pizzini, melden ein Problem oder eine Sicherheitslücke, und Antworten auf häufige Fragen.",
      h1: "Hilfe",
      lead: "So bekommen Sie Hilfe, und kurze Antworten auf die häufigsten Fragen.",
      blocks: [
        { h: "Hilfe bekommen", p: [
          "- Fragen, Probleme und Ideen: Eröffnen Sie ein Issue unter [github.com/bytepotato-ug/pizzini/issues](https://github.com/bytepotato-ug/pizzini/issues). Englisch oder Deutsch.",
          "- Sicherheitsprobleme: Bitte kein öffentliches Issue. Melden Sie sie privat unter [github.com/bytepotato-ug/pizzini/security/advisories/new](https://github.com/bytepotato-ug/pizzini/security/advisories/new). Unsere [Sicherheitsrichtlinie](https://github.com/bytepotato-ug/pizzini/blob/main/SECURITY.md) (auf Englisch) sagt, was danach passiert, und [security.txt](/.well-known/security.txt) nennt denselben Kontakt.",
          "- Schreiben Sie bitte nie Nachrichteninhalte, Sicherheitsnummern, Wiederherstellungsschlüssel oder Codes in ein Issue.",
        ] },
        { h: "Fragen und Antworten", faq: [
          ["Brauche ich eine Telefonnummer oder ein Konto?", "Nein. Pizzini hat keine Konten. Sie fügen einen Kontakt hinzu, indem Sie einen QR-Code scannen oder eine Kontaktkarte einfügen, am besten persönlich."],
          ["Wer kann meine Nachrichten lesen?", "Nur Sie und die Person, der Sie schreiben. Nachrichten sind Ende-zu-Ende-verschlüsselt. Die Relay-Server sehen technische Metadaten (die zufällige Adresse eines verbundenen Kontos, Verbindungszeiten, Ziel, Größe und Zeitpunkt jeder Nachricht), aber nicht, was geschrieben wird, und nicht Ihre IP-Adresse, weil die App über Tor verbindet. Die vollständige Liste steht im [Sicherheitsmodell](https://github.com/bytepotato-ug/pizzini/blob/main/docs/SECURITY-MODEL.md) (auf Englisch)."],
          ["Wurde Pizzini unabhängig geprüft?", "Pizzini hatte noch kein unabhängiges Sicherheitsaudit. Der vollständige Quellcode ist öffentlich, jeder kann ihn prüfen, und wir laden Sicherheitsforschende ein, das zu tun und Funde über die [Sicherheitsrichtlinie](https://github.com/bytepotato-ug/pizzini/blob/main/SECURITY.md) (auf Englisch) zu melden. Bis dahin ist Pizzini Software, die noch Fehler enthalten kann."],
          ["Warum dauert das Verbinden einen Moment?", "Die App erreicht ihre Relays über Tor, das zuerst eine Verbindung aufbauen muss. Das dauert länger als eine normale Verbindung."],
          ["Welche Mitteilungen schickt Pizzini?", "Einen Weckruf mit dem festen Text „New message“. Er nennt nie einen Absender und enthält nie Nachrichteninhalt. Auf dem iPhone läuft er über Apples Push-Dienst, auf Android über die Push-App (UnifiedPush), die Sie wählen. Einzelheiten stehen in der [Datenschutzerklärung](/datenschutz/)."],
          ["Ich habe ein neues Handy. Wie ziehe ich meine Chats um?", "Pizzini kann alles direkt vom alten Handy über Ihr lokales Netz übertragen (Sie scannen einen QR-Code und vergleichen auf beiden Handys eine sechsstellige Zahl), oder Sie speichern eine verschlüsselte Sicherungsdatei mit einem 128-Bit-Wiederherstellungsschlüssel. Wir haben keine Kopie Ihrer Chats und können sie nicht für Sie wiederherstellen. Ohne Übertragung oder Sicherung müssen Sie sich mit Ihren Kontakten neu koppeln."],
          ["Können Sie meinen Code zurücksetzen oder meine Nachrichten wiederherstellen?", "Nein. Alles ist auf Ihrem Gerät verschlüsselt, und wir haben weder ein Konto noch einen Schlüssel von Ihnen. Das ist der Sinn der Konstruktion."],
          ["Wie lösche ich meine Daten?", "Löschen Sie die App: Das entfernt Nachrichten, Kontakte und Schlüssel auf diesem Gerät. Ein Konto, das man schließen müsste, gibt es nicht. Nachrichten, die noch an einem Relay warten, verfallen nach höchstens 7 Tagen, eine gespeicherte Push-Anmeldung nach 30 Tagen ohne Erneuerung. Pizzini hat außerdem einen Not-Code, der die Daten der App kryptografisch löscht."],
          ["Ist es kostenlos? Gibt es Käufe?", "Der Download ist kostenlos, und Sie können 3 Tage lang alles kostenlos nutzen. Danach schalten Sie Pizzini mit einem einmaligen Kauf in der App frei. Ohne ihn sind Senden, neue Kontakte und neue Gruppen gesperrt; Empfangen, Lesen, Sichern und Löschen gehen immer. Kein Abo. Siehe die [Nutzungsbedingungen](/nutzungsbedingungen/)."],
          ["Wo ist der Quellcode?", "Im [GitHub-Repository](https://github.com/bytepotato-ug/pizzini), unter der Lizenz AGPL-3.0-or-later. Das Relay-Programm wird reproduzierbar gebaut, und seine signierten Prüfsummen stehen im Transparenzlog im selben Repository."],
        ] },
      ],
    },
  },

  terms: {
    en: {
      path: "/terms/",
      title: "Pizzini terms of use",
      description: "Terms of use for the Pizzini app: license, trial, price and liability.",
      h1: "Terms of use",
      blocks: [
        { h: "Provider", p: ["Pizzini is provided by {{company}}. Contact and address: see the [imprint](/imprint/)."] },
        { h: "License", p: [
          "The source code of Pizzini is free software under the GNU Affero General Public License, version 3 or later. Its terms are in the [repository](https://github.com/bytepotato-ug/pizzini/blob/main/LICENSE).",
          "The app that you download from the Apple App Store is licensed to you under Apple's Licensed Application End User License Agreement (Standard EULA), which you can read at https://www.apple.com/legal/internet-services/itunes/dev/stdeula/. On Google Play, these terms apply together with the Google Play Terms of Service.",
        ] },
        { h: "No independent audit yet", p: [
          "Pizzini has not had an independent security audit yet. It can contain flaws and can change. Read the [security model](https://github.com/bytepotato-ug/pizzini/blob/main/docs/SECURITY-MODEL.md) before you rely on Pizzini where your safety is at stake.",
        ] },
        { h: "Price and purchase", p: [
          "The app is free to download. A free trial gives you all functions for 3 days; it ends by itself, costs nothing and does not turn into a purchase. After that you can unlock the app for good with a single in-app purchase; the price is shown in the app before you buy. There is no subscription. Without the purchase, sending messages, adding contacts and creating groups are locked after the trial. Receiving and reading messages, backup, transfer, the app lock and deleting your data always work. A purchase in the App Store covers iPhone, iPad and Mac with the same Apple Account; a purchase on Google Play covers Android devices with the same Google account. Source code and builds you compile yourself remain free software as described above.",
          "Payment, refunds, Family Sharing and your right of withdrawal are handled by Apple or Google under their terms. We receive no information about who buys.",
        ] },
        { h: "Your responsibility", p: [
          "Keep your passcode, your recovery key and your device safe. We cannot reset them or restore your messages, because we hold neither. Please use Pizzini lawfully.",
        ] },
        { h: "Liability", p: [
          "We are liable without limit for intent, gross negligence, injury to life, body or health, and under the Product Liability Act. For slight negligence we are liable only for the breach of essential contractual obligations, and then limited to the typical, foreseeable damage. Statutory rights of consumers remain unaffected.",
        ] },
      ],
    },
    de: {
      path: "/nutzungsbedingungen/",
      title: "Pizzini Nutzungsbedingungen",
      description: "Nutzungsbedingungen der App Pizzini: Lizenz, Testphase, Kaufpreis und Haftung.",
      h1: "Nutzungsbedingungen",
      blocks: [
        { h: "Anbieter", p: ["Pizzini wird angeboten von der {{company}}. Kontakt und Anschrift: siehe [Impressum](/impressum/)."] },
        { h: "Lizenz", p: [
          "Der Quellcode von Pizzini ist freie Software unter der GNU Affero General Public License, Version 3 oder neuer. Die Bedingungen stehen im [Repository](https://github.com/bytepotato-ug/pizzini/blob/main/LICENSE).",
          "Die App, die Sie aus dem Apple App Store laden, wird Ihnen unter Apples Endbenutzer-Lizenzvertrag für lizenzierte Anwendungen (Standard-EULA) lizenziert; Sie können ihn unter https://www.apple.com/legal/internet-services/itunes/dev/stdeula/ lesen. Bei Google Play gelten diese Bedingungen zusammen mit den Nutzungsbedingungen von Google Play.",
        ] },
        { h: "Noch kein unabhängiges Audit", p: [
          "Pizzini hatte noch kein unabhängiges Sicherheitsaudit. Es kann Fehler enthalten und sich ändern. Lesen Sie das [Sicherheitsmodell](https://github.com/bytepotato-ug/pizzini/blob/main/docs/SECURITY-MODEL.md) (auf Englisch), bevor Sie sich auf Pizzini verlassen, wo Ihre Sicherheit auf dem Spiel steht.",
        ] },
        { h: "Preis und Kauf", p: [
          "Der Download der App ist kostenlos. Eine kostenlose Testphase gibt Ihnen 3 Tage lang alle Funktionen; sie endet von selbst, kostet nichts und wird nicht zu einem Kauf. Danach können Sie die App mit einem einmaligen In-App-Kauf dauerhaft freischalten; der Preis steht vor dem Kauf in der App. Es gibt kein Abo. Ohne den Kauf sind nach der Testphase das Senden von Nachrichten, das Hinzufügen von Kontakten und das Erstellen von Gruppen gesperrt. Empfangen und Lesen von Nachrichten, Sicherung, Übertragung, App-Sperre und das Löschen Ihrer Daten gehen immer. Ein Kauf im App Store gilt für iPhone, iPad und Mac mit demselben Apple Account, ein Kauf bei Google Play für Android-Geräte mit demselben Google-Konto. Der Quelltext und selbst gebaute Fassungen bleiben freie Software, wie oben beschrieben.",
          "Zahlung, Erstattungen, Familienfreigabe und Ihr Widerrufsrecht wickeln Apple oder Google nach ihren Bedingungen ab. Wir erhalten keine Angaben dazu, wer kauft.",
        ] },
        { h: "Ihre Verantwortung", p: [
          "Bewahren Sie Ihren Code, Ihren Wiederherstellungsschlüssel und Ihr Gerät sicher auf. Wir können sie nicht zurücksetzen und Ihre Nachrichten nicht wiederherstellen, weil wir beides nicht haben. Bitte nutzen Sie Pizzini rechtmäßig.",
        ] },
        { h: "Haftung", p: [
          "Wir haften unbeschränkt bei Vorsatz, grober Fahrlässigkeit, Verletzung von Leben, Körper oder Gesundheit und nach dem Produkthaftungsgesetz. Bei leichter Fahrlässigkeit haften wir nur für die Verletzung wesentlicher Vertragspflichten, und dann begrenzt auf den typischen, vorhersehbaren Schaden. Gesetzliche Rechte von Verbrauchern bleiben unberührt.",
        ] },
      ],
    },
  },

  privacy: {
    en: {
      path: "/privacy/",
      title: "Pizzini privacy policy",
      description: "How Pizzini and this website handle data.",
      h1: "Privacy policy",
      blocks: [
        { h: "In short", p: [
          "Pizzini has no accounts and asks for no phone number, email address or contacts. Your messages, contacts and keys live in an encrypted database on your own device. The app connects to our relay servers only through Tor, so we never see your IP address. There is no analytics, no advertising, no tracking and no crash-reporting software in the app; it uses open-source libraries such as libsignal and the Tor client Arti. This website sets no cookies and stores nothing in your browser.",
        ] },
        { h: "Who is responsible", p: ["{{company}}, {{address}}. Email: {{mail}}."] },
        { h: "What the app does not collect", p: [
          "We receive no name, phone number, email address, address book, location, advertising identifier or usage statistics from the app, and we use no crash reporting service of our own. Message content, contacts, keys and attachments are stored only on your devices.",
        ] },
        { h: "Our relay servers", p: [
          "The app delivers messages through relays. The three relays of the built-in fleet are Tor onion services that all run on one server in Germany, which we operate. The server is rented from Hetzner Online GmbH (Germany).",
          "Every connection reaches a relay through Tor. The relay therefore never sees your IP address.",
          "What a relay processes to forward your messages: a random technical address of your account (not your name and not a phone number), the times at which you are connected, which of your devices connect, the list of your linked devices, the destination of each message, and its size and timing. The message itself is sealed and encrypted; a relay cannot read it and does not record the sender as a field of a message. It can still tell which connected address sends a message to which destination, and your address is the same for all your contacts and on all three relays (it is the public key of your identity). We cannot link these technical addresses to a person.",
          "If the recipient is offline, the relay stores the sealed message on its disk, additionally encrypted, until the recipient collects it or until the expiry set by the sender, at most 7 days. The number of waiting messages per recipient is capped.",
          "Where you enable push notifications, the relay stores your push address (an Apple device token, or the web address of your UnifiedPush distributor) so that it can wake your phone. It deletes the entry 30 days after the app last refreshed it. The relay also keeps small encrypted protection counters (against replay and abuse). Routing tables and replay lists live in memory only and are wiped when the relay restarts.",
          "A relay writes no per-user events to its log. Its log shows only technical lines such as a closed connection with an internal address. The system log of the server is deleted after 14 days at the latest. It can also contain the IP addresses of unsolicited connection attempts to the server that its firewall blocked. These come from outside Pizzini and not from the app, which only connects through Tor.",
          "Legal basis: providing the message service that you use (Art. 6(1)(b) GDPR) and our legitimate interest in running and protecting it (Art. 6(1)(f) GDPR).",
        ] },
        { h: "Push notifications", p: [
          "iPhone, iPad and Mac: to wake the app, the relay sends your device token to Apple's Push Notification service together with the fixed text \"New message\". There is no sender, no peer information and no message content in it. Apple processes the token and technical data as an independent controller under its own privacy policy.",
          "Android: Pizzini does not use Google's push service. If you choose a UnifiedPush distributor, the relay sends it a wake-up request with a fixed four-byte body that carries no message content, to the web address you registered, directly and not through Tor. The distributor learns the IP address of our relay server and the time of each wake-up, and nothing else. Which distributor you use is your decision; its provider is responsible for it.",
        ] },
        { h: "Connections outside Tor", p: [
          "Two kinds of connections do not go through Tor. Both are limited to what is listed here.",
          "- The iPhone, iPad and Mac app checks the relay programs against our public transparency log. It fetches the log file from raw.githubusercontent.com (GitHub, a service of GitHub, Inc., USA) over HTTPS. GitHub sees your IP address and the time of the request, and nothing about your chats. Its privacy statement applies.",
          "- On iPhone, if the Tor connection stalls, the app asks Apple's captive-portal address (captive.apple.com) whether you are behind a login page of a Wi-Fi network. Apple sees your IP address and the time of the request.",
        ] },
        { h: "What the app asks your device for", p: [
          "- Camera: to scan QR codes when you add a contact or move to a new device. Nothing is recorded or uploaded.",
          "- Microphone (iPhone, iPad, Mac and Android): to record a voice message while you hold the button. The recording is sent encrypted to the recipient and is not stored outside the app.",
          "- Face ID, Touch ID or the device passcode: to unlock the app. Your device handles this; we receive nothing.",
          "- Local network: to move your data directly to a new phone or to link a second device. The data does not pass through a server.",
          "- Notifications: to alert you to new messages, as described above.",
          "Files and photos that you send are chosen with the system picker.",
        ] },
        { h: "Backup and moving to a new device", p: [
          "You create a backup file yourself and save it where you choose. It is encrypted with a recovery key that only you hold. Pizzini uploads nothing and we receive nothing. A transfer to a new phone goes directly between your two phones over your local network.",
        ] },
        { h: "Purchase", p: [
          "Apple (App Store) or Google (Google Play) processes the sale of the app as an independent controller. We receive no personal data about who buys, only sales figures without personal reference. The trial and the purchase in the app run through Apple's or Google's own purchase function, not over Tor. Apple or Google therefore learns that you use Pizzini and, if you buy, that you bought it; neither learns your contacts, your messages or your Pizzini address from this. The app checks the purchase on your device and sends no receipts to a server of ours; the relays learn nothing about it. In the Android version from Google Play we switched off the usage reporting of Google's billing library.",
        ] },
        { h: "This website", p: [
          "The website is hosted on a server of Hetzner Online GmbH in Finland and delivered through Cloudflare, Inc. (content delivery and protection against attacks). Cloudflare processes your IP address and technical data of each request to deliver the page and protect it. The legal basis is our legitimate interest in a secure and fast website (Art. 6(1)(f) GDPR). Cloudflare is certified under the EU-U.S. Data Privacy Framework, and Cloudflare's data processing addendum applies to our use of the service.",
          "Our server keeps no access logs. Error logs can contain an IP address; they are deleted after 14 days at the latest.",
          "This website uses no cookies and stores nothing on your device. It loads no fonts, scripts or images from other servers. Links to GitHub and other sites are ordinary links: nothing is sent to them unless you follow one.",
        ] },
        { h: "How long we keep data", p: [
          "On your device: until you delete the app or the data.",
          "At a relay: waiting messages at most 7 days, push registrations 30 days after the last refresh, the server's system log at most 14 days.",
          "On this website: no access logs; error logs at most 14 days.",
        ] },
        { h: "Your rights", p: [
          "You have the right to access, rectification, erasure, restriction of processing and data portability (Art. 15 to 20 GDPR) and the right to object to processing based on legitimate interests (Art. 21 GDPR). Because the relays work with random technical addresses and we cannot link them to you, we may be unable to identify you for a request unless you give us such information (Art. 11 GDPR).",
          "You can complain to a data protection supervisory authority, for example the State Commissioner for Data Protection of Lower Saxony (Die Landesbeauftragte für den Datenschutz Niedersachsen).",
          "You are not obliged to provide personal data. There is no automated decision-making.",
        ] },
        { h: "Changes", p: ["We update this policy when the app or the servers change. The date is at the top."] },
      ],
    },
    de: {
      path: "/datenschutz/",
      title: "Pizzini Datenschutzerklärung",
      description: "Wie Pizzini und diese Website mit Daten umgehen.",
      h1: "Datenschutzerklärung",
      note: "Die englische Fassung dieser Erklärung (Privacy policy) ist maßgeblich.",
      blocks: [
        { h: "Kurz gesagt", p: [
          "Pizzini hat keine Konten und fragt weder nach Telefonnummer noch nach E-Mail-Adresse oder Kontakten. Ihre Nachrichten, Kontakte und Schlüssel liegen in einer verschlüsselten Datenbank auf Ihrem eigenen Gerät. Die App verbindet sich mit unseren Relay-Servern ausschließlich über Tor, wir sehen Ihre IP-Adresse also nie. Es gibt keine Analyse, keine Werbung, kein Tracking und keine Absturzmelde-Software in der App; sie nutzt quelloffene Bibliotheken wie libsignal und den Tor-Client Arti. Diese Website setzt keine Cookies und speichert nichts in Ihrem Browser.",
        ] },
        { h: "Verantwortlicher", p: ["{{company}}, {{address}}. E-Mail: {{mail}}."] },
        { h: "Was die App nicht erhebt", p: [
          "Wir erhalten von der App keinen Namen, keine Telefonnummer, keine E-Mail-Adresse, kein Adressbuch, keinen Standort, keine Werbekennung und keine Nutzungsstatistik, und wir setzen keinen eigenen Absturzberichts-Dienst ein. Nachrichteninhalte, Kontakte, Schlüssel und Anhänge liegen ausschließlich auf Ihren Geräten.",
        ] },
        { h: "Unsere Relay-Server", p: [
          "Die App liefert Nachrichten über Relays aus. Die drei Relays der eingebauten Flotte sind Tor-Onion-Dienste, die alle auf einem Server in Deutschland laufen, den wir betreiben. Der Server ist bei der Hetzner Online GmbH (Deutschland) gemietet.",
          "Jede Verbindung erreicht ein Relay über Tor. Das Relay sieht Ihre IP-Adresse deshalb nie.",
          "Was ein Relay verarbeitet, um Ihre Nachrichten weiterzuleiten: eine zufällige technische Adresse Ihres Kontos (nicht Ihr Name und keine Telefonnummer), die Zeiten, zu denen Sie verbunden sind, welche Ihrer Geräte sich verbinden, die Liste Ihrer gekoppelten Geräte, das Ziel jeder Nachricht sowie ihre Größe und ihren Zeitpunkt. Die Nachricht selbst ist versiegelt und verschlüsselt; ein Relay kann sie nicht lesen und führt den Absender nicht als Feld einer Nachricht. Es kann aber erkennen, von welcher verbundenen Adresse eine Nachricht an welches Ziel geht, und Ihre Adresse ist für alle Ihre Kontakte und auf allen drei Relays dieselbe (sie ist der öffentliche Schlüssel Ihrer Identität). Diese technischen Adressen können wir keiner Person zuordnen.",
          "Ist der Empfänger offline, speichert das Relay die versiegelte Nachricht auf seiner Platte, zusätzlich verschlüsselt, bis der Empfänger sie abholt oder bis zum vom Absender gesetzten Ablauf, höchstens 7 Tage. Die Zahl der wartenden Nachrichten je Empfänger ist begrenzt.",
          "Wenn Sie Push-Mitteilungen aktivieren, speichert das Relay Ihre Push-Adresse (ein Apple-Gerätetoken oder die Webadresse Ihres UnifiedPush-Verteilers), um Ihr Handy wecken zu können. Es löscht den Eintrag 30 Tage nach der letzten Erneuerung durch die App. Außerdem führt das Relay kleine verschlüsselte Schutzzähler (gegen Wiederholung und Missbrauch). Routing-Tabellen und Wiederholungslisten liegen nur im Arbeitsspeicher und werden beim Neustart des Relays gelöscht.",
          "Ein Relay schreibt keine Ereignisse einzelner Nutzer in sein Protokoll. Es zeigt nur technische Zeilen wie eine geschlossene Verbindung mit einer internen Adresse. Das Systemprotokoll des Servers wird spätestens nach 14 Tagen gelöscht. Es kann außerdem die IP-Adressen unerwünschter Verbindungsversuche zum Server enthalten, die seine Firewall abgewiesen hat. Sie kommen von außerhalb von Pizzini und nicht von der App, die sich nur über Tor verbindet.",
          "Rechtsgrundlage: die Erbringung des Nachrichtendienstes, den Sie nutzen (Art. 6 Abs. 1 lit. b DSGVO), und unser berechtigtes Interesse am Betrieb und Schutz des Dienstes (Art. 6 Abs. 1 lit. f DSGVO).",
        ] },
        { h: "Push-Mitteilungen", p: [
          "iPhone, iPad und Mac: Um die App zu wecken, schickt das Relay Ihr Gerätetoken zusammen mit dem festen Text „New message“ an Apples Push-Dienst. Absender, Angaben zur Gegenstelle und Nachrichteninhalt stehen nicht darin. Apple verarbeitet das Token und technische Daten als eigener Verantwortlicher nach seiner eigenen Datenschutzerklärung.",
          "Android: Pizzini nutzt Googles Push-Dienst nicht. Wählen Sie einen UnifiedPush-Verteiler, schickt das Relay ihm eine Weckanfrage mit einem festen Inhalt von vier Bytes ohne Nachrichteninhalt an die Webadresse, die Sie hinterlegt haben, direkt und nicht über Tor. Der Verteiler erfährt die IP-Adresse unseres Relay-Servers und den Zeitpunkt jedes Weckrufs, sonst nichts. Welchen Verteiler Sie nutzen, entscheiden Sie; sein Anbieter ist dafür verantwortlich.",
        ] },
        { h: "Verbindungen außerhalb von Tor", p: [
          "Zwei Arten von Verbindungen laufen nicht über Tor. Beide beschränken sich auf das, was hier steht.",
          "- Die App für iPhone, iPad und Mac prüft die Relay-Programme gegen unser öffentliches Transparenzlog. Sie holt die Logdatei von raw.githubusercontent.com (GitHub, ein Dienst der GitHub, Inc., USA) über HTTPS. GitHub sieht Ihre IP-Adresse und den Zeitpunkt der Anfrage, aber nichts über Ihre Chats. Dessen Datenschutzerklärung gilt.",
          "- Auf dem iPhone fragt die App, wenn die Tor-Verbindung stockt, die Captive-Portal-Adresse von Apple (captive.apple.com), ob Sie hinter der Anmeldeseite eines WLANs hängen. Apple sieht Ihre IP-Adresse und den Zeitpunkt der Anfrage.",
        ] },
        { h: "Was die App von Ihrem Gerät braucht", p: [
          "- Kamera: zum Scannen von QR-Codes, wenn Sie einen Kontakt hinzufügen oder auf ein neues Gerät umziehen. Nichts wird aufgezeichnet oder hochgeladen.",
          "- Mikrofon (iPhone, iPad, Mac und Android): um eine Sprachnachricht aufzunehmen, solange Sie die Taste halten. Die Aufnahme geht verschlüsselt an den Empfänger und wird außerhalb der App nicht gespeichert.",
          "- Face ID, Touch ID oder der Gerätecode: zum Entsperren der App. Das erledigt Ihr Gerät; wir erhalten nichts.",
          "- Lokales Netzwerk: um Ihre Daten direkt auf ein neues Handy zu übertragen oder ein zweites Gerät zu koppeln. Die Daten laufen nicht über einen Server.",
          "- Mitteilungen: um Sie auf neue Nachrichten hinzuweisen, wie oben beschrieben.",
          "Dateien und Fotos, die Sie senden, wählen Sie mit der Auswahl des Systems aus.",
        ] },
        { h: "Sicherung und Umzug auf ein neues Gerät", p: [
          "Eine Sicherungsdatei erstellen Sie selbst und speichern sie, wo Sie wollen. Sie ist mit einem Wiederherstellungsschlüssel verschlüsselt, den nur Sie haben. Pizzini lädt nichts hoch, und wir erhalten nichts. Eine Übertragung auf ein neues Handy läuft direkt zwischen Ihren beiden Handys über Ihr lokales Netz.",
        ] },
        { h: "Kauf", p: [
          "Den Verkauf der App wickelt Apple (App Store) bzw. Google (Google Play) als eigener Verantwortlicher ab. Wir erhalten keine personenbezogenen Daten dazu, wer kauft, nur Verkaufszahlen ohne Personenbezug. Testphase und Kauf in der App laufen über die Kauffunktion von Apple bzw. Google, nicht über Tor. Apple bzw. Google erfährt dadurch, dass Sie Pizzini nutzen und, wenn Sie kaufen, dass Sie es gekauft haben, aber weder Ihre Kontakte noch Ihre Nachrichten noch Ihre Pizzini-Adresse. Die App prüft den Kauf auf Ihrem Gerät und schickt keine Belege an einen Server von uns; die Relays erfahren davon nichts. In der Android-Fassung aus Google Play haben wir die Nutzungsberichte der Google-Abrechnungsbibliothek abgeschaltet.",
        ] },
        { h: "Diese Website", p: [
          "Die Website wird auf einem Server der Hetzner Online GmbH in Finnland gehostet und über Cloudflare, Inc. ausgeliefert (Content Delivery und Schutz vor Angriffen). Cloudflare verarbeitet Ihre IP-Adresse und technische Daten jeder Anfrage, um die Seite auszuliefern und zu schützen. Rechtsgrundlage ist unser berechtigtes Interesse an einer sicheren und schnellen Website (Art. 6 Abs. 1 lit. f DSGVO). Cloudflare ist nach dem EU-U.S. Data Privacy Framework (EU-US-Datenschutzrahmen) zertifiziert, und für unsere Nutzung des Dienstes gilt der Auftragsverarbeitungsvertrag (Data Processing Addendum) von Cloudflare.",
          "Unser Server speichert keine Zugriffsprotokolle. Fehlerprotokolle können eine IP-Adresse enthalten; sie werden spätestens nach 14 Tagen gelöscht.",
          "Diese Website verwendet keine Cookies und speichert nichts auf Ihrem Gerät. Sie lädt keine Schriftarten, Skripte oder Bilder von anderen Servern. Links zu GitHub und anderen Seiten sind gewöhnliche Links: Dorthin wird nichts gesendet, solange Sie keinem folgen.",
        ] },
        { h: "Wie lange wir Daten speichern", p: [
          "Auf Ihrem Gerät: bis Sie die App oder die Daten löschen.",
          "An einem Relay: wartende Nachrichten höchstens 7 Tage, Push-Anmeldungen 30 Tage nach der letzten Erneuerung, das Systemprotokoll des Servers höchstens 14 Tage.",
          "Auf dieser Website: keine Zugriffsprotokolle; Fehlerprotokolle höchstens 14 Tage.",
        ] },
        { h: "Ihre Rechte", p: [
          "Sie haben das Recht auf Auskunft, Berichtigung, Löschung, Einschränkung der Verarbeitung und Datenübertragbarkeit (Art. 15 bis 20 DSGVO) sowie das Recht, einer Verarbeitung auf Grundlage berechtigter Interessen zu widersprechen (Art. 21 DSGVO). Weil die Relays mit zufälligen technischen Adressen arbeiten und wir sie Ihnen nicht zuordnen können, können wir Sie bei einem Antrag womöglich nicht identifizieren, sofern Sie uns keine solchen Angaben nennen (Art. 11 DSGVO).",
          "Sie können sich bei einer Datenschutz-Aufsichtsbehörde beschweren, zum Beispiel bei der Aufsichtsbehörde „Die Landesbeauftragte für den Datenschutz Niedersachsen“.",
          "Sie sind nicht verpflichtet, personenbezogene Daten bereitzustellen. Eine automatisierte Entscheidungsfindung findet nicht statt.",
        ] },
        { h: "Änderungen", p: ["Wir aktualisieren diese Erklärung, wenn sich App oder Server ändern. Das Datum steht oben."] },
      ],
    },
  },

  imprint: {
    en: {
      path: "/imprint/",
      title: "Imprint",
      description: "Legal notice of Pizzini.",
      h1: "Imprint",
      imprint: {
        provider: "Information pursuant to § 5 DDG (German Digital Services Act)",
        represented: "Represented by",
        managingDirector: "Managing Director",
        register: "Commercial register",
        registerText: "Register court: Amtsgericht Göttingen (Local Court of Göttingen). Register number: HRB 208225",
        vat: "VAT identification number",
        vatText: "VAT identification number pursuant to § 27a of the German VAT Act (UStG): DE463646822",
        contact: "Contact",
        email: "Email",
        disputeTitle: "Consumer dispute resolution",
        dispute: [
          "The European Commission's online dispute resolution platform (ODR platform) was discontinued on 20 July 2025 and is no longer available.",
          "We are neither willing nor obliged to take part in dispute resolution proceedings before a consumer arbitration board within the meaning of the German Consumer Dispute Resolution Act (VSBG).",
        ],
        country: "Germany",
      },
    },
    de: {
      path: "/impressum/",
      title: "Impressum",
      description: "Anbieterkennzeichnung von Pizzini.",
      h1: "Impressum",
      imprint: {
        provider: "Angaben gemäß § 5 DDG (Digitale-Dienste-Gesetz)",
        represented: "Vertreten durch",
        managingDirector: "Geschäftsführer",
        register: "Handelsregister",
        registerText: "Registergericht: Amtsgericht Göttingen. Registernummer: HRB 208225",
        vat: "Umsatzsteuer-Identifikationsnummer",
        vatText: "Umsatzsteuer-Identifikationsnummer gemäß § 27a Umsatzsteuergesetz: DE463646822",
        contact: "Kontakt",
        email: "E-Mail",
        disputeTitle: "Verbraucherstreitbeilegung",
        dispute: [
          "Die Online-Streitbeilegungsplattform (OS-Plattform) der Europäischen Kommission wurde am 20. Juli 2025 eingestellt und ist nicht mehr verfügbar.",
          "Wir sind weder bereit noch verpflichtet, an Streitbeilegungsverfahren vor einer Verbraucherschlichtungsstelle im Sinne des Verbraucherstreitbeilegungsgesetzes (VSBG) teilzunehmen.",
        ],
        country: "Deutschland",
      },
    },
  },
};

export const LLMS = `# Pizzini

> End-to-end encrypted private chat over Tor. Post-quantum. No phone number, no account. Open source (AGPL-3.0-or-later), no external audit yet.

## Pages
- [Start page](https://pizzini.app/): what Pizzini is and what it does not protect
- [Support](https://pizzini.app/support/): getting help, reporting problems, common questions
- [Terms of use](https://pizzini.app/terms/)
- [Startseite auf Deutsch](https://pizzini.app/de/)
- [Hilfe auf Deutsch](https://pizzini.app/hilfe/)

## Source and documentation
- [Repository](https://github.com/bytepotato-ug/pizzini)
- [Security model](https://github.com/bytepotato-ug/pizzini/blob/main/docs/SECURITY-MODEL.md)
- [Protocol](https://github.com/bytepotato-ug/pizzini/blob/main/docs/PROTOCOL.md)
- [Security policy](https://github.com/bytepotato-ug/pizzini/blob/main/SECURITY.md)
`;
