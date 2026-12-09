// Texts of the new pizzini.app pages (start, business, security, journalists, compare), English (binding) and German.
// The legal pages, support and terms stay in ../content.mjs (written elsewhere, not touched here).
//
// Mini markup inside a string: [text](url) is a link, `code` is code. Rule of the house: no dash as punctuation
// (build.mjs stops on it), no contact values anywhere outside the legal pages.
// Every technical statement is taken from docs/SECURITY-MODEL.md, README.md, docs/PROTOCOL.md or the code, and says
// "beta" and "no external audit yet" where that matters. German pages address the reader formally ("Sie").

export const GH = "https://github.com/bytepotato-ug/pizzini";
export const GHB = `${GH}/blob/main`;
export const STAND = { en: "As of 9 December 2026", de: "Stand: 9. Dezember 2026" };

// ---- sources of the comparison (compare page) ----------------------------------------------------------------------
// Each: [id, title, url, what it shows]. Fetched on 2026-12-09.
export const SOURCES = [
  [3, "Signal: Signal Protocol and Post-Quantum Ratchets (2025-10-02)", "https://signal.org/blog/spqr/", { en: "SPQR (ML-KEM 768) as a third ratchet next to PQXDH and the Double Ratchet, rolled out gradually.", de: "SPQR (ML-KEM 768) als dritte Ratsche neben PQXDH und Double Ratchet, schrittweise ausgerollt." }],
  [4, "Signal: Phone number privacy and usernames (2024-02-20)", "https://signal.org/blog/phone-number-privacy-usernames/", { en: "A phone number is still needed to sign up.", de: "Für die Anmeldung ist weiterhin eine Telefonnummer nötig." }],
  [5, "Signal: start page", "https://signal.org/", { en: "Free; independent nonprofit; Signal Technology Foundation, a 501(c)(3) nonprofit.", de: "Kostenlos; unabhängige Non-Profit-Organisation; Signal Technology Foundation, gemeinnützig nach 501(c)(3)." }],
  [6, "Signal-Server on GitHub", "https://github.com/signalapp/Signal-Server", { en: "Server source code under AGPL-3.0.", de: "Server-Quellcode unter AGPL-3.0." }],
  [8, "WhatsApp: usernames FAQ", "https://www.whatsapp.com/usernames-faq/", { en: "A phone number is still needed to register and use WhatsApp.", de: "Zum Registrieren und Nutzen von WhatsApp ist weiterhin eine Telefonnummer nötig." }],
  [9, "WhatsApp: start page", "https://www.whatsapp.com/", { en: "Messaging and calling \u201cfor free\u201d, data charges may apply.", de: "Nachrichten und Anrufe \u201ekostenlos\u201c, Datenkosten können anfallen." }],
  [7, "WhatsApp: security page", "https://www.whatsapp.com/security", { en: "Checked on 2026-12-09: the page does not mention post-quantum cryptography.", de: "Geprüft am 09.12.2026: Die Seite erwähnt Post-Quanten-Kryptografie nicht." }],
  [10, "Threema: Quantum-secure future (2026-02-24)", "https://threema.com/en/blog/quantum-secure-future", { en: "Partnership with IBM Research; post-quantum methods to be added gradually; no date given.", de: "Partnerschaft mit IBM Research; Post-Quanten-Verfahren sollen schrittweise ergänzt werden; kein Termin genannt." }],
  [11, "Threema Work: pricing", "https://threema.com/en/work/pricing", { en: "Core 3.00 and Professional 5.00 per user per month, annual payment; net or gross is not stated.", de: "Core 3,00 und Professional 5,00 je Nutzer und Monat bei jährlicher Zahlung; netto oder brutto steht nicht dabei." }],
  [12, "Threema: Threema ID", "https://threema.com/en/faq/threema-id", { en: "The identity does not depend on a phone number.", de: "Die Identität hängt nicht an einer Telefonnummer." }],
  [13, "Threema: open source", "https://threema.com/en/open-source", { en: "Apps under AGPL-3.0; developed in Switzerland; server components are not mentioned on that page.", de: "Apps unter AGPL-3.0; Entwicklung in der Schweiz; Server-Komponenten werden auf der Seite nicht erwähnt." }],
  [14, "Threema: security and audits", "https://threema.com/en/security", { en: "Cure53 audit of the mobile apps (October 2020), desktop app examined (January 2024), formal proof of the Ibex protocol (July 2023).", de: "Cure53-Audit der Mobil-Apps (Oktober 2020), Desktop-App geprüft (Januar 2024), formaler Beweis des Ibex-Protokolls (Juli 2023)." }],
  [15, "Wire: Messaging Layer Security", "https://wire.com/en/messaging-layer-security", { en: "MLS is called post-quantum ready through cipher suite agility; no deployed post-quantum key exchange is stated; footer names Wire Swiss GmbH.", de: "MLS wird als Post-Quanten-bereit beschrieben (Cipher-Suite-Agilität); ein ausgerollter Post-Quanten-Schlüsselaustausch wird nicht genannt; Fußzeile nennt die Wire Swiss GmbH." }],
  [16, "Wire: pricing", "https://wire.com/en/pricing", { en: "Free up to 5 people; SMB 7.45 EUR per person per month on annual payment, 8.94 EUR monthly, up to 100 people.", de: "Kostenlos bis 5 Personen; SMB 7,45 EUR je Person und Monat bei jährlicher Zahlung, 8,94 EUR monatlich, bis 100 Personen." }],
  [17, "wire-server on GitHub", "https://github.com/wireapp/wire-server", { en: "Server source code under AGPL-3.0.", de: "Server-Quellcode unter AGPL-3.0." }],
  [18, "Element: pricing", "https://element.io/pricing", { en: "Community edition free and open source under AGPL; Enterprise priced per seat, no figure published; trademark holder Element Creations Ltd.", de: "Community-Edition kostenlos und Open Source unter AGPL; Enterprise je Platz, kein Preis veröffentlicht; Markeninhaber Element Creations Ltd." }],
  [19, "Matrix: This Week in Matrix (2026-12-04)", "https://matrix.org/blog/2026/12/04/this-week-in-matrix-2026-12-04/", { en: "New proposal MSC4597, post-quantum hybrid server signing keys; not accepted.", de: "Neuer Vorschlag MSC4597, hybride Post-Quanten-Serversignaturschlüssel; nicht angenommen." }],
  [1, "Pizzini: security model", `${GHB}/docs/SECURITY-MODEL.md`, { en: "What protects what, against whom, and the limits. Written against the code in the repository.", de: "Was wovor schützt, gegen wen, und die Grenzen. Gegen den Code im Repository geschrieben." }],
  [2, "Pizzini: store listing (planned price)", `${GHB}/docs/STORE-LISTING.md`, { en: "Paid app, 99.00 EUR, one purchase for iPhone, iPad and Mac; not yet on sale.", de: "Bezahlte App, 99,00 EUR, ein Kauf für iPhone, iPad und Mac; noch nicht im Verkauf." }],
  [20, "EU Commission: EU reinforces its cybersecurity with post-quantum cryptography (2025-06-23)", "https://digital-strategy.ec.europa.eu/en/news/eu-reinforces-its-cybersecurity-post-quantum-cryptography", { en: "Member states begin the move by the end of 2026; critical infrastructure no later than by the end of 2030.", de: "Mitgliedstaaten beginnen die Umstellung bis Ende 2026; kritische Infrastruktur spätestens bis Ende 2030." }],
  [21, "NIST IR 8547: Transition to post-quantum cryptography standards (initial public draft, 2024-11-12; final published 2026-10-27)", "https://csrc.nist.gov/pubs/ir/8547/ipd", { en: "The draft marks quantum-vulnerable public-key algorithms as deprecated after 2030 and disallowed after 2035, and names the \u201charvest now, decrypt later\u201d threat for confidentiality.", de: "Der Entwurf führt quantenverwundbare Public-Key-Verfahren als veraltet nach 2030 und unzulässig nach 2035 und nennt die Bedrohung \u201eharvest now, decrypt later\u201c für die Vertraulichkeit." }],
];

// ---- comparison table ----------------------------------------------------------------------------------------------
// Cells: [text, [source ids]]. "nf" means "no public statement found" (shown muted), "nc" means "not compared".
export const COMPARE = {
  cols: ["Pizzini", "Signal", "WhatsApp", "Threema Work", "Wire", "Element"],
  rows: [
    {
      en: "Message contents post-quantum",
      de: "Nachrichteninhalt post-quantum",
      cells: [
        [{ en: "Yes: PQXDH with ML-KEM-1024 and X25519, plus the SPQR ratchet", de: "Ja: PQXDH mit ML-KEM-1024 und X25519, dazu die SPQR-Ratsche" }, [1]],
        [{ en: "Yes: PQXDH and SPQR (ML-KEM 768), rolled out gradually since 2025-10-02", de: "Ja: PQXDH und SPQR (ML-KEM 768), seit 02.10.2025 schrittweise ausgerollt" }, [3]],
        [{ en: "No public statement found", de: "Keine öffentliche Aussage gefunden", nf: 1 }, [7]],
        [{ en: "Announced on 2026-02-24, no date given", de: "Angekündigt am 24.02.2026, ohne Termin" }, [10]],
        [{ en: "Called post-quantum ready (cipher suite agility); no deployed key exchange stated", de: "Als Post-Quanten-bereit beschrieben (Cipher-Suite-Agilität); kein ausgerollter Schlüsselaustausch genannt" }, [15]],
        [{ en: "No public statement found", de: "Keine öffentliche Aussage gefunden", nf: 1 }, [18, 19]],
      ],
    },
    {
      en: "Identity and authenticity post-quantum",
      de: "Identität und Echtheit post-quantum",
      cells: [
        [{ en: "Yes: ML-DSA-65 next to the classical signature, with limits (trust on first use without a card)", de: "Ja: ML-DSA-65 neben der klassischen Signatur, mit Grenzen (Vertrauen beim ersten Kontakt ohne Karte)" }, [1]],
        [{ en: "No public statement found", de: "Keine öffentliche Aussage gefunden", nf: 1 }, [3]],
        [{ en: "No public statement found", de: "Keine öffentliche Aussage gefunden", nf: 1 }, [7]],
        [{ en: "No public statement found", de: "Keine öffentliche Aussage gefunden", nf: 1 }, [10]],
        [{ en: "No public statement found", de: "Keine öffentliche Aussage gefunden", nf: 1 }, [15]],
        [{ en: "Proposal only (MSC4597, post-quantum server signing keys, not accepted)", de: "Nur ein Vorschlag (MSC4597, Post-Quanten-Serversignaturschlüssel, nicht angenommen)" }, [19]],
      ],
    },
    {
      en: "Phone number needed to register",
      de: "Telefonnummer zur Registrierung nötig",
      cells: [
        [{ en: "No: random IDs, contacts by QR code or card", de: "Nein: zufällige Kennungen, Kontakte per QR-Code oder Karte" }, [1]],
        [{ en: "Yes", de: "Ja" }, [4]],
        [{ en: "Yes", de: "Ja" }, [8]],
        [{ en: "No: the identity does not depend on a number", de: "Nein: die Identität hängt nicht an einer Nummer" }, [12]],
        [{ en: "Not compared", de: "Nicht verglichen", nc: 1 }, []],
        [{ en: "Not compared", de: "Nicht verglichen", nc: 1 }, []],
      ],
    },
    {
      en: "Source code open",
      de: "Quellcode offen",
      cells: [
        [{ en: "Yes: apps, crypto core and relay, AGPL-3.0-or-later", de: "Ja: Apps, Krypto-Kern und Relay, AGPL-3.0-or-later" }, [1]],
        [{ en: "Server: AGPL-3.0", de: "Server: AGPL-3.0" }, [6]],
        [{ en: "No published source code found", de: "Kein veröffentlichter Quellcode gefunden", nf: 1 }, []],
        [{ en: "Apps: AGPL-3.0; servers not mentioned on that page", de: "Apps: AGPL-3.0; Server auf der Seite nicht erwähnt" }, [13]],
        [{ en: "Server: AGPL-3.0", de: "Server: AGPL-3.0" }, [17]],
        [{ en: "Community edition: AGPL", de: "Community-Edition: AGPL" }, [18]],
      ],
    },
    {
      en: "Provider",
      de: "Anbieter",
      cells: [
        [{ en: "BYTEPOTATO UG (haftungsbeschränkt), Göttingen, Germany", de: "BYTEPOTATO UG (haftungsbeschränkt), Göttingen, Deutschland" }, []],
        [{ en: "Signal Technology Foundation, US nonprofit", de: "Signal Technology Foundation, US-Non-Profit-Organisation" }, [5]],
        [{ en: "Not compared", de: "Nicht verglichen", nc: 1 }, []],
        [{ en: "Developed in Switzerland", de: "Entwicklung in der Schweiz" }, [13]],
        [{ en: "Wire Swiss GmbH", de: "Wire Swiss GmbH" }, [15]],
        [{ en: "Element Creations Ltd (trademark holder)", de: "Element Creations Ltd (Markeninhaber)" }, [18]],
      ],
    },
    {
      en: "Price",
      de: "Preis",
      cells: [
        [{ en: "99 EUR once per person, one purchase for iPhone, iPad and Mac (planned, not on sale yet)", de: "99 EUR einmalig je Person, ein Kauf für iPhone, iPad und Mac (geplant, noch nicht im Verkauf)" }, [2]],
        [{ en: "Free", de: "Kostenlos" }, [5]],
        [{ en: "Free, data charges may apply", de: "Kostenlos, Datenkosten können anfallen" }, [9]],
        [{ en: "3.00 (Core) or 5.00 (Professional) per user per month, annual payment; net or gross not stated", de: "3,00 (Core) oder 5,00 (Professional) je Nutzer und Monat bei jährlicher Zahlung; netto oder brutto nicht angegeben" }, [11]],
        [{ en: "Free up to 5 people; SMB 7.45 EUR per person per month (annual), 8.94 EUR (monthly)", de: "Kostenlos bis 5 Personen; SMB 7,45 EUR je Person und Monat (jährlich), 8,94 EUR (monatlich)" }, [16]],
        [{ en: "Community free (self-hosted); Enterprise per seat, no figure published", de: "Community kostenlos (selbst betrieben); Enterprise je Platz, kein Preis veröffentlicht" }, [18]],
      ],
    },
  ],
};

// ---- UI strings ----------------------------------------------------------------------------------------------------
export const UI = {
  en: {
    skip: "Skip to content",
    brandAria: "Pizzini, start page",
    navAria: "Main",
    nav: { business: "For companies", security: "Security", journalists: "Journalists", compare: "Compare", support: "Support", source: "Source code" },
    langName: "Deutsch", langTitle: "Diese Seite auf Deutsch",
    footBeta: "Beta. No external security audit yet. Read what Pizzini does not protect against on the [security page](/security/).",
    footLegal: { privacy: "Privacy", terms: "Terms", imprint: "Imprint" },
    footLicense: "Pizzini is open source (AGPL-3.0-or-later).",
    notFoundTitle: "Page not found", notFoundText: "This page does not exist.", notFoundHome: "Back to the start page",
    theme: "Colours follow your device setting.",
    srSealed: "sealed",
  },
  de: {
    skip: "Zum Inhalt springen",
    brandAria: "Pizzini, Startseite",
    navAria: "Hauptmenü",
    nav: { business: "Für Unternehmen", security: "Sicherheit", journalists: "Journalisten", compare: "Vergleich", support: "Hilfe", source: "Quellcode" },
    langName: "English", langTitle: "This page in English",
    footBeta: "Beta. Noch kein externes Sicherheitsaudit. Was Pizzini nicht schützt, steht auf der [Sicherheitsseite](/de/sicherheit/).",
    footLegal: { privacy: "Datenschutz", terms: "Nutzungsbedingungen", imprint: "Impressum" },
    footLicense: "Pizzini ist Open Source (AGPL-3.0-or-later).",
    notFoundTitle: "Seite nicht gefunden", notFoundText: "Diese Seite gibt es nicht.", notFoundHome: "Zur Startseite",
    theme: "Die Farben folgen der Einstellung Ihres Geräts.",
    srSealed: "versiegelt",
  },
};

// Demo widget strings (chat windows with the attacker switch and the year slider).
export const DEMO = {
  en: {
    exampleNote: "Example conversations. All names, firms, numbers and figures are invented.",
    tabsAria: "Choose an example",
    composer: "Message",
    e2e: "End-to-end encrypted, post-quantum",
    attachment: "Attachment",
    toggle: "How an attacker sees it",
    attackerTitle: "What someone who records and stores everything sees",
    typical: "A typical messenger built on phone numbers (generic example, not a specific product)",
    pizzini: "Pizzini",
    rowFrom: "Sender", rowTo: "Recipient", rowIp: "IP addresses", rowTime: "Time", rowGroup: "Group members", rowContent: "Recorded content",
    rowId: "Identifiers", rowNet: "Network", rowWho: "Who sees the timing",
    typicalIds: "Phone numbers of both sides, tied to real people",
    typicalIp: "Visible to the provider and to anyone who watches its servers",
    typicalContent: "Encrypted today, with key exchange that a quantum computer could break later",
    pzId: "Random pseudonymous IDs, no phone number",
    pzNet: "Only Tor connections. Your IP address is not visible to the relay.",
    pzWho: "The relay operator sees IDs, times and sizes, never the content. Today that operator is us (see \u201cWhat we cannot do yet\u201d).",
    pzContent: "Sealed with X25519 and ML-KEM-1024 together: a quantum computer alone does not open it",
    year: "Look at the recording in the year",
    assume: "Assumption for this illustration only: classical key exchange is broken in 2033. Nobody knows the real year.",
    stillSealed: "Still sealed",
    readable: "Readable",
    illustration: "Illustration, not a prediction",
    sealing: "Sealing",
  },
  de: {
    exampleNote: "Beispielgespräche. Alle Namen, Firmen, Nummern und Zahlen sind erfunden.",
    tabsAria: "Beispiel wählen",
    composer: "Nachricht",
    e2e: "Ende-zu-Ende-verschlüsselt, post-quantum",
    attachment: "Anhang",
    toggle: "So sieht es ein Angreifer",
    attackerTitle: "Was sieht, wer alles mitschneidet und speichert",
    typical: "Ein typischer Messenger auf Basis von Telefonnummern (allgemeines Beispiel, kein bestimmtes Produkt)",
    pizzini: "Pizzini",
    rowFrom: "Absender", rowTo: "Empfänger", rowIp: "IP-Adressen", rowTime: "Uhrzeit", rowGroup: "Gruppenmitglieder", rowContent: "Mitgeschnittener Inhalt",
    rowId: "Kennungen", rowNet: "Netzwerk", rowWho: "Wer die Zeiten sieht",
    typicalIds: "Telefonnummern beider Seiten, an echte Personen gebunden",
    typicalIp: "Sichtbar für den Anbieter und für jeden, der dessen Server beobachtet",
    typicalContent: "Heute verschlüsselt, mit einem Schlüsselaustausch, den ein Quantencomputer später brechen könnte",
    pzId: "Zufällige Pseudonyme, keine Telefonnummer",
    pzNet: "Nur Tor-Verbindungen. Ihre IP-Adresse sieht das Relay nicht.",
    pzWho: "Der Relay-Betreiber sieht Kennungen, Zeiten und Größen, nie den Inhalt. Heute ist dieser Betreiber wir (siehe \u201eWas wir noch nicht können\u201c).",
    pzContent: "Versiegelt mit X25519 und ML-KEM-1024 gemeinsam: Ein Quantencomputer allein öffnet es nicht",
    year: "Aufzeichnung ansehen im Jahr",
    assume: "Annahme nur für diese Illustration: Der klassische Schlüsselaustausch wird 2033 gebrochen. Niemand kennt das echte Jahr.",
    stillSealed: "Noch versiegelt",
    readable: "Lesbar",
    illustration: "Illustration, keine Prognose",
    sealing: "Versiegelung",
  },
};

// ---- PAGES ---------------------------------------------------------------------------------------------------------
export const PAGES = {
  en: {
    home: {
      title: "Pizzini: post-quantum messenger over Tor, no number",
      description: "Post-quantum, end-to-end encrypted messenger for confidential conversations. No phone number, over Tor, open source, from Germany. Beta.",
      h1: "What you write today can be read tomorrow.",
      lead: "Pizzini stops both: that anyone reads it today, and that someone decrypts it in ten years.",
      tagline: "A post-quantum messenger for confidential conversations. No phone number. Over Tor. From Germany.",
      status: "Beta. No external audit yet. Pilot programme open for companies.",
      ctaBusiness: "For companies", ctaHow: "How it is protected",
      problem: {
        h: "The problem is real and already here",
        intro: "Encrypted messages can be recorded and stored today to be opened later with a quantum computer. The term is \u201charvest now, decrypt later\u201d. It is not a theory: it is the reason authorities are setting dates.",
        steps: [
          ["Today", "Recording", "Whoever can see your traffic can store it. NIST names this threat for data that has to stay confidential for years."],
          ["End of 2026", "The EU starts", "Member states are to begin the move to post-quantum cryptography by the end of 2026."],
          ["End of 2030", "Critical infrastructure", "The EU asks critical infrastructure to be moved no later than by the end of 2030."],
          ["2030 and 2035", "Classical methods retire", "NIST's transition plan proposes: quantum-vulnerable public-key algorithms deprecated after 2030, disallowed after 2035."],
          ["Your date", "How long must it stay secret?", "Nobody knows when a quantum computer will break today's key exchange. What counts is how long your secret has to stay one."],
        ],
        srcs: "Sources: [EU Commission, 23 June 2025](https://digital-strategy.ec.europa.eu/en/news/eu-reinforces-its-cybersecurity-post-quantum-cryptography), [NIST IR 8547, initial public draft, November 2024](https://csrc.nist.gov/pubs/ir/8547/ipd). Details and more on the [comparison page](/compare/#sources).",
      },
      chats: {
        h: "Ten conversations that must stay secret",
        intro: "Pick a profession. Then switch on \u201cHow an attacker sees it\u201d and move the year.",
      },
      layers: {
        h: "Three layers of protection",
        intro: "Pizzini protects what you write, who you are, and the surroundings of the conversation.",
        items: [
          ["Content", "Hybrid key agreement of X25519 and ML-KEM-1024 (PQXDH) and the SPQR ratchet, through libsignal. To read a recording later, an attacker has to break both. Attachments, voice messages and reactions travel inside the same sealed sessions.", "More in the security model"],
          ["Identity", "Every account has an ML-DSA-65 key next to the classical signature. When you scan a contact card, its fingerprint is pinned and from then on required. Where nothing was pinned before (first contact without a card), trust on first use applies, and we say so.", "Limits are listed"],
          ["Surroundings", "No phone number, no account, no address book matching. All traffic goes over Tor, so the relay never sees your IP address. The relay still sees pseudonymous IDs, timing and sizes, and today we operate all relays.", "What the relay sees"],
        ],
      },
      compare: {
        h: "How Pizzini compares",
        intro: "Signal also protects message contents against quantum computers. Pizzini goes further in a few places and is behind in others, for example the missing external audit. Every cell has a source, and the date is on the page.",
        more: "All sources and the exact wording on the comparison page",
      },
      business: {
        h: "For companies",
        intro: "Confidential work is where Pizzini is meant to be used: law firms, medical practices, boards, research, human resources, critical infrastructure. We are looking for pilot partners.",
        points: [
          ["Pilot programme", "We introduce Pizzini to your team in person and stay in direct contact with the people who build it. Terms of the pilot are agreed individually."],
          ["99 EUR once per person", "Planned price at release: one purchase covers iPhone, iPad and Mac. No subscription, no in-app purchase, no per-seat fee. Not on sale yet."],
          ["No server at your site", "Install the app, exchange a contact card by QR code. There is nothing to run."],
        ],
        cta: "All about the pilot programme",
      },
      cant: {
        h: "What we cannot do yet",
        intro: "A security tool earns trust by saying where it ends. This is as important as the features above.",
        items: [
          ["Beta, no external audit", "No independent security audit has taken place. Applications for a funded audit are in preparation. Until one exists you have the open code, reproducible relay builds and a signed transparency log, and our own internal review."],
          ["One operator, one server", "All three relays run on one server in Germany, operated by us. Three onion addresses protect against a relay process failing, not against that server, that operator or that provider. Independent operators are on the roadmap."],
          ["Metadata stays partly visible", "The relay sees pseudonymous IDs, connection times and sizes of what it forwards. It never sees content or your IP address."],
          ["What no messenger protects", "A compromised phone, a second camera pointed at the screen, a contact who passes your message on."],
          ["Platforms", "iPhone, iPad and Mac (the Mac mainly as a linked device) are the main apps. Android is an early version: text, groups, files and reactions, but no voice messages yet and no screens for linked devices, backup and transfer. No Windows."],
        ],
        more: "The full list is in the security model",
      },
      verify: {
        h: "Verifiable instead of believed",
        items: [
          ["Open source", "Apps, crypto core and relay are published under the AGPL-3.0-or-later.", "Source code"],
          ["Reproducible relay builds", "The relay program is built reproducibly in a pinned toolchain. The pins that let an outsider rebuild it are not published yet; the log can be checked today.", "How to verify"],
          ["Signed transparency log", "Every released relay binary is signed twice (Ed25519 and the hash-based SLH-DSA). The app accepts an entry only if both signatures verify.", "The log"],
          ["Report a flaw", "Reports go through GitHub, are answered, and credited in a public hall of fame if you wish.", "Security policy"],
        ],
        logLabel: "Latest log entry", logOf: "entries", logSigned: "signed", logBuild: "build", logHash: "SHA-256 of the relay binary", logVerified: "Both signatures of all entries were verified when this page was built.",
      },
      faq: {
        h: "Questions",
        items: [
          ["What does \u201cquantum-safe\u201d mean, and is it not exaggerated?", "We say post-quantum: the key agreement for messages uses ML-KEM-1024, a standardised method (FIPS 203) designed to resist quantum computers, together with the classical X25519. An attacker has to break both. Nobody can promise absolute safety, and a lattice break alone would take protection back to the classical level, not below it. The model, with its limits, is [published](/security/)."],
          ["Signal is quantum-resistant too. Why Pizzini?", "Signal protects message contents in a similar way, and is free. Pizzini adds a post-quantum identity, uses Tor for every connection so that no phone number and no IP address is needed or seen, signs its relay releases in a log, and has a duress code. Signal has far more users and years of scrutiny that Pizzini does not have yet. The [comparison](/compare/) lists the differences with sources."],
          ["Who runs the servers, and what do they see?", "We do, three relays on one server in Germany. They see pseudonymous IDs, connection times, destinations and sizes. They do not see content, and, because everything arrives through Tor, not your IP address."],
          ["Why does Pizzini cost 99 euros and not nothing?", "There is no advertising and no data business behind it: we sell software. The planned price is 99 euros once per person, for iPhone, iPad and Mac. Source code and builds you compile yourself stay free software."],
          ["Is Pizzini allowed for professionals bound to secrecy?", "We are not a law firm and give no legal advice. Whether a tool suits your duties, for example under section 203 of the German Criminal Code or Article 9 GDPR, is for you and your advisers to assess. We publish exactly what the system does so that you can."],
          ["Do I need a phone number or an email address?", "No. You get random IDs and add contacts by scanning a QR code or pasting a contact card."],
          ["What if I lose my phone?", "You can transfer everything directly from the old phone over your local network, or save an encrypted backup file with a recovery key that only you hold. We keep no copy. You can also link up to five devices to one account."],
          ["Can the police or an intelligence service read along?", "Contents in transit: not without breaking the encryption. A seized unlocked phone is another matter. Pizzini has a duress passcode that erases the app's data cryptographically when entered. Metadata at the relay is not hidden from us as the operator, or from someone who compels us."],
          ["Has Pizzini been independently audited?", "Not yet. It is in beta, and applications for a funded audit are in preparation. The code is open, the relay builds are reproducible, and the transparency log is signed."],
          ["Does it run on Android, iPhone and Mac?", "iPhone and iPad: yes. Mac: yes, mainly as a linked device of an iPhone. Android: an early version (0.1) with text, groups, files and reactions, without voice messages, and without screens for linked devices, backup and transfer yet. Push on Android works without Google through UnifiedPush."],
          ["Why is it called Pizzini?", "Pizzini is Italian for \u201clittle notes\u201d: the folded paper slips people passed to each other when a phone was not an option. The word is best known from Sicilian organised crime, and we will not pretend otherwise. We chose it for the idea: a short message, handed over without a line that anyone can listen to. We are a German company building a lawful tool for confidentiality. Our terms ask you to use Pizzini lawfully."],
        ],
      },
    },

    business: {
      title: "Pizzini for companies: confidential messaging, pilot",
      description: "Pilot programme for companies: post-quantum messenger without phone numbers, over Tor. What exists today, what does not, and how to start.",
      h1: "Pizzini for companies",
      lead: "A messenger for the conversations that must not leak, today or in ten years. Offered to pilot partners in beta, with open eyes about what is still missing.",
      pilotH: "Pilot programme",
      pilot: [
        "We are looking for companies that want to try Pizzini for real, confidential work: a small team, a few weeks, honest feedback.",
        "You get a personal introduction, a direct line to the people who build it, and an open ear for what your IT and your compliance people need.",
        "Terms are agreed individually. Pizzini is a beta without an external audit; we say that before you start, not after.",
      ],
      howH: "How to get in touch",
      how: [
        "Write to us at the address in the [imprint](/imprint/), subject \u201cPilot\u201d.",
        "Tell us your sector, how many people would use it, and on which devices.",
        "We answer in writing.",
      ],
      howNote: "We deliberately publish no email address on this page, only in the imprint. The imprint is for people: automated clients receive an error there.",
      whyH: "Where it fits",
      whyIntro: "These are situations, not promises of compliance. Which duties apply to you, and whether a tool meets them, is for you and your advisers to decide.",
      rows: [
        ["Law firms, notaries, tax advisers", "Professional secrecy; the risk of a seizure; liability", "Section 203 of the German Criminal Code (unauthorised disclosure), section 43a(2) BRAO, section 57 StBerG"],
        ["Doctors, clinics, therapy", "Health data; damages after messages in consumer chat apps", "Article 9 GDPR, section 203 of the Criminal Code"],
        ["Boards, M&A, investor relations", "Inside information, industrial espionage, secrets that must last", "Market Abuse Regulation (inside information); trade secrets law (reasonable secrecy measures, section 2 no. 1 b GeschGehG)"],
        ["Critical infrastructure, energy, finance", "State attackers; an emergency channel when your own IT is compromised", "EU roadmap for post-quantum cryptography: critical infrastructure by the end of 2030"],
        ["Research and development", "Theft of prototypes and data before filing", "Trade secrets law"],
        ["HR and works council", "Dismissals, warnings, whistleblowing", "Confidentiality duty of the Whistleblower Protection Act (section 8 HinSchG)"],
      ],
      colSector: "Who", colFear: "What they fear", colLaw: "Legal hook (for orientation, no legal advice)",
      tradeNote: "Trade secrets are protected only if they are subject to reasonable secrecy measures (section 2 no. 1 b GeschGehG). A demonstrably secure channel can be one building block. Whether it counts in your case is a question for your lawyer.",
      haveH: "What exists today",
      have: [
        "Post-quantum content protection, post-quantum identity layers, Tor-only transport, no phone number, duress code. [Security model](/security/).",
        "Source code, reproducible relay builds and a signed transparency log.",
        "iPhone, iPad and Mac apps. Up to five linked devices per account. Encrypted backup and phone-to-phone transfer.",
        "Planned price: 99 EUR once per person, for iPhone, iPad and Mac. No subscription.",
      ],
      missH: "What does not exist yet",
      missIntro: "For serious company use these are missing. We list them so that you do not have to find them out.",
      miss: [
        ["External security audit", "The most important gap for law firms, clinics and critical infrastructure. Applications for a funded audit are in preparation."],
        ["Volume purchase", "Via Apple Business Manager and managed Google Play: planned before the store release."],
        ["Managed configuration (MDM)", "Preset relays, locking the duress code, forcing a device lock: not available."],
        ["Data processing agreement and technical measures sheet", "Not available yet. We operate the relays and would need to handle pseudonymous IDs and push registrations as a processor, which has to be clarified with you."],
        ["Independent relay operators, relays at your site", "Today all relays are ours on one server. Self-hosting is on the roadmap."],
        ["Windows", "There is no Windows app."],
      ],
      ctaH: "Interested?",
      cta: "Write to us at the address in the [imprint](/imprint/), subject \u201cPilot\u201d.",
    },

    security: {
      title: "Pizzini security: model, limits, how to check",
      description: "What protects what in Pizzini, against whom, and where it does not. Post-quantum content, identity, Tor, relays, transparency log. Beta, no external audit yet.",
      h1: "Security",
      lead: "This page says what Pizzini protects, against whom, and where it stops. It summarises the [security model](https://github.com/bytepotato-ug/pizzini/blob/main/docs/SECURITY-MODEL.md), written against the code, and claims nothing beyond it. If this page and the protocol disagree, the protocol is right and this page has a bug.",
      statusH: "Status in three sentences",
      status: [
        "Pizzini is in beta. No external audit has taken place yet.",
        "One operator, us, runs all three relays, on one server in Germany.",
        "Nothing here is claimed as measured on a real phone unless it says so; the Secure Enclave ML-KEM wrap, Android StrongBox and a run between two real phones are not measured on devices yet.",
      ],
      attackersH: "The attackers we model",
      attackers: [
        ["Recorder", "Records encrypted traffic today (Tor links, relay storage, a seized backup file) and tries to decrypt it later, possibly with a quantum computer."],
        ["Curve25519 breaker", "Can compute a private Curve25519 key from a public one, classically or with a quantum computer. Whoever holds a contact's identity key could sign as them."],
        ["Active network attacker with a route", "Can take over a contact's relay route or serve a bundle in their name."],
        ["Relay operator", "Runs the relays. Sees every connection, peer ID, route, timing and size. Can change the relay program."],
        ["Device thief", "Holds a phone or a copy of its storage."],
        ["Malicious group member or admin", "Signs or forwards group operations."],
      ],
      layersH: "What protects what",
      layersCols: ["Layer", "Protected today against", "Not protected against"],
      layers: [
        ["Message contents and attachments", "A recorder, including a later quantum computer (PQXDH with ML-KEM-1024, SPQR)", "A compromised end device; metadata at the relays"],
        ["Who your contact is", "A Curve25519 breaker and route takeover, for contacts paired with a card that carries the post-quantum fingerprint, or already talked to under the pair key, on builds that have both", "First contact without a card (trust on first use), a contact whose app lacks the feature, a removed device within the limits of the model"],
        ["Device lists and groups", "A Curve25519 breaker and a removed device, for accounts and groups that show post-quantum material from the start", "Groups made before all members supported it (they stay on version 2), old builds"],
        ["Link to the relays", "A recorder of Tor traffic; someone impersonating a relay who broke only Curve25519 or only the lattice key", "The relay itself, Tor's own circuit crypto and traffic analysis, clients without the pinned keys"],
        ["Local database", "A device thief with a copy of the storage (SQLCipher, hardware-wrapped key); on iOS and macOS 26 and later also a later quantum computer", "A thief with the unlocked device; an older copy restored together with its outside counter"],
        ["Backup and device transfer", "A recorder and a quantum computer (symmetric keys, a secret in the QR code)", "Loss of the recovery key or the QR code; stale data returning after a restore"],
        ["Relay software", "A silent swap of a release (reproducible build, log signed twice)", "A running relay that lies about itself; an operator who signs a bad build"],
      ],
      contentH: "Message contents",
      content: [
        "Pizzini uses libsignal's PQXDH, a hybrid of X25519 and ML-KEM-1024 (FIPS 203), then the Triple Ratchet, which is the Double Ratchet plus the post-quantum ratchet SPQR. The pinned libsignal requires SPQR on every session. Sessions are forward secret through the ratchet.",
        "To read a recording later, an attacker has to break X25519 and ML-KEM-1024 together.",
        "What does not hold: the outer sealed-sender layer is libsignal's and uses Curve25519; we do not claim it is post-quantum. The content of a message is only as safe as the two end devices.",
      ],
      identityH: "Who your contact is",
      identity: [
        "Authentication is the hard part: a break of Curve25519 lets whoever holds a contact's identity key sign in their name. Pizzini therefore adds layers next to the classical signatures, and every added check must pass as well.",
        "A guard decides before the ratchet is touched whether a first message may replace a working session. A pair key, derived from a secret each side keeps and checked with a symmetric tag, protects relationships that already existed. An ML-DSA-65 identity key `Q_id` has its fingerprint in the contact card; the scanner pins it, and from then on that contact must prove it with every bundle and first message.",
        "What depends on having pinned before: a card with the post-quantum fingerprint scanned before the attacker became active is protected. A first contact with no card is trust on first use and not protected. A contact on an older build gets only the classical level.",
      ],
      relayH: "The link to the relays, and what the relay sees",
      relay: [
        "A relay is reached through a Tor onion service. Inside the Tor stream Pizzini runs its own channel: the app pins each relay's static public keys (X25519 and an ML-KEM-768 encapsulation key), the handshake mixes two X25519 results and two ML-KEM-768 secrets, and everything after it is authenticated ChaCha20-Poly1305. Stealing a relay's static keys later reveals nothing about a recorded session.",
        "Deployed since 2026-12-03. Plain connections are still accepted for older apps until a later switch cuts them off; an app build without the key list is on the old path.",
        "What the relay sees: the pseudonymous peer ID of every connected account, on every relay; connection times; the destination of every frame; sizes and timing. It never sees content. It never sees a client IP address, because all connections arrive from Tor. With one operator and one ID on all three relays, linking needs no effort. The channel protects against a recording of Tor traffic, not against the relay.",
        "Tor itself is classical. The channel protects what is inside the Tor stream and the relay's authenticity; it does not make Tor's circuit crypto post-quantum and does not address traffic analysis.",
      ],
      deviceH: "On the phone",
      device: [
        "All data is in an SQLCipher database. The key comes from a random seed that is wrapped to the device. On iOS and macOS 26 and later the seed is wrapped to a Secure Enclave P-256 key and an ML-KEM-1024 key together, which answers a thief who copies a device now and has a quantum computer later. On older systems the wrap is P-256 only and can be broken by a later quantum computer. Not measured on a device yet.",
        "The duress passcode erases key material and resets the app to a fresh install state. Erasure is cryptographic.",
        "Backup is a file you make yourself, encrypted with a 128-bit recovery key that is shown once and never stored. Pizzini uploads nothing. A transfer to a new phone goes directly between your two phones over the local network.",
        "None of this protects an unlocked device, a device whose system is compromised, or data in memory.",
      ],
      releasesH: "Relay releases and the transparency log",
      releases: [
        "The relay is built reproducibly in a pinned Docker toolchain. Each released binary's SHA-256 is signed twice, with Ed25519 and with SLH-DSA-SHA2-128s (hash-based, FIPS 205), and appended to a public log. The app accepts an entry only if both signatures verify.",
        "Limits: the digest a relay reports is computed by the relay itself, so a modified relay can report a signed digest. The log proves that a build was signed at some point, not that it is what runs. Only relay builds are covered, not the apps. The signing keys are the operator's: a signed bad build would verify. The pins needed to rebuild a relay release are not yet published, so an outsider cannot reproduce a digest yet.",
      ],
      limitsH: "What is not protected: the limits in one list",
      limits: [
        "Metadata: relays see peer IDs, routes, timing and sizes; one operator, one server, one provider.",
        "Trust on first use wherever no contact card with the post-quantum fingerprint was scanned.",
        "Older builds, and contacts on them, are on the classical level. Protection applies from the version that has it.",
        "Removed or stolen linked devices keep the identity key and what they synced.",
        "Version 2 groups keep a classical window for a removed device.",
        "Plain relay connections are still accepted until the channel is made mandatory.",
        "Tor is classical, and traffic analysis is out of scope.",
        "The sealed-sender layer is classical.",
        "Rollback detection has limits; a copy restored together with its outside counter is not noticed.",
        "Not tried on real devices: the Secure Enclave ML-KEM wrap, Android StrongBox and TEE, transfer, backup and linking between two real phones.",
        "No external audit, and no independent relay operator yet.",
      ],
      checkH: "How to check",
      check: [
        "Relay log: `scripts/verify-transparency-log.sh` in the repository, needs OpenSSL 3.5 or later. [How to verify](https://github.com/bytepotato-ug/pizzini/blob/main/docs/VERIFYING.md).",
        "Specification: [PROTOCOL.md](https://github.com/bytepotato-ug/pizzini/blob/main/docs/PROTOCOL.md). Security model: [SECURITY-MODEL.md](https://github.com/bytepotato-ug/pizzini/blob/main/docs/SECURITY-MODEL.md).",
        "A false security claim in the model or on this site is a vulnerability under the [security policy](https://github.com/bytepotato-ug/pizzini/blob/main/SECURITY.md). Report privately through GitHub; we confirm within 7 days and give an assessment within 30. Machine-readable: [security.txt](/.well-known/security.txt).",
      ],
    },

    journalists: {
      title: "Pizzini for journalists: source protection, limits",
      description: "A guide for journalists and sources: what Pizzini hides, what it does not, and how it fits with SecureDrop. No phone number, Tor, beta.",
      h1: "Pizzini for journalists",
      lead: "A guide to source protection with Pizzini. It says what the app hides, and what it does not.",
      whatH: "What Pizzini does for a source",
      what: [
        "No phone number, no account and no address book matching: nobody can find a source by number, and there is no central directory that lists who uses Pizzini.",
        "All connections run over Tor. The relay never sees the IP address of the source or of the newsroom.",
        "Contents are sealed with a hybrid post-quantum method, so a recording stored today cannot be opened later by a quantum computer alone.",
        "Photos and videos are cleaned of metadata (for example location) before they are sent. Files are never opened automatically.",
        "A duress passcode erases the app's data if someone forces the phone open.",
      ],
      notH: "What it does not do",
      not: [
        "It does not hide that a phone connects to Tor, and Tor can be blocked in some countries. Pizzini does not support Tor bridges yet.",
        "The relay sees pseudonymous IDs, times and sizes. We operate the relays, all three on one server in Germany.",
        "A first contact needs a contact card that is exchanged first, by QR code or pasted text. It cannot start from nothing, so it is no replacement for an anonymous drop box.",
        "It does not protect a phone that is compromised, a second camera, or a contact who forwards the message.",
        "Pizzini is a beta without an external audit. Weigh that where a person's safety depends on it.",
      ],
      workflowH: "A sensible way to combine it with SecureDrop",
      workflow: [
        "Publish a SecureDrop (or an equivalent drop box) as the anonymous first contact. Say in the instructions that a source who wants an ongoing conversation can then be given a Pizzini contact card.",
        "Hand over the card through a channel the source chooses, ideally in person or inside the drop box conversation.",
        "Move to Pizzini for the ongoing exchange. Both sides compare the safety number.",
        "Tell sources in plain words what Pizzini does not hide (see above).",
      ],
      lawH: "Legal protection of sources",
      law: "Journalists have a right to refuse to testify to protect their sources (in Germany, section 53 of the Code of Criminal Procedure). A technical tool does not replace that right and does not change it. We cannot give legal advice.",
    },

    compare: {
      title: "Pizzini compared: Signal, WhatsApp, Threema, Wire, Element",
      description: "Pizzini next to Signal, WhatsApp, Threema Work, Wire and Element: post-quantum, identity, phone number, open source, price. Every cell with a source, dated.",
      h1: "Pizzini compared",
      lead: "An objective comparison of facts that can be checked. Every cell carries a source number; the sources are listed below with the date we read them.",
      stand: "As of 9 December 2026. Providers change their products. If a cell is out of date or wrong, tell us through the security policy and we will correct it.",
      howH: "How we compared",
      how: [
        "We compare only what a provider states publicly. \u201cNo public statement found\u201d means that we looked at the sources listed and found none. It does not mean that the provider lacks the feature.",
        "\u201cNot compared\u201d means that we found no primary source and did not want to guess.",
        "Providers are named only to describe their products as they describe them. Pizzini is not affiliated with any of them.",
      ],
      tableCaption: "Pizzini compared with five messengers, as of 9 December 2026. Numbers in brackets point to the sources below.",
      honestH: "Where Pizzini is behind",
      honest: [
        "Pizzini has no external audit yet. Threema, for example, publishes audits and a formal analysis [14].",
        "Pizzini has a small user base and is in beta. Signal and the others are used by many more people and have been tested by them for years.",
        "Pizzini runs all relays itself, on one server. For a company that is a concentration risk that most of the others do not impose in the same way; ask us before you rely on it.",
      ],
      notH: "What this table does not compare",
      notText: "Pizzini transports everything over Tor, signs its relay releases in a log and has a duress code. We did not find primary sources to compare these points with the others, so they are not in the table. That does not mean the others lack them.",
      sourcesH: "Sources",
      sourcesNote: "All pages were read on 9 December 2026.",
    },

    // Shared small strings of the support, terms, privacy and imprint pages as seen in the new design.
    legalNote: "",
  },

  de: {
    home: {
      title: "Pizzini: Post-Quanten-Messenger über Tor ohne Nummer",
      description: "Post-quantensicherer, Ende-zu-Ende-verschlüsselter Messenger für vertrauliche Gespräche. Ohne Telefonnummer, über Tor, Open Source, aus Deutschland. Beta.",
      h1: "Was Sie heute schreiben, kann morgen gelesen werden.",
      lead: "Pizzini verhindert beides: dass es heute jemand liest, und dass es in zehn Jahren jemand entschlüsselt.",
      tagline: "Ein Post-Quanten-Messenger für vertrauliche Gespräche. Ohne Telefonnummer. Über Tor. Aus Deutschland.",
      status: "Beta. Noch kein externes Audit. Pilotprogramm für Unternehmen offen.",
      ctaBusiness: "Für Unternehmen", ctaHow: "Wie es geschützt ist",
      problem: {
        h: "Das Problem ist real und schon da",
        intro: "Verschlüsselte Nachrichten können heute mitgeschnitten und gespeichert werden, um sie später mit einem Quantencomputer zu öffnen. Der Fachbegriff lautet \u201eharvest now, decrypt later\u201c. Das ist keine Theorie: Es ist der Grund, warum Behörden Fristen setzen.",
        steps: [
          ["Heute", "Aufzeichnen", "Wer Ihren Datenverkehr sieht, kann ihn speichern. Das NIST nennt diese Bedrohung für Daten, die über Jahre vertraulich bleiben müssen."],
          ["Ende 2026", "Die EU fängt an", "Die Mitgliedstaaten sollen bis Ende 2026 mit der Umstellung auf Post-Quanten-Kryptografie beginnen."],
          ["Ende 2030", "Kritische Infrastruktur", "Die EU will kritische Infrastruktur spätestens bis Ende 2030 umgestellt sehen."],
          ["2030 und 2035", "Klassische Verfahren laufen aus", "Der Übergangsplan des NIST schlägt vor: quantenverwundbare Public-Key-Verfahren nach 2030 veraltet, nach 2035 unzulässig."],
          ["Ihr Datum", "Wie lange muss es geheim bleiben?", "Niemand weiß, wann ein Quantencomputer den heutigen Schlüsselaustausch bricht. Entscheidend ist, wie lange Ihr Geheimnis eines bleiben muss."],
        ],
        srcs: "Quellen: [EU-Kommission, 23. Juni 2025](https://digital-strategy.ec.europa.eu/en/news/eu-reinforces-its-cybersecurity-post-quantum-cryptography), [NIST IR 8547, Initial Public Draft, November 2024](https://csrc.nist.gov/pubs/ir/8547/ipd). Mehr auf der [Vergleichsseite](/de/vergleich/#sources).",
      },
      chats: {
        h: "Zehn Gespräche, die geheim bleiben müssen",
        intro: "Wählen Sie einen Beruf. Schalten Sie dann \u201eSo sieht es ein Angreifer\u201c ein und bewegen Sie das Jahr.",
      },
      layers: {
        h: "Drei Schutzschichten",
        intro: "Pizzini schützt, was Sie schreiben, wer Sie sind und das Umfeld des Gesprächs.",
        items: [
          ["Inhalt", "Hybrider Schlüsselaustausch aus X25519 und ML-KEM-1024 (PQXDH) und die SPQR-Ratsche, über libsignal. Um eine Aufzeichnung später zu lesen, muss ein Angreifer beides brechen. Anhänge, Sprachnachrichten und Reaktionen laufen in denselben versiegelten Sitzungen.", "Mehr im Sicherheitsmodell"],
          ["Identität", "Jedes Konto hat neben der klassischen Signatur einen ML-DSA-65-Schlüssel. Wenn Sie eine Kontaktkarte scannen, wird ihr Fingerabdruck festgehalten und ab dann verlangt. Wo vorher nichts festgehalten wurde (Erstkontakt ohne Karte), gilt Vertrauen beim ersten Kontakt, und das sagen wir.", "Die Grenzen im Einzelnen"],
          ["Umfeld", "Keine Telefonnummer, kein Konto, kein Adressbuch-Abgleich. Der gesamte Verkehr läuft über Tor, das Relay sieht also nie Ihre IP-Adresse. Das Relay sieht weiterhin Pseudonyme, Zeiten und Größen, und heute betreiben wir alle Relays.", "Was das Relay sieht"],
        ],
      },
      compare: {
        h: "Pizzini im Vergleich",
        intro: "Auch Signal schützt Nachrichteninhalte gegen Quantencomputer. Pizzini geht an einigen Stellen weiter und liegt an anderen zurück, etwa beim fehlenden externen Audit. Jede Zelle hat eine Quelle, das Datum steht auf der Seite.",
        more: "Alle Quellen und der genaue Wortlaut auf der Vergleichsseite",
      },
      business: {
        h: "Für Unternehmen",
        intro: "Pizzini ist für vertrauliche Arbeit gedacht: Kanzleien, Arztpraxen, Vorstände, Forschung, Personalabteilungen, kritische Infrastruktur. Wir suchen Pilotpartner.",
        points: [
          ["Pilotprogramm", "Wir führen Pizzini bei Ihrem Team persönlich ein und bleiben in direktem Kontakt mit denen, die es bauen. Die Bedingungen des Piloten vereinbaren wir individuell."],
          ["99 EUR einmalig je Person", "Geplanter Preis zum Start: Ein Kauf gilt für iPhone, iPad und Mac. Kein Abo, kein In-App-Kauf, keine Gebühr je Platz. Noch nicht im Verkauf."],
          ["Kein Server bei Ihnen", "App installieren, Kontaktkarte per QR-Code austauschen. Es gibt nichts zu betreiben."],
        ],
        cta: "Alles zum Pilotprogramm",
      },
      cant: {
        h: "Was wir noch nicht können",
        intro: "Ein Sicherheitswerkzeug verdient Vertrauen, indem es sagt, wo es endet. Das ist so wichtig wie die Funktionen oben.",
        items: [
          ["Beta, kein externes Audit", "Ein unabhängiges Sicherheitsaudit hat noch nicht stattgefunden. Anträge für ein gefördertes Audit sind in Vorbereitung. Bis dahin haben Sie den offenen Code, reproduzierbare Relay-Builds, ein signiertes Transparenzlog und unsere eigene interne Prüfung."],
          ["Ein Betreiber, ein Server", "Alle drei Relays laufen auf einem Server in Deutschland, betrieben von uns. Drei Onion-Adressen schützen vor dem Ausfall eines Relay-Prozesses, nicht vor diesem Server, diesem Betreiber oder diesem Anbieter. Unabhängige Betreiber stehen auf der Roadmap."],
          ["Metadaten bleiben teilweise sichtbar", "Das Relay sieht Pseudonyme, Verbindungszeiten und die Größe dessen, was es weiterleitet. Inhalt und Ihre IP-Adresse sieht es nie."],
          ["Was kein Messenger schützt", "Ein kompromittiertes Telefon, eine zweite Kamera auf dem Bildschirm, ein Kontakt, der Ihre Nachricht weitergibt."],
          ["Plattformen", "iPhone, iPad und Mac (der Mac vor allem als verknüpftes Gerät) sind die Haupt-Apps. Android ist eine frühe Fassung: Text, Gruppen, Dateien und Reaktionen, aber noch keine Sprachnachrichten und keine Bildschirme für verknüpfte Geräte, Sicherung und Übertragung. Kein Windows."],
        ],
        more: "Die vollständige Liste steht im Sicherheitsmodell",
      },
      verify: {
        h: "Prüfbar statt geglaubt",
        items: [
          ["Open Source", "Apps, Krypto-Kern und Relay sind unter der AGPL-3.0-or-later veröffentlicht.", "Quellcode"],
          ["Reproduzierbare Relay-Builds", "Das Relay-Programm wird in einer festgelegten Toolchain reproduzierbar gebaut. Die Festlegungen, mit denen Außenstehende es nachbauen können, sind noch nicht veröffentlicht; das Log lässt sich schon heute prüfen.", "So prüfen Sie"],
          ["Signiertes Transparenzlog", "Jedes veröffentlichte Relay-Programm wird zweimal signiert (Ed25519 und das hashbasierte SLH-DSA). Die App akzeptiert einen Eintrag nur, wenn beide Signaturen stimmen.", "Das Log"],
          ["Fehler melden", "Meldungen laufen über GitHub, werden beantwortet und auf Wunsch in einer öffentlichen Ehrenliste genannt.", "Sicherheitsrichtlinie"],
        ],
        logLabel: "Letzter Logeintrag", logOf: "Einträge", logSigned: "signiert", logBuild: "Build", logHash: "SHA-256 des Relay-Programms", logVerified: "Beide Signaturen aller Einträge wurden beim Bauen dieser Seite geprüft.",
      },
      faq: {
        h: "Fragen",
        items: [
          ["Was heißt \u201equantensicher\u201c, ist das nicht übertrieben?", "Wir sagen Post-Quanten: Der Schlüsselaustausch für Nachrichten nutzt ML-KEM-1024, ein standardisiertes Verfahren (FIPS 203), das Quantencomputern standhalten soll, zusammen mit dem klassischen X25519. Ein Angreifer muss beides brechen. Absolute Sicherheit verspricht niemand, und ein Bruch allein der Gitterverfahren würde den Schutz auf das klassische Niveau zurückführen, nicht darunter. Das Modell mit seinen Grenzen ist [veröffentlicht](/de/sicherheit/)."],
          ["Signal ist doch auch quantenresistent. Warum Pizzini?", "Signal schützt Nachrichteninhalte ähnlich und ist kostenlos. Pizzini ergänzt eine Post-Quanten-Identität, nutzt Tor für jede Verbindung, sodass weder Telefonnummer noch IP-Adresse nötig sind oder gesehen werden, signiert die Relay-Versionen in einem Log und hat einen Not-Code. Signal hat weit mehr Nutzer und Jahre öffentlicher Prüfung, die Pizzini noch nicht hat. Der [Vergleich](/de/vergleich/) listet die Unterschiede mit Quellen."],
          ["Wer betreibt die Server, und was sehen sie?", "Wir, drei Relays auf einem Server in Deutschland. Sie sehen Pseudonyme, Verbindungszeiten, Ziele und Größen. Inhalte sehen sie nicht, und weil alles über Tor ankommt, auch nicht Ihre IP-Adresse."],
          ["Warum kostet Pizzini 99 Euro und nicht nichts?", "Hinter Pizzini steht keine Werbung und kein Datengeschäft: Wir verkaufen Software. Der geplante Preis sind 99 Euro einmalig je Person, für iPhone, iPad und Mac. Der Quellcode und selbst gebaute Fassungen bleiben freie Software."],
          ["Ist Pizzini für Berufsgeheimnisträger zulässig?", "Wir sind keine Kanzlei und geben keinen Rechtsrat. Ob ein Werkzeug zu Ihren Pflichten passt, etwa nach § 203 StGB oder Art. 9 DSGVO, beurteilen Sie und Ihre Berater. Wir veröffentlichen genau, was das System tut, damit Sie es können."],
          ["Brauche ich eine Telefonnummer oder E-Mail-Adresse?", "Nein. Sie erhalten zufällige Kennungen und fügen Kontakte hinzu, indem Sie einen QR-Code scannen oder eine Kontaktkarte einfügen."],
          ["Was passiert, wenn ich mein Handy verliere?", "Sie können alles direkt vom alten Handy über Ihr lokales Netz übertragen oder eine verschlüsselte Sicherungsdatei mit einem Wiederherstellungsschlüssel speichern, den nur Sie haben. Wir behalten keine Kopie. Außerdem lassen sich bis zu fünf Geräte mit einem Konto verknüpfen."],
          ["Kann die Polizei oder ein Geheimdienst mitlesen?", "Inhalte unterwegs: nicht, ohne die Verschlüsselung zu brechen. Ein beschlagnahmtes entsperrtes Handy ist etwas anderes. Pizzini hat einen Not-Code, der beim Eingeben die Daten der App kryptografisch löscht. Metadaten am Relay sind vor uns als Betreiber nicht verborgen, und nicht vor jemandem, der uns dazu zwingt."],
          ["Wurde Pizzini unabhängig geprüft?", "Noch nicht. Es ist in der Beta, Anträge für ein gefördertes Audit sind in Vorbereitung. Der Code ist offen, die Relay-Builds sind reproduzierbar, und das Transparenzlog ist signiert."],
          ["Läuft es auf Android, iPhone und Mac?", "iPhone und iPad: ja. Mac: ja, vor allem als verknüpftes Gerät eines iPhones. Android: eine frühe Fassung (0.1) mit Text, Gruppen, Dateien und Reaktionen, ohne Sprachnachrichten und noch ohne Bildschirme für verknüpfte Geräte, Sicherung und Übertragung. Push funktioniert auf Android ohne Google über UnifiedPush."],
          ["Warum heißt es Pizzini?", "Pizzini ist italienisch für \u201ekleine Zettel\u201c: die gefalteten Papierstreifen, die man sich zusteckte, wenn ein Telefon keine Option war. Bekannt ist das Wort vor allem aus der sizilianischen organisierten Kriminalität, und das wollen wir nicht verschweigen. Wir haben den Namen wegen der Idee gewählt: eine kurze Nachricht, übergeben ohne eine Leitung, die jemand abhören kann. Wir sind ein deutsches Unternehmen und bauen ein rechtmäßiges Werkzeug für Vertraulichkeit. Unsere Bedingungen bitten Sie, Pizzini rechtmäßig zu nutzen."],
        ],
      },
    },

    business: {
      title: "Pizzini für Unternehmen: vertraulich chatten, Pilot",
      description: "Pilotprogramm für Unternehmen: Post-Quanten-Messenger ohne Telefonnummer, über Tor. Was es heute gibt, was nicht, und wie Sie starten.",
      h1: "Pizzini für Unternehmen",
      lead: "Ein Messenger für die Gespräche, die nicht undicht werden dürfen, heute und in zehn Jahren. Angeboten an Pilotpartner in der Beta, mit offenem Blick darauf, was noch fehlt.",
      pilotH: "Pilotprogramm",
      pilot: [
        "Wir suchen Unternehmen, die Pizzini für echte, vertrauliche Arbeit ausprobieren wollen: ein kleines Team, ein paar Wochen, ehrliche Rückmeldung.",
        "Sie bekommen eine persönliche Einführung, einen direkten Draht zu denen, die es bauen, und ein offenes Ohr für das, was Ihre IT und Ihre Compliance brauchen.",
        "Die Bedingungen vereinbaren wir individuell. Pizzini ist eine Beta ohne externes Audit; das sagen wir vor dem Start, nicht danach.",
      ],
      howH: "So nehmen Sie Kontakt auf",
      how: [
        "Schreiben Sie uns an die im [Impressum](/impressum/) genannte Adresse, Betreff \u201ePilot\u201c.",
        "Nennen Sie uns Ihre Branche, wie viele Personen es nutzen würden und auf welchen Geräten.",
        "Wir antworten schriftlich.",
      ],
      howNote: "Auf dieser Seite nennen wir bewusst keine E-Mail-Adresse, sondern nur im Impressum. Das Impressum ist für Menschen: Automatische Abrufe bekommen dort eine Fehlermeldung.",
      whyH: "Wo es passt",
      whyIntro: "Das sind Lagen, keine Zusagen zur Konformität. Welche Pflichten für Sie gelten und ob ein Werkzeug sie erfüllt, entscheiden Sie und Ihre Berater.",
      rows: [
        ["Kanzleien, Notariate, Steuerberatung", "Berufsgeheimnis; das Risiko einer Durchsuchung; Haftung", "§ 203 StGB (Verletzung von Privatgeheimnissen), § 43a Abs. 2 BRAO, § 57 StBerG"],
        ["Ärzte, Kliniken, Therapie", "Gesundheitsdaten; Schadensersatz nach Nachrichten in Verbraucher-Chats", "Art. 9 DSGVO, § 203 StGB"],
        ["Vorstand, M&A, Investor Relations", "Insiderinformationen, Industriespionage, Geheimnisse, die lange halten müssen", "Marktmissbrauchsverordnung (Insiderinformationen); Geschäftsgeheimnisrecht (angemessene Geheimhaltungsmaßnahmen, § 2 Nr. 1 b GeschGehG)"],
        ["Kritische Infrastruktur, Energie, Finanzen", "Staatliche Angreifer; ein Notfallkanal, wenn die eigene IT kompromittiert ist", "EU-Fahrplan für Post-Quanten-Kryptografie: kritische Infrastruktur bis Ende 2030"],
        ["Forschung und Entwicklung", "Diebstahl von Prototypen und Daten vor der Anmeldung", "Geschäftsgeheimnisrecht"],
        ["Personal und Betriebsrat", "Kündigungen, Abmahnungen, Hinweisgebung", "Vertraulichkeitsgebot des Hinweisgeberschutzgesetzes (§ 8 HinSchG)"],
      ],
      colSector: "Wer", colFear: "Was sie fürchten", colLaw: "Rechtlicher Aufhänger (zur Orientierung, kein Rechtsrat)",
      tradeNote: "Geschäftsgeheimnisse sind nur geschützt, wenn sie angemessenen Geheimhaltungsmaßnahmen unterliegen (§ 2 Nr. 1 b GeschGehG). Ein nachweislich sicherer Kanal kann ein Baustein sein. Ob er in Ihrem Fall zählt, ist eine Frage für Ihre Anwältin oder Ihren Anwalt.",
      haveH: "Was es heute gibt",
      have: [
        "Post-Quanten-Schutz des Inhalts, Post-Quanten-Schichten für die Identität, Verkehr nur über Tor, keine Telefonnummer, Not-Code. [Sicherheitsmodell](/de/sicherheit/).",
        "Quellcode, reproduzierbare Relay-Builds und ein signiertes Transparenzlog.",
        "Apps für iPhone, iPad und Mac. Bis zu fünf verknüpfte Geräte je Konto. Verschlüsselte Sicherung und Übertragung von Handy zu Handy.",
        "Geplanter Preis: 99 EUR einmalig je Person, für iPhone, iPad und Mac. Kein Abo.",
      ],
      missH: "Was es noch nicht gibt",
      missIntro: "Für den ernsthaften Einsatz im Unternehmen fehlt das hier. Wir listen es auf, damit Sie es nicht selbst herausfinden müssen.",
      miss: [
        ["Externes Sicherheitsaudit", "Die wichtigste Lücke für Kanzleien, Kliniken und kritische Infrastruktur. Anträge für ein gefördertes Audit sind in Vorbereitung."],
        ["Volumenkauf", "Über Apple Business Manager und Managed Google Play: geplant vor dem Store-Start."],
        ["Verwaltete Konfiguration (MDM)", "Voreingestellte Relays, Sperre des Not-Codes, Pflicht zur Gerätesperre: nicht vorhanden."],
        ["Auftragsverarbeitungsvertrag und Beschreibung der technischen Maßnahmen", "Noch nicht vorhanden. Wir betreiben die Relays und müssten pseudonyme Kennungen und Push-Registrierungen als Auftragsverarbeiter behandeln, was mit Ihnen zu klären ist."],
        ["Unabhängige Relay-Betreiber, Relays bei Ihnen", "Heute sind alle Relays unsere, auf einem Server. Selbst betreiben steht auf der Roadmap."],
        ["Windows", "Es gibt keine Windows-App."],
      ],
      ctaH: "Interesse?",
      cta: "Schreiben Sie uns an die im [Impressum](/impressum/) genannte Adresse, Betreff \u201ePilot\u201c.",
    },

    security: {
      title: "Pizzini Sicherheit: Modell, Grenzen, Nachprüfen",
      description: "Was in Pizzini was wovor schützt, und wo nicht. Post-Quanten-Inhalt, Identität, Tor, Relays, Transparenzlog. Beta, noch kein externes Audit.",
      h1: "Sicherheit",
      lead: "Diese Seite sagt, was Pizzini schützt, wogegen, und wo es aufhört. Sie fasst das [Sicherheitsmodell](https://github.com/bytepotato-ug/pizzini/blob/main/docs/SECURITY-MODEL.md) zusammen (auf Englisch), das gegen den Code geschrieben ist, und behauptet nichts darüber hinaus. Widersprechen sich diese Seite und das Protokoll, hat das Protokoll recht und diese Seite einen Fehler.",
      statusH: "Der Stand in drei Sätzen",
      status: [
        "Pizzini ist in der Beta. Ein externes Audit hat noch nicht stattgefunden.",
        "Ein Betreiber, wir, betreibt alle drei Relays, auf einem Server in Deutschland.",
        "Nichts hier wird als auf einem echten Telefon gemessen behauptet, sofern es nicht dasteht; die Secure-Enclave-ML-KEM-Umhüllung, Android StrongBox und ein Lauf zwischen zwei echten Telefonen sind noch nicht auf Geräten gemessen.",
      ],
      attackersH: "Die Angreifer, die wir annehmen",
      attackers: [
        ["Aufzeichner", "Zeichnet verschlüsselten Verkehr heute auf (Tor-Verbindungen, Relay-Speicher, eine beschlagnahmte Sicherungsdatei) und versucht später, ihn zu entschlüsseln, womöglich mit einem Quantencomputer."],
        ["Curve25519-Brecher", "Kann aus einem öffentlichen Curve25519-Schlüssel den privaten berechnen, klassisch oder mit einem Quantencomputer. Wer den Identitätsschlüssel eines Kontakts hält, könnte in dessen Namen signieren."],
        ["Aktiver Netzwerkangreifer mit Route", "Kann die Relay-Route eines Kontakts übernehmen oder in dessen Namen ein Schlüsselpaket ausliefern."],
        ["Relay-Betreiber", "Betreibt die Relays. Sieht jede Verbindung, Kennung, Route, Zeit und Größe. Kann das Relay-Programm ändern."],
        ["Geräte-Dieb", "Hält ein Telefon oder eine Kopie seines Speichers."],
        ["Böswilliges Gruppenmitglied oder böswilliger Admin", "Signiert oder leitet Gruppenoperationen weiter."],
      ],
      layersH: "Was was schützt",
      layersCols: ["Schicht", "Heute geschützt gegen", "Nicht geschützt gegen"],
      layers: [
        ["Nachrichteninhalt und Anhänge", "Einen Aufzeichner, auch mit späterem Quantencomputer (PQXDH mit ML-KEM-1024, SPQR)", "Ein kompromittiertes Endgerät; Metadaten an den Relays"],
        ["Wer Ihr Kontakt ist", "Einen Curve25519-Brecher und Routenübernahme, bei Kontakten, die mit einer Karte mit Post-Quanten-Fingerabdruck gekoppelt wurden oder mit denen schon unter dem Paar-Schlüssel gesprochen wurde, auf Builds, die beides haben", "Den Erstkontakt ohne Karte (Vertrauen beim ersten Kontakt), einen Kontakt, dessen App die Funktion nicht hat, ein entferntes Gerät im Rahmen der Grenzen des Modells"],
        ["Gerätelisten und Gruppen", "Einen Curve25519-Brecher und ein entferntes Gerät, bei Konten und Gruppen, die von Anfang an Post-Quanten-Material zeigen", "Gruppen, die vor der Unterstützung aller Mitglieder gebildet wurden (sie bleiben auf Version 2), alte Builds"],
        ["Verbindung zu den Relays", "Einen Aufzeichner des Tor-Verkehrs; jemanden, der ein Relay vortäuscht und nur Curve25519 oder nur den Gitterschlüssel gebrochen hat", "Das Relay selbst, die Kreis-Kryptografie von Tor und Verkehrsanalyse, Clients ohne die festgelegten Schlüssel"],
        ["Lokale Datenbank", "Einen Geräte-Dieb mit einer Kopie des Speichers (SQLCipher, hardwaregebundener Schlüssel); auf iOS und macOS 26 und neuer auch einen späteren Quantencomputer", "Einen Dieb mit dem entsperrten Gerät; eine ältere Kopie, die samt ihrem äußeren Zähler zurückgespielt wird"],
        ["Sicherung und Geräteübertragung", "Einen Aufzeichner und einen Quantencomputer (symmetrische Schlüssel, ein Geheimnis im QR-Code)", "Verlust des Wiederherstellungsschlüssels oder des QR-Codes; veraltete Daten, die nach einer Wiederherstellung zurückkehren"],
        ["Relay-Software", "Den stillen Austausch einer Version (reproduzierbarer Build, doppelt signiertes Log)", "Ein laufendes Relay, das über sich lügt; einen Betreiber, der einen schlechten Build signiert"],
      ],
      contentH: "Nachrichteninhalt",
      content: [
        "Pizzini nutzt PQXDH von libsignal, eine Hybride aus X25519 und ML-KEM-1024 (FIPS 203), danach die Triple Ratchet, also die Double Ratchet plus die Post-Quanten-Ratsche SPQR. Das festgelegte libsignal verlangt SPQR bei jeder Sitzung. Die Sitzungen sind über die Ratsche vorwärtsgeheim.",
        "Um eine Aufzeichnung später zu lesen, muss ein Angreifer X25519 und ML-KEM-1024 gemeinsam brechen.",
        "Was nicht gilt: Die äußere Sealed-Sender-Schicht stammt von libsignal und nutzt Curve25519; wir behaupten nicht, dass sie post-quantum ist. Der Inhalt einer Nachricht ist nur so sicher wie die beiden Endgeräte.",
      ],
      identityH: "Wer Ihr Kontakt ist",
      identity: [
        "Die Authentifizierung ist der schwierige Teil: Ein Bruch von Curve25519 lässt jeden, der den Identitätsschlüssel eines Kontakts hält, in dessen Namen signieren. Pizzini ergänzt deshalb Schichten neben den klassischen Signaturen, und jede zusätzliche Prüfung muss ebenfalls bestehen.",
        "Ein Wächter entscheidet, bevor die Ratsche berührt wird, ob eine erste Nachricht eine funktionierende Sitzung ersetzen darf. Ein Paar-Schlüssel, abgeleitet aus einem Geheimnis, das jede Seite behält, und mit einem symmetrischen Tag geprüft, schützt Beziehungen, die schon bestanden. Ein ML-DSA-65-Identitätsschlüssel `Q_id` hat seinen Fingerabdruck in der Kontaktkarte; der Scanner hält ihn fest, und ab dann muss dieser Kontakt sich bei jedem Schlüsselpaket und jeder ersten Nachricht damit ausweisen.",
        "Was davon abhängt, vorher festgehalten zu haben: Eine Karte mit Post-Quanten-Fingerabdruck, gescannt bevor der Angreifer aktiv wurde, ist geschützt. Ein Erstkontakt ohne Karte ist Vertrauen beim ersten Kontakt und nicht geschützt. Ein Kontakt mit einem älteren Build bekommt nur das klassische Niveau.",
      ],
      relayH: "Die Verbindung zu den Relays, und was das Relay sieht",
      relay: [
        "Ein Relay wird über einen Tor-Onion-Dienst erreicht. Im Tor-Strom betreibt Pizzini einen eigenen Kanal: Die App hält die statischen öffentlichen Schlüssel jedes Relays fest (X25519 und einen ML-KEM-768-Kapselschlüssel), der Handshake mischt zwei X25519-Ergebnisse und zwei ML-KEM-768-Geheimnisse, und alles danach ist authentifiziertes ChaCha20-Poly1305. Wer später die statischen Schlüssel eines Relays stiehlt, erfährt nichts über eine aufgezeichnete Sitzung.",
        "Im Einsatz seit dem 03.12.2026. Unverschlüsselte Verbindungen werden für ältere Apps noch angenommen, bis ein späterer Schalter sie abschneidet; ein App-Build ohne die Schlüsselliste ist auf dem alten Weg.",
        "Was das Relay sieht: die Pseudonym-Kennung jedes verbundenen Kontos, auf jedem Relay; Verbindungszeiten; das Ziel jedes Frames; Größen und Zeiten. Inhalt sieht es nie. Eine Client-IP-Adresse sieht es nie, weil alle Verbindungen von Tor kommen. Bei einem Betreiber und einer Kennung auf allen drei Relays braucht das Verknüpfen keinen Aufwand. Der Kanal schützt vor einer Aufzeichnung des Tor-Verkehrs, nicht vor dem Relay.",
        "Tor selbst ist klassisch. Der Kanal schützt, was im Tor-Strom steckt, und die Echtheit des Relays; er macht die Kreis-Kryptografie von Tor nicht post-quantum und behandelt keine Verkehrsanalyse.",
      ],
      deviceH: "Auf dem Telefon",
      device: [
        "Alle Daten liegen in einer SQLCipher-Datenbank. Der Schlüssel stammt aus einem zufälligen Seed, der ans Gerät gebunden ist. Auf iOS und macOS 26 und neuer ist der Seed an einen Secure-Enclave-P-256-Schlüssel und einen ML-KEM-1024-Schlüssel gemeinsam gebunden, was einen Dieb abwehrt, der heute ein Gerät kopiert und später einen Quantencomputer hat. Auf älteren Systemen ist die Bindung nur P-256 und lässt sich von einem späteren Quantencomputer brechen. Noch nicht auf einem Gerät gemessen.",
        "Der Not-Code löscht Schlüsselmaterial und setzt die App auf den Zustand einer frischen Installation zurück. Das Löschen ist kryptografisch.",
        "Eine Sicherung ist eine Datei, die Sie selbst anlegen, verschlüsselt mit einem 128-Bit-Wiederherstellungsschlüssel, der einmal angezeigt und nie gespeichert wird. Pizzini lädt nichts hoch. Die Übertragung auf ein neues Handy läuft direkt zwischen Ihren beiden Handys über das lokale Netz.",
        "Nichts davon schützt ein entsperrtes Gerät, ein Gerät mit kompromittiertem System oder Daten im Arbeitsspeicher.",
      ],
      releasesH: "Relay-Versionen und das Transparenzlog",
      releases: [
        "Das Relay wird reproduzierbar in einer festgelegten Docker-Toolchain gebaut. Der SHA-256 jedes veröffentlichten Programms wird zweimal signiert, mit Ed25519 und mit SLH-DSA-SHA2-128s (hashbasiert, FIPS 205), und an ein öffentliches Log angehängt. Die App akzeptiert einen Eintrag nur, wenn beide Signaturen stimmen.",
        "Grenzen: Den Hash, den ein Relay meldet, berechnet das Relay selbst, ein verändertes Relay kann also einen signierten Hash melden. Das Log belegt, dass ein Build irgendwann signiert wurde, nicht dass er der laufende ist. Nur Relay-Builds sind abgedeckt, nicht die Apps. Die Signaturschlüssel gehören dem Betreiber: Ein signierter schlechter Build würde bestehen. Die Festlegungen, um eine Relay-Version nachzubauen, sind noch nicht veröffentlicht, ein Außenstehender kann den Hash also noch nicht reproduzieren.",
      ],
      limitsH: "Was nicht geschützt ist: die Grenzen in einer Liste",
      limits: [
        "Metadaten: Relays sehen Kennungen, Routen, Zeiten und Größen; ein Betreiber, ein Server, ein Anbieter.",
        "Vertrauen beim ersten Kontakt überall dort, wo keine Kontaktkarte mit Post-Quanten-Fingerabdruck gescannt wurde.",
        "Ältere Builds und Kontakte darauf sind auf dem klassischen Niveau. Ein Schutz gilt ab der Version, die ihn hat.",
        "Entfernte oder gestohlene verknüpfte Geräte behalten den Identitätsschlüssel und das, was sie synchronisiert haben.",
        "Gruppen der Version 2 lassen für ein entferntes Gerät ein klassisches Fenster offen.",
        "Unverschlüsselte Relay-Verbindungen werden noch angenommen, bis der Kanal Pflicht wird.",
        "Tor ist klassisch, Verkehrsanalyse ist nicht Teil des Modells.",
        "Die Sealed-Sender-Schicht ist klassisch.",
        "Die Erkennung von Zurückspielen hat Grenzen; eine Kopie, die samt ihrem äußeren Zähler zurückgespielt wird, fällt nicht auf.",
        "Nicht auf echten Geräten erprobt: die Secure-Enclave-ML-KEM-Umhüllung, Android StrongBox und TEE, Übertragung, Sicherung und Verknüpfung zwischen zwei echten Telefonen.",
        "Kein externes Audit, und noch kein unabhängiger Relay-Betreiber.",
      ],
      checkH: "So prüfen Sie nach",
      check: [
        "Relay-Log: `scripts/verify-transparency-log.sh` im Repository, braucht OpenSSL 3.5 oder neuer. [So prüfen Sie](https://github.com/bytepotato-ug/pizzini/blob/main/docs/VERIFYING.md) (auf Englisch).",
        "Spezifikation: [PROTOCOL.md](https://github.com/bytepotato-ug/pizzini/blob/main/docs/PROTOCOL.md). Sicherheitsmodell: [SECURITY-MODEL.md](https://github.com/bytepotato-ug/pizzini/blob/main/docs/SECURITY-MODEL.md) (beide auf Englisch).",
        "Eine falsche Sicherheitsaussage im Modell oder auf dieser Seite ist eine Schwachstelle im Sinn der [Sicherheitsrichtlinie](https://github.com/bytepotato-ug/pizzini/blob/main/SECURITY.md). Melden Sie sie vertraulich über GitHub; wir bestätigen binnen 7 Tagen und geben binnen 30 Tagen eine Einschätzung. Maschinenlesbar: [security.txt](/.well-known/security.txt).",
      ],
    },

    journalists: {
      title: "Pizzini für Journalisten: Quellenschutz, Grenzen",
      description: "Ein Leitfaden für Journalisten und Quellen: was Pizzini verbirgt, was nicht, und wie es mit SecureDrop zusammenpasst. Keine Telefonnummer, Tor, Beta.",
      h1: "Pizzini für Journalisten",
      lead: "Ein Leitfaden zum Quellenschutz mit Pizzini. Er sagt, was die App verbirgt und was nicht.",
      whatH: "Was Pizzini für eine Quelle tut",
      what: [
        "Keine Telefonnummer, kein Konto und kein Adressbuch-Abgleich: Niemand findet eine Quelle über die Nummer, und es gibt kein zentrales Verzeichnis, das auflistet, wer Pizzini nutzt.",
        "Alle Verbindungen laufen über Tor. Das Relay sieht weder die IP-Adresse der Quelle noch die der Redaktion.",
        "Inhalte sind mit einem hybriden Post-Quanten-Verfahren versiegelt, eine heute gespeicherte Aufzeichnung lässt sich später also nicht von einem Quantencomputer allein öffnen.",
        "Fotos und Videos werden vor dem Senden von Metadaten (etwa dem Aufnahmeort) befreit. Dateien werden nie automatisch geöffnet.",
        "Ein Not-Code löscht die Daten der App, wenn jemand das Telefon erzwingt.",
      ],
      notH: "Was es nicht tut",
      not: [
        "Es verbirgt nicht, dass ein Telefon sich mit Tor verbindet, und Tor kann in manchen Ländern blockiert sein. Pizzini unterstützt Tor-Brücken noch nicht.",
        "Das Relay sieht Pseudonyme, Zeiten und Größen. Wir betreiben die Relays, alle drei auf einem Server in Deutschland.",
        "Ein Erstkontakt braucht eine Kontaktkarte, die vorher ausgetauscht wird, per QR-Code oder eingefügtem Text. Er kann nicht aus dem Nichts beginnen und ersetzt daher keinen anonymen Briefkasten.",
        "Es schützt kein kompromittiertes Telefon, keine zweite Kamera und keinen Kontakt, der die Nachricht weitergibt.",
        "Pizzini ist eine Beta ohne externes Audit. Wägen Sie das ab, wo die Sicherheit einer Person davon abhängt.",
      ],
      workflowH: "Eine sinnvolle Kombination mit SecureDrop",
      workflow: [
        "Veröffentlichen Sie ein SecureDrop (oder einen gleichwertigen Briefkasten) als anonymen Erstkontakt. Sagen Sie in der Anleitung, dass eine Quelle, die ein längeres Gespräch möchte, danach eine Pizzini-Kontaktkarte bekommen kann.",
        "Übergeben Sie die Karte über einen Weg, den die Quelle wählt, am besten persönlich oder innerhalb des Briefkasten-Gesprächs.",
        "Wechseln Sie für den laufenden Austausch zu Pizzini. Beide Seiten vergleichen die Sicherheitsnummer.",
        "Sagen Sie Quellen in einfachen Worten, was Pizzini nicht verbirgt (siehe oben).",
      ],
      lawH: "Rechtlicher Schutz von Quellen",
      law: "Journalisten haben ein Zeugnisverweigerungsrecht zum Schutz ihrer Quellen (in Deutschland § 53 der Strafprozessordnung). Ein technisches Werkzeug ersetzt dieses Recht nicht und ändert es nicht. Rechtsrat können wir nicht geben.",
    },

    compare: {
      title: "Pizzini im Vergleich: Signal, WhatsApp, Threema, Wire",
      description: "Pizzini neben Signal, WhatsApp, Threema Work, Wire und Element: Post-Quanten, Identität, Telefonnummer, Open Source, Preis. Jede Zelle mit Quelle und Datum.",
      h1: "Pizzini im Vergleich",
      lead: "Ein sachlicher Vergleich von Fakten, die sich nachprüfen lassen. Jede Zelle trägt eine Quellennummer; die Quellen stehen unten mit dem Datum, an dem wir sie gelesen haben.",
      stand: "Stand: 9. Dezember 2026. Anbieter ändern ihre Produkte. Ist eine Zelle veraltet oder falsch, sagen Sie es uns über die Sicherheitsrichtlinie, wir korrigieren sie.",
      howH: "So haben wir verglichen",
      how: [
        "Wir vergleichen nur, was ein Anbieter öffentlich sagt. \u201eKeine öffentliche Aussage gefunden\u201c heißt, dass wir die genannten Quellen angesehen und nichts gefunden haben. Es heißt nicht, dass dem Anbieter die Funktion fehlt.",
        "\u201eNicht verglichen\u201c heißt, dass wir keine Primärquelle gefunden haben und nicht raten wollten.",
        "Die Anbieter werden nur genannt, um ihre Produkte so zu beschreiben, wie sie sie selbst beschreiben. Pizzini steht mit keinem von ihnen in Verbindung.",
      ],
      tableCaption: "Pizzini im Vergleich mit fünf Messengern, Stand 9. Dezember 2026. Zahlen in Klammern verweisen auf die Quellen unten.",
      honestH: "Wo Pizzini zurückliegt",
      honest: [
        "Pizzini hat noch kein externes Audit. Threema veröffentlicht etwa Audits und eine formale Analyse [14].",
        "Pizzini hat eine kleine Nutzerschaft und ist in der Beta. Signal und die anderen werden von viel mehr Menschen genutzt und von ihnen seit Jahren erprobt.",
        "Pizzini betreibt alle Relays selbst, auf einem Server. Für ein Unternehmen ist das ein Konzentrationsrisiko, das die meisten anderen nicht in gleicher Weise auferlegen; fragen Sie uns, bevor Sie sich darauf verlassen.",
      ],
      notH: "Was diese Tabelle nicht vergleicht",
      notText: "Pizzini leitet alles über Tor, signiert seine Relay-Versionen in einem Log und hat einen Not-Code. Für diese Punkte haben wir keine Primärquellen zum Vergleich mit den anderen gefunden, sie stehen deshalb nicht in der Tabelle. Das heißt nicht, dass den anderen das fehlt.",
      sourcesH: "Quellen",
      sourcesNote: "Alle Seiten wurden am 9. Dezember 2026 gelesen.",
    },
  },
};

// ---- paths ---------------------------------------------------------------------------------------------------------
export const PATHS = {
  home: { en: "/", de: "/de/" },
  business: { en: "/business/", de: "/de/unternehmen/" },
  security: { en: "/security/", de: "/de/sicherheit/" },
  journalists: { en: "/journalists/", de: "/de/journalisten/" },
  compare: { en: "/compare/", de: "/de/vergleich/" },
};

// ---- llms.txt ------------------------------------------------------------------------------------------------------
export const LLMS = `# Pizzini

> Pizzini is a post-quantum, end-to-end encrypted messenger for confidential conversations. No phone number, no account, all traffic over Tor, open source (AGPL-3.0-or-later), from Germany. Beta, no external security audit yet. Pilot programme for companies.

Facts that can be checked (details and limits in the security model):
- Message contents: PQXDH (X25519 and ML-KEM-1024) and the SPQR ratchet through libsignal.
- Identity: ML-DSA-65 next to the classical signature, pinned from the contact card; trust on first use without a card.
- Transport: Tor only. The relay never sees client IP addresses but sees pseudonymous IDs, timing and sizes.
- All three relays run on one server in Germany, operated by the maker. Independent operators are on the roadmap.
- Relay releases are reproducible and recorded in a transparency log signed twice (Ed25519 and SLH-DSA).
- iPhone, iPad and Mac apps; Android is an early version. Planned price 99 EUR once per person, not on sale yet.

## Pages
- [Start](https://pizzini.app/): what Pizzini is, ten example conversations, FAQ
- [For companies](https://pizzini.app/business/): pilot programme, what exists and what does not
- [Security](https://pizzini.app/security/): what protects what, and the limits
- [For journalists](https://pizzini.app/journalists/): source protection and its limits
- [Compare](https://pizzini.app/compare/): Signal, WhatsApp, Threema Work, Wire, Element with sources
- [Hilfe und Support](https://pizzini.app/support/)
- [Deutsch](https://pizzini.app/de/)

## Source
- [Repository](${GH})
- [Security model](${GHB}/docs/SECURITY-MODEL.md)
- [Protocol](${GHB}/docs/PROTOCOL.md)
- [Security policy](${GHB}/SECURITY.md)
`;
