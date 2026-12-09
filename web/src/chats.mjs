// The ten example conversations of the start page, English (binding) and German.
// Everything in them is invented: names, firms, figures, numbers. The build prints that next to the demo.
// Rule of the house: no dash as punctuation. "att" marks an attachment (rendered as a file chip, never as an emoji).
// "time" is the time shown in the attacker view; "group" lists extra members shown to the attacker of a normal messenger.

export const CHATS = [
  {
    id: "law", time: "22:14",
    en: {
      tab: "Law firm", with: "Dr. K.", role: "Partner, M&A",
      msgs: [
        ["them", "The other side accepts 41 million only with an earn-out. Our client has until Friday."],
        ["me", "Due diligence report, page 18: the patent dispute in the US has not been disclosed yet."],
        ["them", "Then nobody outside the team sees this before signing. Only here."],
      ],
      caption: "A mandate is secret by profession. Here the content is sealed against a later quantum computer and against a break of today's curves, and there is no phone number that links the conversation to a person.",
    },
    de: {
      tab: "Kanzlei", with: "Dr. K.", role: "Partnerin, M&A",
      msgs: [
        ["them", "Die Gegenseite akzeptiert 41 Mio. nur mit Earn-out. Unsere Mandantin hat bis Freitag Zeit."],
        ["me", "Due-Diligence-Bericht Seite 18: Die Patentstreitigkeit in den USA ist noch nicht offengelegt."],
        ["them", "Dann darf das vor dem Signing niemand außerhalb des Teams sehen. Nur hier."],
      ],
      caption: "Ein Mandat ist von Berufs wegen geheim. Hier ist der Inhalt gegen einen späteren Quantencomputer und gegen einen Bruch der heutigen Kurven versiegelt, und keine Telefonnummer verbindet das Gespräch mit einer Person.",
    },
  },
  {
    id: "doctor", time: "08:41",
    en: {
      tab: "Medical practice", with: "Radiologist", role: "Consult",
      msgs: [
        ["them", "Findings for Ms. M. (54): round lesion, 14 mm, right upper lobe. Can you look at the CT?"],
        ["me", "CT_chest.dcm", "att"],
        ["me", "Seen it. I would recommend a PET-CT, rather today than next week."],
        ["them", "Thank you. I will call her right away."],
      ],
      caption: "There is no account at a provider and no cloud copy. Messages live on the devices of the people in the conversation. Pizzini uploads no backup anywhere; a backup file exists only if you make one.",
    },
    de: {
      tab: "Arztpraxis", with: "Radiologe", role: "Konsil",
      msgs: [
        ["them", "Befund von Frau M. (54): Rundherd 14 mm rechter Oberlappen. Kannst du dir das CT ansehen?"],
        ["me", "CT_Thorax.dcm", "att"],
        ["me", "Angesehen. Ich würde ein PET-CT empfehlen, eher heute als nächste Woche."],
        ["them", "Danke. Ich rufe sie gleich an."],
      ],
      caption: "Es gibt kein Konto bei einem Anbieter und keine Cloud-Kopie. Die Nachrichten liegen auf den Geräten der Gesprächspartner. Pizzini lädt kein Backup irgendwohin hoch; eine Sicherungsdatei gibt es nur, wenn Sie selbst eine anlegen.",
    },
  },
  {
    id: "board", time: "22:14",
    en: {
      tab: "Board", with: "CEO", role: "Group of four",
      msgs: [
        ["them", "Q3 will come in 30 percent below forecast. Ad hoc release tomorrow, 7:30."],
        ["me", "I inform the supervisory board tonight. Until then the circle stays with the four of us."],
      ],
      caption: "Whoever knows that the CFO and the CEO wrote to each other at 22:14 knows too much already. With Pizzini no phone number and no IP address ties the conversation to a person. The relay still sees pseudonymous IDs and timing; we say so on the security page.",
      group: ["CEO", "CFO", "Head of IR", "General Counsel"],
    },
    de: {
      tab: "Vorstand", with: "CEO", role: "Gruppe zu viert",
      msgs: [
        ["them", "Q3 wird 30 Prozent unter Prognose. Ad-hoc-Meldung morgen 7:30."],
        ["me", "Den Aufsichtsrat informiere ich heute Abend. Bis dahin bleibt der Kreis bei uns vieren."],
      ],
      caption: "Wer weiß, dass CFO und CEO um 22:14 Uhr miteinander schreiben, weiß schon zu viel. Bei Pizzini verbindet keine Telefonnummer und keine IP-Adresse das Gespräch mit einer Person. Das Relay sieht weiterhin Pseudonyme und Zeiten; das sagen wir auf der Sicherheitsseite offen.",
      group: ["CEO", "CFO", "Leiterin IR", "Chefjustiziar"],
    },
  },
  {
    id: "energy", time: "13:52",
    en: {
      tab: "Utility", with: "Control room", role: "Emergency channel",
      msgs: [
        ["them", "Our mail server is compromised, we are moving to Pizzini. Do not answer in Teams."],
        ["me", "Understood. Isolation of network segment B is running. The report to the authority goes out at 2 pm."],
      ],
      caption: "When your own IT is under attack you need a channel that does not run through it. Pizzini is an out-of-band channel; it does not replace your incident plan.",
    },
    de: {
      tab: "Energieversorger", with: "Leitstelle", role: "Notfallkanal",
      msgs: [
        ["them", "Unser Mailserver ist kompromittiert, wir gehen auf Pizzini. Nicht über Teams antworten."],
        ["me", "Verstanden. Isolierung von Netzsegment B läuft. Die Meldung an die Behörde geht um 14 Uhr raus."],
      ],
      caption: "Wenn die eigene IT angegriffen wird, braucht man einen Kanal, der nicht in ihr steckt. Pizzini ist ein Kanal außerhalb Ihrer Systeme; Ihren Notfallplan ersetzt er nicht.",
    },
  },
  {
    id: "research", time: "17:05",
    en: {
      tab: "Research", with: "Patent attorney", role: "Before filing",
      msgs: [
        ["them", "The prototype reaches 912 Wh/kg in the endurance test."],
        ["them", "series_v7.pdf", "att"],
        ["me", "Please share this nowhere else until the filing on the 14th."],
      ],
      caption: "Prototypes and data are most exposed before the patent is filed. A secret has to stay secret for as long as it matters, which can be longer than any key lifetime you plan with.",
    },
    de: {
      tab: "Forschung", with: "Patentanwalt", role: "Vor der Anmeldung",
      msgs: [
        ["them", "Der Prototyp schafft 912 Wh/kg im Dauertest."],
        ["them", "Messreihe_v7.pdf", "att"],
        ["me", "Bitte bis zur Anmeldung am 14. nirgends sonst teilen."],
      ],
      caption: "Prototypen und Daten sind vor der Patentanmeldung am stärksten gefährdet. Ein Geheimnis muss so lange geheim bleiben, wie es zählt, und das kann länger sein als jede Schlüssellaufzeit, mit der Sie planen.",
    },
  },
  {
    id: "hr", time: "09:12",
    en: {
      tab: "HR", with: "Head of HR", role: "Personnel matter",
      msgs: [
        ["them", "The notice for Mr. B. is signed. Meeting Thursday 10 am, the works council has been informed."],
        ["me", "Thank you. Please do not mention it to the team yet."],
      ],
      caption: "Dismissals, warnings, whistleblower reports: matters where the mere existence of a conversation is sensitive.",
    },
    de: {
      tab: "Personal", with: "Personalleitung", role: "Personalfall",
      msgs: [
        ["them", "Die Kündigung für Herrn B. ist unterschrieben. Gespräch Donnerstag 10 Uhr, der Betriebsrat ist informiert."],
        ["me", "Danke. Bitte noch nicht im Team erwähnen."],
      ],
      caption: "Kündigungen, Abmahnungen, Hinweisgebermeldungen: Fälle, in denen schon die Existenz eines Gesprächs heikel ist.",
    },
  },
  {
    id: "press", time: "21:37",
    en: {
      tab: "Journalism", with: "Source", role: "Editorial desk",
      msgs: [
        ["them", "I work in purchasing. The invoices to the consultancy are twice the value of the order."],
        ["me", "Can you send a document without it showing up on your work computer?"],
        ["them", "invoice_photo.jpg", "att"],
        ["them", "Taken with my private phone."],
      ],
      caption: "No phone number, no address book matching. The newsroom does not learn who the source is from Pizzini, and neither do we: there are no accounts. For a first contact that stays anonymous, name a SecureDrop as well; Pizzini needs a contact card exchanged first.",
    },
    de: {
      tab: "Journalismus", with: "Quelle", role: "Redaktion",
      msgs: [
        ["them", "Ich arbeite im Einkauf. Die Rechnungen an die Beraterfirma sind doppelt so hoch wie der Auftrag."],
        ["me", "Kannst du ein Dokument schicken, ohne dass es auf deinem Dienstrechner auftaucht?"],
        ["them", "Foto_Rechnung.jpg", "att"],
        ["them", "Mit dem Privathandy fotografiert."],
      ],
      caption: "Keine Telefonnummer, kein Adressbuch-Abgleich. Die Redaktion erfährt über Pizzini nicht, wer die Quelle ist, und wir auch nicht: Es gibt keine Konten. Für einen Erstkontakt, der anonym bleiben soll, nennen Sie zusätzlich ein SecureDrop; Pizzini setzt voraus, dass vorher eine Kontaktkarte ausgetauscht wurde.",
    },
  },
  {
    id: "family", time: "23:08",
    en: {
      tab: "Custody dispute", with: "Attorney", role: "Client",
      msgs: [
        ["me", "He still has my old phone and knows all my passwords."],
        ["them", "Then only here from now on. And if he forces you to unlock the phone: the emergency code erases everything."],
      ],
      caption: "Pizzini has a duress passcode that cryptographically erases the app's data and resets it to a fresh install. It protects against forced unlocking of the app; it does not protect a device that is already compromised.",
    },
    de: {
      tab: "Sorgerecht", with: "Anwältin", role: "Mandantin",
      msgs: [
        ["me", "Er hat mein altes Handy noch und kennt alle Passwörter."],
        ["them", "Dann ab jetzt nur noch hier. Und wenn er Sie zwingt, das Handy zu entsperren: Der Notfall-Code löscht alles."],
      ],
      caption: "Pizzini hat einen Not-Code, der die Daten der App kryptografisch löscht und sie auf den Zustand einer frischen Installation zurücksetzt. Er schützt vor erzwungenem Entsperren der App; ein bereits kompromittiertes Gerät schützt er nicht.",
    },
  },
  {
    id: "therapy", time: "07:30",
    en: {
      tab: "Therapy", with: "Therapist", role: "Client",
      msgs: [
        ["me", "I cannot make it today. The panic attacks are back."],
        ["them", "Thank you for telling me. We move to Thursday."],
      ],
      caption: "Health data is among the most sensitive data there is. Pizzini needs neither a phone number nor an email address, and keeps no copy at a provider.",
    },
    de: {
      tab: "Therapie", with: "Therapeut", role: "Klientin",
      msgs: [
        ["me", "Ich schaffe den Termin heute nicht. Die Panikattacken sind wieder da."],
        ["them", "Danke, dass Sie schreiben. Wir verschieben auf Donnerstag."],
      ],
      caption: "Gesundheitsdaten gehören zu den sensibelsten Daten überhaupt. Pizzini braucht weder Telefonnummer noch E-Mail-Adresse und legt keine Kopie bei einem Anbieter ab.",
    },
  },
  {
    id: "ngo", time: "19:20",
    en: {
      tab: "NGO", with: "Contact in Berlin", role: "Activist abroad",
      msgs: [
        ["them", "The police took three of our group yesterday. They had their Telegram group."],
        ["me", "From now on only Pizzini. No numbers, no names in the contact list."],
      ],
      caption: "No false promises: Tor can be blocked in some countries, Pizzini does not support Tor bridges yet, and merely having the app can be dangerous where you are. Weigh that before you rely on it.",
    },
    de: {
      tab: "NGO", with: "Kontakt in Berlin", role: "Aktivistin im Ausland",
      msgs: [
        ["them", "Die Polizei hat gestern drei aus unserer Gruppe mitgenommen. Sie hatten deren Telegram-Gruppe."],
        ["me", "Ab jetzt nur Pizzini. Keine Nummern, keine Namen in der Kontaktliste."],
      ],
      caption: "Keine falschen Versprechen: Tor kann in manchen Ländern blockiert sein, Pizzini unterstützt Tor-Brücken noch nicht, und allein der Besitz der App kann dort gefährlich sein, wo Sie sind. Wägen Sie das ab, bevor Sie sich darauf verlassen.",
    },
  },
];
