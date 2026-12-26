#if DEBUG
import PizziniCryptoCore
import SwiftUI

/// Store screenshots: the real screens over made-up content, only in Debug builds and only
/// with `PIZZINI_SHOTS=<screen>` in the environment (tools/store/shots.sh). Runs together with
/// `PIZZINI_UI_TEST_NO_NETWORK=1`, so nothing here ever reaches a relay.
@MainActor
enum StoreShots {
    static let screen = ProcessInfo.processInfo.environment["PIZZINI_SHOTS"]
    private static let german = Locale.preferredLanguages.first?.hasPrefix("de") ?? false
    private static func t(_ en: String, _ de: String) -> String { german ? de : en }
    private static func peer(_ n: UInt8) -> Data { Data([5]) + Data(repeating: n, count: 32) }
    private static let groupID = Data(repeating: 7, count: 16)

    /// The store has no products outside a StoreKit session.
    static var price: String? { screen == nil ? nil : t("€1.99", "1,99 €") }

    private static let seeded: Void = seed()

    private static func seed() {
        let store = ChatStore.shared
        store.state.onboardingCompleted = true
        store.state.contacts = contacts()
        store.state.groups = [group()]
        online()
        if screen == "security" {
            store.state.biometricLockEnabled = true
            store.state.duressPasscodeConfigured = true
        }
    }

    private static func online() {
        let store = ChatStore.shared
        store.clearInitErrorForShots()
        store.torBootstrapProgress = 100
        store.perRelayState = store.perRelayState.isEmpty ? ["a": .connected] : store.perRelayState.mapValues { _ in .connected }
    }

    #if os(macOS)
    /// The window is shielded from screen capture, so it draws itself into `shot.png` in the container's temporary folder.
    private static func save() {
        guard let window = NSApp.windows.first(where: { $0.isVisible && $0.contentView != nil }),
              let view = window.contentView?.superview,
              let bitmap = view.bitmapImageRepForCachingDisplay(in: view.bounds) else { return }
        view.cacheDisplay(in: view.bounds, to: bitmap)
        try? bitmap.representation(using: .png, properties: [:])?.write(to: FileManager.default.temporaryDirectory.appending(path: "shot.png"))
        NSApp.terminate(nil)
    }
    #endif

    /// The status bar of the screenshots says 9:41.
    private static let now = Calendar.current.date(bySettingHour: 9, minute: 41, second: 0, of: Date()) ?? Date()
    private static func at(_ minutesAgo: Double) -> Date { now.addingTimeInterval(-minutesAgo * 60) }

    private static func line(_ side: ChatBubbleSide, _ text: String, _ minutesAgo: Double, from: Data? = nil) -> PersistedMessage {
        PersistedMessage(side: side, text: text, kind: .whisper, bytes: text.utf8.count, timestamp: at(minutesAgo),
                         readAt: side == .me ? at(minutesAgo - 0.5) : nil, senderPeerId: from)
    }

    private static func contact(_ n: UInt8, _ name: String, _ log: [PersistedMessage], unread: Bool = false) -> Contact {
        Contact(id: UUID(uuidString: "00000000-0000-0000-0000-00000000000\(n)")!, identityPub: peer(n), displayName: name, sessionEstablished: true, log: log, lastMessageAt: log.last?.timestamp,
                lastSeenAt: unread ? at(100_000) : now, addedAt: at(100_000), verifiedAt: at(90_000))
    }

    private static func contacts() -> [Contact] {
        [
            contact(1, "Mara", [
                line(.peer, t("Did you get home safely?", "Bist du gut angekommen?"), 24),
                line(.me, t("Yes, just now. The train was on time for once.", "Ja, gerade eben. Der Zug war sogar pünktlich."), 23),
                line(.peer, t("Good. I have the documents for Thursday.", "Gut. Ich habe die Unterlagen für Donnerstag."), 21),
                line(.me, t("Send them here. Not by email.", "Schick sie hier. Nicht per E-Mail."), 20),
                line(.peer, t("That's why I'm writing here 🙂", "Genau deshalb schreibe ich hier 🙂"), 19),
                line(.me, t("Same place as last time?", "Gleicher Ort wie letztes Mal?"), 17),
                line(.peer, t("Yes. 10 o'clock, the café by the station.", "Ja. 10 Uhr, das Café am Bahnhof."), 16),
                line(.me, t("I'll be there.", "Ich bin da."), 15),
            ]),
            contact(2, "Jonas", [line(.peer, t("The contract is signed. Call me tonight?", "Der Vertrag ist unterschrieben. Rufst du heute Abend an?"), 52)], unread: true),
            contact(3, t("Dr. Weber", "Dr. Weber"), [line(.me, t("Thank you, that answers my question.", "Danke, damit ist meine Frage beantwortet."), 190)]),
            contact(4, "Lena", [line(.peer, t("Found your keys. They were in the car.", "Schlüssel gefunden. Lagen im Auto."), 400)]),
        ]
    }

    private static func group() -> ChatGroup {
        let me = ChatStore.shared.myCard?.peerId ?? peer(9)
        let log = [
            line(.peer, t("The draft is ready. Who reads it first?", "Der Entwurf steht. Wer liest zuerst?"), 95, from: peer(1)),
            line(.me, t("I'll take the first half.", "Ich nehme die erste Hälfte."), 93),
            line(.peer, t("Then I'll do the rest by tomorrow.", "Dann mache ich den Rest bis morgen."), 90, from: peer(2)),
            line(.peer, t("Please keep the names out of the file.", "Bitte keine Namen in die Datei."), 84, from: peer(4)),
            line(.me, t("Already removed.", "Schon entfernt."), 82),
            line(.peer, t("Perfect. We publish on Friday.", "Perfekt. Freitag veröffentlichen wir."), 80, from: peer(1)),
        ]
        func member(_ id: Data, _ name: String, _ role: GroupRole) -> GroupMember {
            GroupMember(peerId: id, displayName: name, role: role, joinedAtEpoch: 0, status: .active, addedBy: peer(1))
        }
        return ChatGroup(
            id: groupID, displayName: t("Editorial team", "Redaktion"),
            members: [member(me, "", .member), member(peer(1), "Mara", .admin), member(peer(2), "Jonas", .member), member(peer(4), "Lena", .member)],
            createdAt: at(50_000), currentEpoch: 1, lastOpDigest: Data(repeating: 1, count: 32), pendingOps: [], log: log,
            lastSeenAt: now, lastMessageAt: at(80), myCurrentDistributionId: nil, memberDistributionIds: [:],
            sentSinceRotation: 0, lastRotatedAt: at(50_000), recentOpDigests: [:], pq: true
        )
    }

    @ViewBuilder static func root(_ screen: String) -> some View {
        let _ = seeded
        let store = ChatStore.shared
        Group {
            switch screen {
            case "chat": NavigationStack { ChatView(store: store, contactID: store.state.contacts[0].id) }
            case "group": NavigationStack { GroupChatView(store: store, groupID: groupID) }
            case "code": NavigationStack { ProfileView(card: store.myCard) }
            case "security": NavigationStack { SecuritySettingsView(store: store) }
            case "offer": UnlockSheet()
            default: ContentView()
            }
        }
        // Without this a Mac window that is not in front is drawn greyed out.
        #if os(macOS)
        .environment(\.controlActiveState, .active)
        #endif
        .task {
            // The fleet is built after the first frame and then reports that it has no network.
            for second in 1... {
                try? await Task.sleep(for: .seconds(1))
                if Task.isCancelled { return }
                online()
                #if os(macOS)
                if second == 5 { save() }
                #endif
            }
        }
    }
}
#endif
