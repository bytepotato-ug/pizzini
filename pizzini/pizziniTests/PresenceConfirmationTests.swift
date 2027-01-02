import Foundation
import Testing
@testable import pizzini

/// The single-use, short-lived proof that the device owner confirmed, and the
/// sensitive actions that need it.
@MainActor
@Suite("Presence confirmation")
struct PresenceTokenTests {
    private final class Clock {
        var now: TimeInterval = 5_000
    }

    private func token(_ clock: Clock) -> PresenceToken {
        PresenceToken(issuedAt: clock.now, clock: { clock.now })
    }

    private static let payload = TransferQRPayload(
        publicKey: Data(repeating: 1, count: 32), code: Data(repeating: 2, count: 32), serviceName: "pizzini-test",
    )

    @Test("a token is valid for 120 seconds and not longer")
    func tokenExpires() {
        let fresh = Clock()
        let t1 = token(fresh)
        fresh.now += 119
        #expect(t1.redeem())

        let late = Clock()
        let t2 = token(late)
        late.now += 121
        #expect(!t2.redeem())
    }

    @Test("a token can be redeemed once")
    func tokenIsSingleUse() {
        let clock = Clock()
        let t = token(clock)
        #expect(t.redeem())
        #expect(!t.redeem())
    }

    @Test("a clock reading from before the issue time is not valid")
    func clockGoingBackwards() {
        let clock = Clock()
        let t = token(clock)
        clock.now -= 10
        #expect(!t.redeem())
    }

    @Test("linking does not start with a used or an expired token")
    func linkNeedsFreshToken() {
        let clock = Clock()
        let flow = LinkSendFlow()
        let used = token(clock)
        _ = used.redeem()
        #expect(!flow.start(scanned: Self.payload, token: used, name: "iPad", historyDays: nil))
        #expect(flow.phase == .idle)

        let old = token(clock)
        clock.now += 121
        #expect(!flow.start(scanned: Self.payload, token: old, name: "iPad", historyDays: nil))
        #expect(flow.phase == .idle)
    }

    @Test("a device transfer does not start with a used or an expired token")
    func transferNeedsFreshToken() {
        let clock = Clock()
        let flow = TransferSendFlow()
        let used = token(clock)
        _ = used.redeem()
        #expect(!flow.start(scanned: Self.payload, token: used))
        #expect(flow.phase == .idle)

        let old = token(clock)
        clock.now += 121
        #expect(!flow.start(scanned: Self.payload, token: old))
        #expect(flow.phase == .idle)
    }

    // MARK: - The gate

    private func gate(
        _ confirm: @escaping (String) async throws -> PresenceToken,
        noPasscode: Bool = false,
    ) -> PresenceGate {
        PresenceGate(confirm: confirm, deviceHasNoPasscode: { noPasscode })
    }

    private func fresh() -> PresenceToken {
        PresenceToken(issuedAt: 1, clock: { 2 })
    }

    @Test("the action runs after a confirmation and never without one")
    func gateRunsOnlyAfterConfirmation() async {
        var ran = 0
        let ok = await gate({ _ in self.fresh() }).perform(reason: "r") { ran += 1 }
        #expect(ok == .done)
        #expect(ran == 1)

        let cancelled = await gate({ _ in throw LockManager.AuthError.cancelled }).perform(reason: "r") { ran += 1 }
        #expect(cancelled == .cancelled)
        let failed = await gate({ _ in throw LockManager.AuthError.failed("no") }).perform(reason: "r") { ran += 1 }
        #expect(failed == .failed("no"))
        let other = await gate({ _ in throw CancellationError() }).perform(reason: "r") { ran += 1 }
        #expect(other == .failed(PresenceGate.couldNotConfirm))
        #expect(ran == 1)
    }

    @Test("an expired token does not run the action")
    func gateRefusesExpiredToken() async {
        var ran = 0
        let outcome = await gate({ _ in PresenceToken(issuedAt: 0, clock: { 500 }) }).perform(reason: "r") { ran += 1 }
        #expect(outcome == .failed(PresenceGate.couldNotConfirm))
        #expect(ran == 0)
    }

    @Test("a device without a passcode has nothing to confirm: only the actions that stay in the app go on")
    func gateWithoutDevicePasscode() async {
        var ran = 0
        let unavailable: (String) async throws -> PresenceToken = { _ in throw LockManager.AuthError.unavailable("none") }
        let lax = await gate(unavailable, noPasscode: true).perform(reason: "r") { ran += 1 }
        #expect(lax == .done)
        #expect(ran == 1)
        let strict = await gate(unavailable, noPasscode: true).perform(reason: "r", requiresDeviceLock: true) { ran += 1 }
        #expect(strict == .failed("none"))
        // Unavailable for another reason is not "no passcode".
        let other = await gate(unavailable, noPasscode: false).perform(reason: "r") { ran += 1 }
        #expect(other == .failed("none"))
        #expect(ran == 1)
    }

    @Test("only a longer auto-lock time asks for confirmation")
    func autoLockRule() {
        let order: [AutoLockTimeout] = [.immediately, .oneMinute, .fiveMinutes, .fifteenMinutes]
        for (i, old) in order.enumerated() {
            for (j, new) in order.enumerated() {
                #expect(AutoLockTimeout.isLoosening(from: old, to: new) == (j > i))
            }
        }
    }

    // MARK: - Wiring

    private static let sources = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("pizzini")

    private func source(_ path: String) throws -> String {
        try String(contentsOf: Self.sources.appendingPathComponent(path), encoding: .utf8)
    }

    @Test("a retry goes through the confirmation, not straight to the scanner")
    func retryIsGuarded() throws {
        for file in ["Devices/LinkedDevicesViews.swift", "Backup/TransferViews.swift"] {
            let text = try source(file)
            #expect(!text.contains("flow.cancel()\n                    scanning = true"), Comment(rawValue: file))
            #expect(text.contains("confirmPresence"), Comment(rawValue: file))
            #expect(!text.contains("@State private var authenticated"), Comment(rawValue: file))
        }
    }

    @Test("the settings actions run only inside the confirmation")
    func settingsActionsAreGuarded() throws {
        let security = try source("SecuritySettingsView.swift")
        #expect(!security.contains("AppPasscode.clearDuressPasscode()"))
        #expect(!security.contains("AppPasscode.clearPasscode()"))
        #expect(security.contains("AppPasscode.removePasscode(current:"))
        #expect(security.contains("AppPasscode.removeDuressPasscode(current:"))
        #expect(security.contains("PresenceGate.live.perform"))
        let advanced = try source("SettingsView.swift")
        let reset = try #require(advanced.range(of: "store.resetIdentity()"))
        let gate = try #require(advanced.range(of: "PresenceGate.live.perform"))
        #expect(gate.lowerBound < reset.lowerBound)
        let devices = try source("Devices/LinkedDevicesViews.swift")
        #expect(devices.contains("PresenceGate.live.perform"))
    }
}

/// Removing a code needs the current one; a wrong one changes nothing.
@MainActor
@Suite("Removing passcodes needs the current one", .serialized, .enabled(if: KeychainTestSupport.usable, KeychainTestSupport.skipReason))
struct PasscodeRemovalTests {
    @Test("the app passcode stays when the current code is wrong, missing or blocked")
    func appPasscodeStays() throws {
        AppPasscode.eraseAll()
        defer { AppPasscode.eraseAll() }
        try AppPasscode.setPasscode("realreal")
        #expect(throws: AppPasscode.PasscodeError.self) { try AppPasscode.removePasscode(current: "nope", verify: { _ in .wrong }) }
        #expect(throws: AppPasscode.PasscodeError.self) { try AppPasscode.removePasscode(current: nil, verify: { _ in .ok }) }
        #expect(throws: AppPasscode.PasscodeError.self) { try AppPasscode.removePasscode(current: "x", verify: { _ in .blocked(retryAt: Date()) }) }
        #expect(throws: AppPasscode.PasscodeError.self) { try AppPasscode.removePasscode(current: "x", verify: { _ in .unavailable }) }
        #expect(AppPasscode.isPasscodeSet)
        try AppPasscode.removePasscode(current: "realreal", verify: { _ in .ok })
        #expect(!AppPasscode.isPasscodeSet)
    }

    @Test("the duress passcode stays when the current code is wrong or missing")
    func duressPasscodeStays() throws {
        AppPasscode.eraseAll()
        defer { AppPasscode.eraseAll() }
        try AppPasscode.setPasscode("realreal")
        try AppPasscode.setDuressPasscode("duressed")
        #expect(throws: AppPasscode.PasscodeError.self) { try AppPasscode.removeDuressPasscode(current: "nope", verify: { _ in .wrong }) }
        #expect(throws: AppPasscode.PasscodeError.self) { try AppPasscode.removeDuressPasscode(current: nil, verify: { _ in .ok }) }
        #expect(AppPasscode.check("duressed") == .duress)
        try AppPasscode.removeDuressPasscode(current: "realreal", verify: { _ in .ok })
        #expect(AppPasscode.check("duressed") != .duress)
        #expect(AppPasscode.verifyPasscode("realreal"))
    }
}
