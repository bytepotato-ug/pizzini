import Foundation
import StoreKitTest
import Testing
@testable import pizzini

struct UnlockRulesTests {
    private let start = Date(timeIntervalSince1970: 1_800_000_000)
    private func state(after hours: Double, bought: Bool = false) -> Unlock.Entitlement {
        Unlock.entitlement(trialStart: start, now: start.addingTimeInterval(hours * 3_600), hasPurchase: bought)
    }

    @Test func trialCountsDownAndEndsAfterExactlyThreeDays() {
        #expect(state(after: 0) == .trial(daysRemaining: 3))
        #expect(state(after: 24.5) == .trial(daysRemaining: 2))
        #expect(state(after: 71.9) == .trial(daysRemaining: 1))
        #expect(state(after: 72) == .trialExpired)
        #expect(state(after: 72, bought: true) == .purchased)
        #expect(state(after: -5) == .trial(daysRemaining: 3))
        #expect(Unlock.entitlement(trialStart: nil, now: start, hasPurchase: false) == .notStarted)
    }

    @Test func nothingIsBlockedBeforeStoreKitAnswered() {
        #expect(Unlock.allowsFullUse(loaded: false, entitlement: .notStarted))
        #expect(!Unlock.allowsFullUse(loaded: true, entitlement: .notStarted))
        #expect(!Unlock.allowsFullUse(loaded: true, entitlement: .trialExpired))
        #expect(Unlock.allowsFullUse(loaded: true, entitlement: .trial(daysRemaining: 1)))
        #expect(Unlock.allowsFullUse(loaded: true, entitlement: .purchased))
    }

    @Test func noBuyButtonAfterThePurchaseAndNoSecondTrial() {
        #expect(Unlock.offer(for: .notStarted) == .init(startTrial: true, buy: true, restore: true))
        #expect(Unlock.offer(for: .trialExpired) == .init(startTrial: false, buy: true, restore: true))
        #expect(Unlock.offer(for: .purchased) == .init(startTrial: false, buy: false, restore: false))
    }

    @Test @MainActor func bannerShowsOnlyOnTheLastDayAndAfterTheTrial() {
        #expect(UnlockBanner.text(for: .notStarted) == nil)
        #expect(UnlockBanner.text(for: .trial(daysRemaining: 2)) == nil)
        #expect(UnlockBanner.text(for: .trial(daysRemaining: 1)) != nil)
        #expect(UnlockBanner.text(for: .trialExpired) != nil)
        #expect(UnlockBanner.text(for: .purchased) == nil)
    }
}

/// On iOS always true, so an empty store is a failure there. An ad hoc signed Mac host may get no products from the test
/// store; the purchase code is the same on both, so the flow is then left to the iOS run.
@MainActor
enum StoreKitTestSupport {
    private final class BundleToken {}

    /// Tenths of a second until an approval or a refund has to show. The Mac test store takes 15 s (measured on macOS 27).
    #if os(macOS)
    static let changePolls = 450
    #else
    static let changePolls = 50
    #endif

    static func usable() async -> Bool {
        #if os(macOS)
        guard let url = Bundle(for: BundleToken.self).url(forResource: "Pizzini", withExtension: "storekit"),
              let session = try? SKTestSession(contentsOf: url) else { return false }
        session.resetToDefaultState()
        for _ in 0..<100 {
            if let found = try? await Product.products(for: [Unlock.unlockProductID, Unlock.trialProductID]), found.count == 2 { return true }
            try? await Task.sleep(for: .milliseconds(100))
        }
        return false
        #else
        return true
        #endif
    }
}

/// The whole flow against Apple's local StoreKit test store
/// (Pizzini.storekit), not against assumptions.
@MainActor
@Suite(.serialized, .enabled("the StoreKit test store gives this Mac test host no products") { await StoreKitTestSupport.usable() })
struct UnlockStoreKitTests {
    private final class BundleToken {}

    private func session() async throws -> SKTestSession {
        let url = try #require(Bundle(for: BundleToken.self).url(forResource: "Pizzini", withExtension: "storekit"))
        let session = try SKTestSession(contentsOf: url)
        session.resetToDefaultState()
        session.clearTransactions()
        session.disableDialogs = true
        session.askToBuyEnabled = false
        // On a busy machine the test store answers with an empty list at first.
        for _ in 0..<100 where try await Product.products(for: [Unlock.unlockProductID, Unlock.trialProductID]).count < 2 {
            try await Task.sleep(for: .milliseconds(100))
        }
        return session
    }

    @Test func trialThenPurchase() async throws {
        let session = try await session()
        let unlock = Unlock()
        await unlock.start()
        #expect(unlock.entitlement == .notStarted)
        #expect(unlock.price != nil)
        #expect(!unlock.requireFullUse())
        #expect(unlock.isPresented)

        await unlock.startTrial()
        #expect(unlock.entitlement == .trial(daysRemaining: 3))
        #expect(unlock.requireFullUse())

        await unlock.purchase()
        #expect(unlock.entitlement == .purchased)
        #expect(unlock.offer == .init(startTrial: false, buy: false, restore: false))
        _ = session
    }

    @Test func askToBuyWaitsAndUnlocksOnApproval() async throws {
        let session = try await session()
        session.askToBuyEnabled = true
        let unlock = Unlock()
        await unlock.start()
        await unlock.purchase()
        #expect(unlock.isPending)
        #expect(unlock.entitlement == .notStarted)

        let pending = try #require(session.allTransactions().first { $0.productIdentifier == Unlock.unlockProductID })
        try session.approveAskToBuyTransaction(identifier: pending.identifier)
        for _ in 0..<StoreKitTestSupport.changePolls where unlock.entitlement != .purchased {
            try await Task.sleep(for: .milliseconds(100))
            #if os(macOS)
            // The Mac test store sends no update for an approval; the app asks again whenever it becomes active.
            await unlock.refresh()
            #endif
        }
        #expect(unlock.entitlement == .purchased)
        #expect(!unlock.isPending)
    }

    @Test func refundTakesTheUnlockBack() async throws {
        let session = try await session()
        let unlock = Unlock()
        await unlock.start()
        await unlock.purchase()
        #expect(unlock.entitlement == .purchased)

        let bought = try #require(session.allTransactions().first { $0.productIdentifier == Unlock.unlockProductID })
        try session.refundTransaction(identifier: bought.identifier)
        for _ in 0..<StoreKitTestSupport.changePolls where unlock.entitlement == .purchased {
            try await Task.sleep(for: .milliseconds(100))
            await unlock.refresh()
        }
        #expect(unlock.entitlement == .notStarted)
        #expect(unlock.offer.buy)
    }
}
