import Foundation
import Observation
import StoreKit

/// Free download, 3 days with everything, then one purchase. Two
/// non-consumable products, no subscription, no account.
///
/// - The trial IS an in-app purchase at price 0. App Review Guideline 3.1.1
///   allows a time-limited trial in an app without a subscription only in
///   this form; the reference name in App Store Connect is "3-day Trial".
/// - The clock is the purchase date on Apple's receipt, not a local value,
///   so a reinstall, a duress wipe or a changed setting does not restart it.
/// - The gate covers starting something new: sending, adding a contact,
///   creating a group. Receiving, reading, deleting, backup, transfer, the
///   app lock and the duress wipe never ask for a purchase.
/// - Nothing about the purchase is sent to a relay or stored in the database.
///   StoreKit talks to Apple through the system, outside Tor (FAQ, docs/APP-PRIVACY.md).
@Observable
@MainActor
final class Unlock {
    static let shared = Unlock()

    nonisolated static let unlockProductID = "com.bytepotato.pizzini.unlock"
    nonisolated static let trialProductID = "com.bytepotato.pizzini.trial"
    nonisolated static let trialDays = 3

    nonisolated enum Entitlement: Equatable, Sendable {
        case notStarted
        case trial(daysRemaining: Int)
        case trialExpired
        case purchased
    }

    /// The ways offered in a state. The only place that decides it: the
    /// unlock screen, Settings and the banner all read this, so no buy
    /// button can show for something the user already owns.
    nonisolated struct Offer: Equatable, Sendable {
        var startTrial: Bool
        var buy: Bool
        var restore: Bool
    }

    nonisolated static func offer(for entitlement: Entitlement) -> Offer {
        switch entitlement {
        case .notStarted: Offer(startTrial: true, buy: true, restore: true)
        case .trial, .trialExpired: Offer(startTrial: false, buy: true, restore: true)
        case .purchased: Offer(startTrial: false, buy: false, restore: false)
        }
    }

    nonisolated static func entitlement(trialStart: Date?, now: Date, hasPurchase: Bool) -> Entitlement {
        if hasPurchase { return .purchased }
        guard let trialStart else { return .notStarted }
        let total = TimeInterval(trialDays) * 86_400
        let elapsed = now.timeIntervalSince(trialStart)
        guard elapsed < total else { return .trialExpired }
        return .trial(daysRemaining: min(Int(((total - elapsed) / 86_400).rounded(.up)), trialDays))
    }

    /// Before StoreKit has answered once, nothing is blocked: a slow or
    /// offline start must never keep a paying user from writing.
    nonisolated static func allowsFullUse(loaded: Bool, entitlement: Entitlement) -> Bool {
        guard loaded else { return true }
        switch entitlement {
        case .trial, .purchased: return true
        case .notStarted, .trialExpired: return false
        }
    }

    nonisolated struct Receipt: Equatable, Sendable {
        var transactionID: UInt64
        var purchased: Date
    }

    enum Problem: Equatable { case storeUnavailable, nothingToRestore, failed }

    private(set) var entitlement: Entitlement = .notStarted
    private(set) var hasLoaded = false
    /// "Ask to Buy" or an extra confirmation: sent, not approved yet. The
    /// approval arrives through `Transaction.updates`, maybe days later.
    private(set) var isPending = false
    private(set) var isWorking = false
    private(set) var unlockProduct: Product?
    private(set) var trialProduct: Product?
    var problem: Problem?
    /// The root view shows the unlock screen while this is true.
    var isPresented = false

    @ObservationIgnored private var trialStart: Date?
    /// Receipts StoreKit handed over itself (a purchase, an approval). `currentEntitlements` can lag behind them: on
    /// macOS 26 it did not list a purchase that had just succeeded, and the buyer was still asked to buy. Such a
    /// receipt counts until the list has it or it is revoked.
    @ObservationIgnored private var received: [String: Receipt] = [:]
    @ObservationIgnored private var listed: [String: Date] = [:]
    @ObservationIgnored private var refreshTurn = 0
    @ObservationIgnored private var updatesTask: Task<Void, Never>?

    var offer: Offer { Self.offer(for: entitlement) }
    var allowsFullUse: Bool { Self.allowsFullUse(loaded: hasLoaded, entitlement: entitlement) }
    var price: String? {
        #if DEBUG
        if let shot = StoreShots.price { return shot }
        #endif
        return unlockProduct?.displayPrice
    }

    /// Call where the user starts something new. False means: do nothing,
    /// the unlock screen is on its way and the draft stays where it is.
    func requireFullUse() -> Bool {
        // The app may have been open when the trial ran out.
        if case .trial = entitlement {
            entitlement = Self.entitlement(trialStart: trialStart, now: .now, hasPurchase: false)
        }
        if allowsFullUse { return true }
        isPresented = true
        return false
    }

    func start() async {
        if updatesTask == nil {
            updatesTask = Task { [weak self] in
                for await update in Transaction.updates {
                    guard case .verified(let transaction) = update else { continue }
                    self?.take(transaction)
                    await transaction.finish()
                    await self?.refresh()
                }
            }
        }
        await refresh()
        await loadProducts()
    }

    /// Also on every return to the app: the trial may have ended, a
    /// purchase may have been refunded.
    func refresh() async {
        refreshTurn += 1
        let turn = refreshTurn
        var listed: [String: Date] = [:]
        for await result in Transaction.currentEntitlements {
            guard case .verified(let transaction) = result, transaction.revocationDate == nil else { continue }
            listed[transaction.productID] = transaction.originalPurchaseDate
        }
        for (id, receipt) in received where listed[id] == nil {
            guard case .verified(let latest)? = await Transaction.latest(for: id), latest.id == receipt.transactionID,
                  latest.revocationDate != nil, received[id] == receipt else { continue }
            received[id] = nil
        }
        // A newer refresh is on its way with a newer list: this one must not overwrite it.
        guard turn == refreshTurn else { return }
        for id in listed.keys { received[id] = nil }
        self.listed = listed
        show()
        hasLoaded = true
    }

    private func take(_ transaction: Transaction) {
        if transaction.revocationDate == nil {
            received[transaction.productID] = Receipt(transactionID: transaction.id, purchased: transaction.originalPurchaseDate)
        } else if received[transaction.productID]?.transactionID == transaction.id {
            received[transaction.productID] = nil
        }
        show()
    }

    private func show() {
        let owned = listed.merging(received.mapValues(\.purchased)) { listed, _ in listed }
        trialStart = owned[Self.trialProductID]
        let hasPurchase = owned[Self.unlockProductID] != nil
        entitlement = Self.entitlement(trialStart: trialStart, now: .now, hasPurchase: hasPurchase)
        if hasPurchase { isPending = false }
    }

    func loadProducts() async {
        guard unlockProduct == nil || trialProduct == nil else { return }
        for product in (try? await Product.products(for: [Self.unlockProductID, Self.trialProductID])) ?? [] {
            switch product.id {
            case Self.unlockProductID: unlockProduct = product
            case Self.trialProductID: trialProduct = product
            default: break
            }
        }
    }

    func startTrial() async { await buy(Self.trialProductID) }
    func purchase() async { await buy(Self.unlockProductID) }

    private func buy(_ id: String) async {
        guard !isWorking else { return }
        isWorking = true
        defer { isWorking = false }
        await loadProducts()
        guard let product = id == Self.trialProductID ? trialProduct : unlockProduct else {
            problem = .storeUnavailable
            return
        }
        do {
            switch try await product.purchase() {
            case .success(.verified(let transaction)):
                take(transaction)
                await transaction.finish()
                await refresh()
            case .success(.unverified):
                problem = .failed
            case .pending:
                isPending = true
            case .userCancelled:
                break
            @unknown default:
                break
            }
        } catch {
            problem = .failed
        }
    }

    func restore() async {
        guard !isWorking else { return }
        isWorking = true
        defer { isWorking = false }
        do {
            try await AppStore.sync()
            await refresh()
            if entitlement == .notStarted { problem = .nothingToRestore }
        } catch StoreKitError.userCancelled {
        } catch {
            problem = .failed
        }
    }
}
