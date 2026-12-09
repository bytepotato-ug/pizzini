import Foundation
import Testing
@testable import pizzini

/// Tests for `onboardingExplainerText(jurisdictions:)`.
///
/// The function generates the first-launch network-step copy from the
/// bundled `RelayRegistry.trusted` jurisdiction list. The contract is
/// the user-visible string; pinning it here means a one-character
/// edit to the copy (or a regression that drops the jurisdiction
/// list) breaks the build instead of shipping silently to TestFlight.
@Suite("onboardingExplainerText(jurisdictions:)")
struct OnboardingExplainerTests {

    @Test func emptyListFallsBackToCountryless() {
        let copy = onboardingExplainerText(jurisdictions: [])
        // No "through {country}" clause when the registry is empty.
        // Pizzini ships with three relays, so this path is defence
        // against a future refactor returning an empty list, not a
        // real user-visible state — but the fallback must still be a
        // sensible sentence.
        #expect(copy == "Setting up a private network connection. About 30 seconds.")
    }

    @Test func singleJurisdictionUsesItVerbatim() {
        let copy = onboardingExplainerText(jurisdictions: ["Germany"])
        #expect(copy == "Setting up a private network connection through Germany. About 30 seconds.")
    }

    @Test func twoJurisdictionsJoinWithAnd() {
        let copy = onboardingExplainerText(jurisdictions: ["Germany", "Norway"])
        // No Oxford comma at arity 2 — the standard English "X and Y"
        // form. ListFormatter handles this without us picking a rule.
        #expect(copy == "Setting up a private network connection through Germany and Norway. About 30 seconds.")
    }

    @Test func threeJurisdictionsUseOxfordComma() {
        let copy = onboardingExplainerText(jurisdictions: ["Germany", "Norway", "USA"])
        // The shipped fleet shape. Oxford comma — pinned to en_US_POSIX
        // inside the helper so a future locale-default change can't
        // silently strip it.
        #expect(copy == "Setting up a private network connection through Germany, Norway, and USA. About 30 seconds.")
    }

    @Test func fourJurisdictionsExtendCleanly() {
        let copy = onboardingExplainerText(jurisdictions: [
            "Germany", "Norway", "USA", "Iceland",
        ])
        // Adding relays must not require a copy edit. The helper
        // delegates list shape to ListFormatter; verify the 4-item
        // form looks right end-to-end.
        #expect(copy == "Setting up a private network connection through Germany, Norway, USA, and Iceland. About 30 seconds.")
    }

    @Test func bannedMarkersAbsent() {
        // CONTRIBUTING bans TODO/FIXME/XXX/HACK/STUB/PLACEHOLDER in
        // shipped strings. Cheap to assert against the generated copy
        // here so a future edit can't sneak one in via the explainer
        // template.
        let copy = onboardingExplainerText(jurisdictions: ["Germany", "Norway", "USA"])
        for marker in ["TODO", "FIXME", "XXX", "HACK", "STUB", "PLACEHOLDER"] {
            #expect(!copy.contains(marker), "explainer contains banned marker \(marker)")
        }
    }

    /// The registry-derived jurisdiction list is the actual source of
    /// truth for onboarding copy. Pin the current fleet shape so a
    /// silent drop of "USA" → "United States" (or similar) breaks
    /// here in the same change that touched the registry, not on
    /// first launch after a TestFlight rollout.
    @Test func currentRegistryYieldsExpectedFleet() {
        let jurisdictions = currentTrustedJurisdictions()
        // Since 2026-12-01 all three relays run on one host in Germany.
        #expect(jurisdictions == ["Germany"])
    }
}

/// Since 2026-12-01 all bundled relays run on one host and share a
/// country ("Relay Germany 1" ... "3"). The onboarding sentence must
/// name the country once, and labels must still parse.
@Suite("relay labels on a shared host")
struct RelayLabelPartsTests {
    @Test func numberedLabelSplits() {
        let p = relayLabelParts("Relay Germany 2")
        #expect(p?.country == "Germany")
        #expect(p?.number == 2)
    }

    @Test func plainLabelHasNoNumber() {
        let p = relayLabelParts("Relay Norway")
        #expect(p?.country == "Norway")
        #expect(p?.number == nil)
    }

    @Test func foreignLabelIsRejected() {
        #expect(relayLabelParts("My relay") == nil)
        #expect(relayLabelParts("Relay ") == nil)
    }

    @Test func bundledFleetNamesEachCountryOnce() {
        let list = currentTrustedJurisdictions()
        #expect(list.count == Set(list).count)
        #expect(!list.isEmpty)
    }
}

/// The rule behind "Continue anyway" on the onboarding network step:
/// no waiting screen without a way out (App Review 2.1).
@Suite("OnboardingTorGate")
struct OnboardingTorGateTests {

    @Test func delayIsNinetySeconds() {
        #expect(OnboardingTorGate.continueAnywayDelay == 90)
    }

    @Test func noEscapeBeforeTheDelay() {
        #expect(!OnboardingTorGate.continueAnywayAvailable(waited: 0, progress: 0))
        #expect(!OnboardingTorGate.continueAnywayAvailable(waited: 89.9, progress: 40))
    }

    @Test func escapeAfterTheDelayWhileTorIsNotReady() {
        #expect(OnboardingTorGate.continueAnywayAvailable(waited: 90, progress: 0))
        #expect(OnboardingTorGate.continueAnywayAvailable(waited: 600, progress: 99))
    }

    @Test func noEscapeNeededOnceTorIsReady() {
        #expect(OnboardingTorGate.isReady(progress: 100))
        #expect(!OnboardingTorGate.isReady(progress: 99))
        #expect(!OnboardingTorGate.continueAnywayAvailable(waited: 600, progress: 100))
    }
}
