import Foundation
import PizziniCryptoCore

/// The relay registry (a Swift package without a string catalog) carries
/// English labels such as "Relay Germany". The app localizes them here,
/// at the display layer; unknown labels (for example a future relay) are
/// shown unchanged.
func localizedJurisdictionName(_ english: String) -> String {
    switch english {
    case "Germany":
        return String(localized: "Germany", comment: "Country name for the relay server location, used in the relay list and in the onboarding sentence about the private network connection")
    case "Norway":
        return String(localized: "Norway", comment: "Country name for the relay server location, used in the relay list and in the onboarding sentence about the private network connection")
    case "USA":
        return String(localized: "USA", comment: "Country name for the relay server location, used in the relay list and in the onboarding sentence about the private network connection")
    default:
        return english
    }
}

extension RelayDescriptor {
    /// Localized, user-facing label such as "Relay Germany 2". Labels
    /// have the form "Relay <Country>" or "Relay <Country> <n>"; the
    /// country is localized, anything else is shown unchanged.
    var displayLabel: String {
        guard let parts = relayLabelParts(label) else { return label }
        let country = localizedJurisdictionName(parts.country)
        if let n = parts.number {
            return String(localized: "Relay \(country) \(n)", comment: "Name of a relay server in the relay list in Settings and Diagnostics. The first placeholder is the country where it runs, the second its number")
        }
        return String(localized: "Relay \(country)", comment: "Name of a relay server in the relay list in Settings and Diagnostics. The placeholder is the country where it runs")
    }
}

/// Splits "Relay Germany 2" into ("Germany", 2) and "Relay Norway" into
/// ("Norway", nil). Returns nil for labels of another form.
func relayLabelParts(_ label: String) -> (country: String, number: Int?)? {
    let prefix = "Relay "
    guard label.hasPrefix(prefix) else { return nil }
    let rest = label.dropFirst(prefix.count)
    if let space = rest.lastIndex(of: " "), let n = Int(rest[rest.index(after: space)...]) {
        return (String(rest[..<space]), n)
    }
    return rest.isEmpty ? nil : (String(rest), nil)
}
