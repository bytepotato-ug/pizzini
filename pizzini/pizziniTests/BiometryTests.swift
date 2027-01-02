import Foundation
import Testing
@testable import pizzini

struct BiometryTests {
    @Test func namesTheSensorOfTheDevice() {
        #expect(Biometry.named("Require Face ID", touchID: true) == "Require Touch ID")
        #expect(Biometry.named("Require Face ID", touchID: false) == "Require Face ID")
    }

    /// The camera and Face ID texts belong to the phone app only. As build settings for one SDK they ended up empty in the Mac app.
    @Test func noPurposeTextIsEmpty() {
        let info = Bundle.main.infoDictionary ?? [:]
        for (key, value) in info where key.hasSuffix("UsageDescription") {
            #expect((value as? String)?.isEmpty == false, "\(key)")
        }
        #if os(iOS)
        #expect(info["NSCameraUsageDescription"] != nil && info["NSFaceIDUsageDescription"] != nil)
        #else
        #expect(info["NSCameraUsageDescription"] == nil && info["NSFaceIDUsageDescription"] == nil)
        #endif
    }
}
