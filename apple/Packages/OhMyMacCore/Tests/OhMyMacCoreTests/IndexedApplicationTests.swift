import Foundation
import Testing
@testable import OhMyMacCore

@Suite("Local metadata fallback")
struct IndexedApplicationTests {
    let attributes: [String: Any] = [
        "kMDItemCFBundleIdentifier": "example.indexed",
        "kMDItemVersion": "1.2.3",
        "kMDItemExecutableArchitectures": ["arm64", "x86_64"],
        "kMDItemPhysicalSize": NSNumber(value: 65_536),
    ]

    @Test("Only missing fields use the index, including physical size and universal binaries")
    func enrich() {
        let item = SoftwareItem(id: "app", name: "Example", source: .appBundle, installPath: "/Example.app")
        let full = item.fillingMissingFields(from: attributes)
        #expect(full.version == "1.2.3")
        #expect(full.bundleID == "example.indexed")
        #expect(full.architecture == .universal)
        #expect(full.diskBytes == 65_536)
        #expect(item.fillingMissingFields(from: [:]) == item)
        #expect(item.fillingMissingFields(from: ["kMDItemPhysicalSize": -1]).diskBytes == nil)
    }

    @Test("Do not overwrite engine results, protection or known zero sizes")
    func preserve() {
        let item = SoftwareItem(id: "a", name: "Example", bundleID: "example.app",
                                version: "2", source: .system, installPath: "/System/Example.app",
                                architecture: .appleSilicon, diskBytes: 0, isProtected: true)
        #expect(item.fillingMissingFields(from: attributes) == item)
    }
}
