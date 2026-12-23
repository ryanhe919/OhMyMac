import AppKit
import FeatureSoftware
@testable import FeatureUninstaller
import OhMyMacCore
import OhMyMacShell
import OhMyMacUI
import SwiftUI
import Testing

extension OhMyMacVisualTests {
    @Test("Stitch screens at native window size, light and dark")
    func designReferenceWindows() throws {
        _ = NSApplication.shared
        let out = Self.outputDirectory
        try FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)
        let window = CGSize(width: 1140, height: 720)
        let records = referenceApps
        let engine = MockOhMyMacEngine(items: records)
        let store = SoftwareStore(
            engine: engine, autoRefreshOnAppear: false,
            initialSelection: records.first?.id, initialSort: .sizeDescending
        )
        let status = FullDiskAccessStatus(
            isGranted: false, checkedProbePath: "",
            appBundleURL: URL(fileURLWithPath: "/Applications/OhMyMac.app"), isInApplicationsFolder: true
        )

        for dark in [false, true] {
            let suffix = dark ? "dark.png" : "light.png"
            try capture(RootSplitView(engine: engine, softwareStore: store),
                        filename: "21_inventory_" + suffix, size: window, dark: dark, in: out)
            try capture(RootSplitView(engine: engine, initialSection: .uninstaller, uninstallerHasFDA: false),
                        filename: "22_safety_" + suffix, size: window, dark: dark, in: out)
            try capture(RootSplitView(engine: engine, initialSection: .diagnostics),
                        filename: "23_diagnostics_" + suffix, size: window, dark: dark, in: out)
            try capture(FullDiskAccessGuideView(initialStatus: status, onRefreshStatus: { status }),
                        filename: "24_guide_" + suffix, size: .init(width: 660, height: 558), dark: dark, in: out)
            try capture(MacSettingsView(),
                        filename: "25_settings_" + suffix, size: .init(width: 460, height: 352), dark: dark, in: out)
            try capture(RemovalPreviewView(),
                        filename: "26_review_" + suffix, size: .init(width: 570, height: 484), dark: dark, in: out)
        }
        try capture(coachCompositePreview(status: status, step: .addApp, dark: false),
                    filename: "27_coach_light.png", size: .init(width: 1120, height: 600), dark: false, in: out)
        let session = FDACoachSession(fdaStatus: status, requiresManualDrillDown: true, initialStep: .addApp)
        try capture(FullDiskAccessCoachCardView(session: session), filename: "30_coach_panel.png",
                    size: .init(width: 356, height: 392), dark: false, in: out)
        let longName = SoftwareItem(
            id: "insiders", name: "Visual Studio Code — Insiders",
            bundleID: "com.microsoft.VSCodeInsiders", version: "1.98.2", source: .appBundle,
            installPath: "/Applications/Visual Studio Code - Insiders.app",
            architecture: .universal, diskBytes: 784_000_000
        )
        let compact = SoftwareStore(
            engine: engine, autoRefreshOnAppear: false, initialItems: records + [longName],
            initialSelection: longName.id, initialSort: .sizeDescending
        )
        try capture(RootSplitView(engine: engine, softwareStore: compact),
                    filename: "28_drawer_dark.png", size: .init(width: 920, height: 600), dark: true, in: out)
        let empty = SoftwareStore(engine: engine, autoRefreshOnAppear: false, initialItems: [])
        try capture(RootSplitView(engine: engine, softwareStore: empty),
                    filename: "29_first_run_light.png", size: window, dark: false, in: out)
    }

    @Test("Counts, sorting, arrow navigation, filtering and hidden selection")
    func inventorySelection() {
        let items = MockOhMyMacEngine.sampleItems
        let engine = MockOhMyMacEngine(items: items)
        let store = SoftwareStore(engine: engine, initialSort: .sizeDescending)
        #expect(store.count(for: .all) == 6)
        #expect(store.count(for: .apps) == 3)
        #expect(store.count(for: .appStore) == 1)
        #expect(store.count(for: .brewFormula) == 2)
        #expect(store.count(for: .brewCask) == 1)
        #expect(store.moveSelection(by: 1) == items[1].id)
        #expect(store.selectedItem?.name == "Xcode")
        #expect(store.moveSelection(by: -1) == items[1].id)
        #expect(store.moveSelection(by: 1) == items[2].id)
        store.selectedItemID = nil
        #expect(store.focusedItemID == items[2].id)
        #expect(store.moveSelection(by: -1) == items[1].id)
        #expect(store.moveSelection(by: 1) == items[2].id)
        store.selectedFilter = .appStore
        store.reconcileSelection()
        #expect(store.selectedItem == nil)
        for query in ["  XCODE ", "com.apple.dt.", "/Applications/Xcode", "27.3"] {
            store.searchText = query
            #expect(store.filteredItems == [items[1]])
        }
        store.searchText = "absent"
        #expect(store.moveSelection(by: 1) == nil)
        store.clearFilters()
        #expect(store.filteredItems.count == items.count)
    }

    @Test("At 1028 pt the inspector docks, and unknown sizes sort after known zeroes")
    func compactBoundary() {
        #expect(MacLayout(size: .init(width: 1027, height: 600)).floatingInspector)
        #expect(!MacLayout(size: .init(width: 1028, height: 600)).floatingInspector)
        let store = SoftwareStore(engine: MockOhMyMacEngine(items: [
            SoftwareItem(id: "1", name: "A", source: .unknown, installPath: "/A"),
            SoftwareItem(id: "2", name: "B", source: .unknown, installPath: "/B", diskBytes: 0),
        ]), initialSort: .sizeDescending)
        #expect(store.filteredItems.map(\.id) == ["2", "1"])
    }

    @Test("Only exact associations are initially checked in the removal preview")
    func reviewTotals() {
        var review = RemovalPreviewSelection()
        #expect(review.selected == [.application, .cache])
        #expect(review.megabytes == 13_040)
        review.selected.insert(.uncertain)
        #expect(review.megabytes == 13_056)
        review.selected.removeAll()
        #expect(review.megabytes == 0)
    }

    private var referenceApps: [SoftwareItem] {
        let examples: [(String, String, InstallSource, Int)] = [
            ("Xcode", "16.2", .appStore, 12800), ("Docker", "4.39.0", .homebrewCask, 2820),
            ("Google Chrome", "134.0.6998.89", .appBundle, 1150),
            ("Visual Studio Code", "1.98.2", .appBundle, 784),
            ("Blender", "4.4.1", .appBundle, 636), ("Postman", "11.36.1", .appBundle, 490),
            ("Notion", "4.1.0", .homebrewCask, 341), ("Safari", "18.3", .system, 180),
            ("iTerm", "3.5.5", .homebrewCask, 118), ("Music", "1.5.3", .system, 64),
            ("Notes", "4.11", .system, 34), ("Shortcuts", "7.0", .system, 28),
            ("Terminal", "2.14", .system, 11), ("Maps", "3.0", .system, 32),
            ("Freeform", "3.3", .system, 58), ("Preview", "11.0", .system, 46),
            ("git", "2.48.1", .homebrewFormula, 57), ("fd", "10.2.0", .homebrewFormula, 3),
            ("ripgrep", "14.1.1", .homebrewFormula, 6), ("zstd", "1.5.7", .homebrewFormula, 2),
            ("just", "1.39.0", .homebrewFormula, 5), ("ffmpeg", "7.1.1", .homebrewFormula, 81),
        ]
        return examples.map { name, version, source, mb in
            let path = source == .homebrewFormula ? "/opt/homebrew/Cellar/\(name)" : "/Applications/\(name).app"
            return SoftwareItem(
                id: name, name: name, bundleID: name == "Xcode" ? "com.apple.dt.Xcode" : nil,
                version: version, source: source, installPath: path,
                architecture: .universal, diskBytes: UInt64(mb) * 1_000_000, isProtected: source == .system
            )
        }
    }
}
