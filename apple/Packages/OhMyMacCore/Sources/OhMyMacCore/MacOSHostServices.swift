import AppKit
import Darwin
import Foundation
import UniformTypeIdentifiers

/// Detailed Full Disk Access status & context used by the onboarding tutorial.
public struct FullDiskAccessStatus: Equatable, Sendable {
    public let isGranted: Bool
    public let checkedProbePath: String
    public let appBundleURL: URL
    public let isInApplicationsFolder: Bool

    public init(
        isGranted: Bool,
        checkedProbePath: String,
        appBundleURL: URL,
        isInApplicationsFolder: Bool
    ) {
        self.isGranted = isGranted
        self.checkedProbePath = checkedProbePath
        self.appBundleURL = appBundleURL
        self.isInApplicationsFolder = isInApplicationsFolder
    }

    public var appDisplayName: String {
        let raw = appBundleURL.deletingPathExtension().lastPathComponent
        return raw.isEmpty ? "OhMyMac" : raw
    }

    public var appPath: String {
        appBundleURL.path
    }
}

/// Native macOS service helpers that intentionally stay on the Swift/AppKit side.
public enum MacOSHostServices {
    /// Reveals a path in Finder.
    @MainActor
    public static func revealInFinder(path: String) {
        let url = URL(fileURLWithPath: path)
        NSWorkspace.shared.activateFileViewerSelecting([url])
    }

    /// URL of the currently running `.app` bundle (works in `/Applications` and Xcode DerivedData).
    public static var currentAppBundleURL: URL {
        Bundle.main.bundleURL
    }

    /// Reveals the running OhMyMac.app bundle directly in Finder.
    @MainActor
    public static func revealCurrentAppInFinder() {
        NSWorkspace.shared.activateFileViewerSelecting([currentAppBundleURL])
    }

    /// Copies the exact path of the running OhMyMac.app bundle to the system pasteboard
    /// so users can press `⌘⇧G` -> `⌘V` inside the System Settings file picker.
    @MainActor
    public static func copyCurrentAppPathToClipboard() {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(currentAppBundleURL.path, forType: .string)
    }

    /// Moves a validated item to macOS Trash (reversible, never silent `rm -rf`).
    public static func moveToTrash(
        path: String,
        validatedBy engine: any OhMyMacEngineProtocol
    ) throws -> URL {
        _ = try engine.validateRemovablePath(path)
        let sourceURL = URL(fileURLWithPath: path)
        var trashedURL: NSURL?
        try FileManager.default.trashItem(at: sourceURL, resultingItemURL: &trashedURL)
        return (trashedURL as URL?) ?? sourceURL
    }

    /// Accurate macOS TCC Full Disk Access check using real read-only `open()` / directory reads
    /// instead of `isReadableFile` (which only checks POSIX bits and can false-positive under TCC).
    public static func fullDiskAccessStatus() -> FullDiskAccessStatus {
        let bundleURL = currentAppBundleURL
        let path = bundleURL.path
        let inApplications = path.hasPrefix("/Applications/")
            || path.hasPrefix(FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Applications/").path)

        // 1. Primary probe: system TCC database (present on all macOS versions, always EPERM without FDA).
        let systemTCC = "/Library/Application Support/com.apple.TCC/TCC.db"
        if FileManager.default.fileExists(atPath: systemTCC) {
            let granted = canReadFileUnderTCC(path: systemTCC)
            return FullDiskAccessStatus(
                isGranted: granted,
                checkedProbePath: systemTCC,
                appBundleURL: bundleURL,
                isInApplicationsFolder: inApplications
            )
        }

        // 2. Fallback probes: user TCC-protected Library directories.
        let home = FileManager.default.homeDirectoryForCurrentUser
        let fallbackDirs = [
            home.appendingPathComponent("Library/Safari").path,
            home.appendingPathComponent("Library/Mail").path,
        ]
        for dir in fallbackDirs where FileManager.default.fileExists(atPath: dir) {
            let granted = canReadDirectoryUnderTCC(path: dir)
            return FullDiskAccessStatus(
                isGranted: granted,
                checkedProbePath: dir,
                appBundleURL: bundleURL,
                isInApplicationsFolder: inApplications
            )
        }

        return FullDiskAccessStatus(
            isGranted: false,
            checkedProbePath: systemTCC,
            appBundleURL: bundleURL,
            isInApplicationsFolder: inApplications
        )
    }

    /// Convenience Boolean check for Full Disk Access.
    public static func hasFullDiskAccess() -> Bool {
        fullDiskAccessStatus().isGranted
    }

    /// Starting in macOS 27.3, Apple removed deep-link auto-drilldown into the Full Disk Access sub-pane
    /// (`Privacy_AllFiles` now lands on top-level Privacy & Security and requires a user click on Full Disk Access).
    public static var requiresManualFullDiskAccessDrillDown: Bool {
        ProcessInfo.processInfo.isOperatingSystemAtLeast(
            OperatingSystemVersion(majorVersion: 27, minorVersion: 3, patchVersion: 0)
        )
    }

    /// Opens macOS System Settings at Privacy & Security (and drills into Full Disk Access on macOS < 27.3).
    @MainActor
    public static func openFullDiskAccessSettings() {
        // Trigger a harmless read-only probe first so macOS has an opportunity to register the app in TCC.
        _ = fullDiskAccessStatus()

        let modernURL = URL(string: "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?Privacy_AllFiles")
        let legacyURL = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles")

        if let modernURL, NSWorkspace.shared.open(modernURL) {
            // On macOS < 27.3, reinforce the anchor once after extension load;
            // on macOS 27.3+, skip the delayed reopen so we never bounce the user back after they click Full Disk Access.
            if !requiresManualFullDiskAccessDrillDown {
                Task { @MainActor in
                    try? await Task.sleep(for: .milliseconds(450))
                    NSWorkspace.shared.open(modernURL)
                }
            }
            return
        }
        if let legacyURL {
            NSWorkspace.shared.open(legacyURL)
        }
    }

    /// Cleanly relaunches the running `.app` bundle after the user toggles Full Disk Access on.
    @MainActor
    public static func relaunchCurrentApp() {
        let bundleURL = currentAppBundleURL
        guard bundleURL.pathExtension == "app" else { return }

        let config = NSWorkspace.OpenConfiguration()
        config.createsNewApplicationInstance = true
        NSWorkspace.shared.openApplication(at: bundleURL, configuration: config) { _, _ in
            Task { @MainActor in
                NSApp.terminate(nil)
            }
        }
    }

    /// Snapshot of macOS System Settings' live window geometry in AppKit screen coordinates.
    public struct SystemSettingsWindowInfo: Equatable, Sendable {
        public let frame: CGRect
        public let isFrontmost: Bool

        public init(frame: CGRect, isFrontmost: Bool) {
            self.frame = frame
            self.isFrontmost = isFrontmost
        }
    }

    /// Reads the live on-screen AppKit frame of macOS System Settings (`com.apple.systempreferences`)
    /// using `CGWindowListCopyWindowInfo` (works with zero Accessibility / Screen Recording permission).
    @MainActor
    public static func systemSettingsWindowInfo() -> SystemSettingsWindowInfo? {
        let bundleID = "com.apple.systempreferences"
        guard let app = NSRunningApplication.runningApplications(withBundleIdentifier: bundleID).first,
              !app.isTerminated,
              !app.isHidden
        else {
            return nil
        }

        let targetPID = app.processIdentifier
        let options: CGWindowListOption = [.optionOnScreenOnly, .excludeDesktopElements]
        guard let rawList = CGWindowListCopyWindowInfo(options, kCGNullWindowID) as? [[String: Any]] else {
            return nil
        }

        let mainScreenHeight = CGDisplayBounds(CGMainDisplayID()).height
        var bestFrame: CGRect?
        var bestArea: CGFloat = 0

        for entry in rawList {
            guard let pid = entry[kCGWindowOwnerPID as String] as? Int32, pid == targetPID,
                  let layer = entry[kCGWindowLayer as String] as? Int, layer == 0,
                  let boundsDict = entry[kCGWindowBounds as String] as? NSDictionary,
                  let cgRect = CGRect(dictionaryRepresentation: boundsDict),
                  cgRect.width >= 380, cgRect.height >= 260
            else {
                continue
            }

            let area = cgRect.width * cgRect.height
            if area > bestArea {
                bestArea = area
                // Convert CoreGraphics top-left origin to AppKit bottom-left origin.
                let appKitY = mainScreenHeight - cgRect.origin.y - cgRect.height
                bestFrame = CGRect(x: cgRect.origin.x, y: appKitY, width: cgRect.width, height: cgRect.height)
            }
        }

        guard let frame = bestFrame else { return nil }
        let frontBundle = NSWorkspace.shared.frontmostApplication?.bundleIdentifier
        let isFrontmost = (frontBundle == bundleID || frontBundle == Bundle.main.bundleIdentifier)
        return SystemSettingsWindowInfo(frame: frame, isFrontmost: isFrontmost)
    }

    public enum DockEdge: Equatable, Sendable {
        case trailingOfTarget
        case leadingOfTarget
    }

    public struct CoachDockPlacement: Equatable, Sendable {
        public let frame: CGRect
        public let edge: DockEdge

        public init(frame: CGRect, edge: DockEdge) {
            self.frame = frame
            self.edge = edge
        }
    }

    /// Computes a clamped screen frame docking the floating coach card beside `targetFrame`
    /// (prefers trailing/right edge of System Settings; flips to leading/left edge if needed).
    public static func computeCoachDockPlacement(
        targetFrame: CGRect,
        panelSize: CGSize,
        visibleScreenFrame: CGRect,
        gap: CGFloat = 14
    ) -> CoachDockPlacement {
        let margin: CGFloat = 12
        let rightX = targetFrame.maxX + gap
        let leftX = targetFrame.minX - gap - panelSize.width

        let fitsRight = rightX + panelSize.width <= visibleScreenFrame.maxX - margin
        let fitsLeft = leftX >= visibleScreenFrame.minX + margin

        let chosenX: CGFloat
        let edge: DockEdge
        if fitsRight {
            chosenX = rightX
            edge = .trailingOfTarget
        } else if fitsLeft {
            chosenX = leftX
            edge = .leadingOfTarget
        } else {
            // Clamp inside screen bounds, favoring whichever side has more room.
            let spaceRight = visibleScreenFrame.maxX - targetFrame.maxX
            let spaceLeft = targetFrame.minX - visibleScreenFrame.minX
            if spaceRight >= spaceLeft {
                chosenX = max(visibleScreenFrame.minX + margin, visibleScreenFrame.maxX - panelSize.width - margin)
                edge = .trailingOfTarget
            } else {
                chosenX = min(visibleScreenFrame.maxX - panelSize.width - margin, visibleScreenFrame.minX + margin)
                edge = .leadingOfTarget
            }
        }

        // Align top of coach card near top of System Settings window, clamped vertically inside visible frame.
        let idealY = targetFrame.maxY - panelSize.height - 8
        let minY = visibleScreenFrame.minY + margin
        let maxY = max(minY, visibleScreenFrame.maxY - panelSize.height - margin)
        let clampedY = min(max(idealY, minY), maxY)

        return CoachDockPlacement(
            frame: CGRect(x: chosenX, y: clampedY, width: panelSize.width, height: panelSize.height),
            edge: edge
        )
    }

    private static func canReadFileUnderTCC(path: String) -> Bool {
        let fd = Darwin.open(path, O_RDONLY)
        if fd >= 0 {
            Darwin.close(fd)
            return true
        }
        return false
    }

    private static func canReadDirectoryUnderTCC(path: String) -> Bool {
        (try? FileManager.default.contentsOfDirectory(atPath: path)) != nil
    }
}

/// Caches `NSWorkspace` icons on demand so Rust never transfers image bytes across FFI.
@MainActor
public final class AppIconCache {
    public static let shared = AppIconCache()
    private let cache = NSCache<NSString, NSImage>()

    private init() {
        cache.countLimit = 400
    }

    public func icon(forPath path: String) -> NSImage {
        let key = path as NSString
        if let existing = cache.object(forKey: key) {
            return existing
        }
        if path.lowercased().hasSuffix(".app"), !FileManager.default.fileExists(atPath: path) {
            // Do not cache the fallback. The bundle may become available on the next refresh.
            return NSWorkspace.shared.icon(for: .applicationBundle)
        }
        let icon = NSWorkspace.shared.icon(forFile: path)
        cache.setObject(icon, forKey: key)
        return icon
    }
}
