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

    /// Moves a batch of associated artifacts safely into macOS Trash off the main actor,
    /// returning exact freed bytes and per-item failures.
    public static func moveArtifactsToTrash(
        _ artifacts: [AssociatedArtifact],
        validatedBy engine: any OhMyMacEngineProtocol
    ) async -> TrashExecutionReport {
        await Task.detached(priority: .userInitiated) {
            var movedPaths: [String] = []
            var freedBytes: UInt64 = 0
            var failures: [TrashFailure] = []

            for artifact in artifacts {
                guard FileManager.default.fileExists(atPath: artifact.path) else {
                    continue
                }
                do {
                    _ = try moveToTrash(path: artifact.path, validatedBy: engine)
                    movedPaths.append(artifact.path)
                    freedBytes = freedBytes &+ (artifact.sizeBytes ?? 0)
                } catch {
                    failures.append(TrashFailure(path: artifact.path, reason: error.localizedDescription))
                }
            }
            return TrashExecutionReport(
                movedCount: movedPaths.count,
                freedBytes: freedBytes,
                movedPaths: movedPaths,
                failures: failures
            )
        }.value
    }

    /// Opens the current user's macOS Trash in Finder so users can inspect or restore moved items.
    @MainActor
    public static func openTrashInFinder() {
        let trashURL = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".Trash")
        NSWorkspace.shared.open(trashURL)
    }

    /// Opens an external URL strictly restricted to safe schemes (`https`, `macappstore`, `x-apple.systempreferences`).
    /// Blocks `file://`, `smb://`, `javascript:`, and arbitrary custom schemes from untrusted feeds.
    @MainActor
    @discardableResult
    public static func openExternalURL(_ url: URL) -> Bool {
        guard let scheme = url.scheme?.lowercased(),
              scheme == "https" || scheme == "macappstore" || scheme == "x-apple.systempreferences"
        else {
            return false
        }
        return NSWorkspace.shared.open(url)
    }

    /// Captures a fast snapshot of all currently running apps' bundle IDs and bundle paths.
    @MainActor
    public static func runningApplicationSnapshot() -> (bundleIDs: Set<String>, paths: Set<String>) {
        var ids = Set<String>()
        var paths = Set<String>()
        for app in NSWorkspace.shared.runningApplications where !app.isTerminated {
            if let bid = app.bundleIdentifier?.lowercased() {
                ids.insert(bid)
            }
            if let url = app.bundleURL {
                paths.insert(url.standardizedFileURL.path)
            }
        }
        return (ids, paths)
    }

    /// Checks whether a specific application is currently running.
    @MainActor
    public static func isApplicationRunning(bundleID: String?, installPath: String) -> Bool {
        let snapshot = runningApplicationSnapshot()
        if let bid = bundleID?.lowercased(), snapshot.bundleIDs.contains(bid) {
            return true
        }
        return snapshot.paths.contains(URL(fileURLWithPath: installPath).standardizedFileURL.path)
    }

    /// Requests graceful termination of a running application and waits up to ~8 seconds for exit.
    @MainActor
    public static func terminateApplication(bundleID: String?, installPath: String) async -> Bool {
        let normalizedPath = URL(fileURLWithPath: installPath).standardizedFileURL.path
        let matches = NSWorkspace.shared.runningApplications.filter { app in
            if app.isTerminated { return false }
            if let bid = bundleID, app.bundleIdentifier?.caseInsensitiveCompare(bid) == .orderedSame {
                return true
            }
            return app.bundleURL?.standardizedFileURL.path == normalizedPath
        }
        guard !matches.isEmpty else { return true }

        for app in matches {
            app.terminate()
        }

        for _ in 0..<80 {
            if matches.allSatisfy(\.isTerminated) {
                return true
            }
            try? await Task.sleep(for: .milliseconds(100))
        }
        return matches.allSatisfy(\.isTerminated)
    }

    /// Returns whether `mas` CLI is installed locally for App Store CLI upgrades.
    public static func isMasCLIInstalled() -> Bool {
        FileManager.default.isExecutableFile(atPath: "/opt/homebrew/bin/mas")
            || FileManager.default.isExecutableFile(atPath: "/usr/local/bin/mas")
    }

    /// Returns true if any Homebrew process is currently running on the system,
    /// so cache cleaners never move `~/Library/Caches/Homebrew` out from under active downloads.
    public static func isHomebrewProcessRunning() -> Bool {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/pgrep")
        proc.arguments = ["-f", "Homebrew/brew\\.rb"]
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = FileHandle.nullDevice
        do {
            try proc.run()
            proc.waitUntilExit()
            return proc.terminationStatus == 0
        } catch {
            return false
        }
    }

    /// Async off-MainActor check for active Homebrew processes so UI never stalls.
    public static func isHomebrewProcessRunningAsync() async -> Bool {
        await Task.detached(priority: .utility) {
            isHomebrewProcessRunning()
        }.value
    }

    /// Result of validating the current user's macOS administrator password via `/usr/bin/sudo -S -k -v`.
    public enum AdminPasswordValidationResult: Equatable, Sendable {
        case valid
        case incorrectPassword
        case notAdminAccount
        case failed(String)
    }

    /// Verifies a macOS administrator password off the main actor using `/usr/bin/sudo -S -k -v`
    /// over an in-memory stdin pipe (never written to disk, argv, or environment variables).
    public static func validateAdminPassword(_ password: String) async -> AdminPasswordValidationResult {
        guard !password.isEmpty else { return .incorrectPassword }
        return await Task.detached(priority: .userInitiated) {
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/usr/bin/sudo")
            proc.arguments = ["-S", "-k", "-v"]
            var env = ProcessInfo.processInfo.environment
            env["LC_ALL"] = "C"
            proc.environment = env

            let stdinPipe = Pipe()
            let stderrPipe = Pipe()
            proc.standardInput = stdinPipe
            proc.standardOutput = FileHandle.nullDevice
            proc.standardError = stderrPipe

            do {
                try proc.run()
            } catch {
                return .failed("无法启动管理员校验进程：\(error.localizedDescription)")
            }

            var payload = Array((password + "\n").utf8)
            stdinPipe.fileHandleForWriting.write(Data(payload))
            for idx in payload.indices { payload[idx] = 0 }
            try? stdinPipe.fileHandleForWriting.close()

            let stderrData = stderrPipe.fileHandleForReading.readDataToEndOfFile()
            proc.waitUntilExit()

            // Clear any cached sudo timestamp ticket immediately after validation (never leave ticket on disk).
            if proc.terminationStatus == 0 {
                let clearProc = Process()
                clearProc.executableURL = URL(fileURLWithPath: "/usr/bin/sudo")
                clearProc.arguments = ["-k"]
                clearProc.standardOutput = FileHandle.nullDevice
                clearProc.standardError = FileHandle.nullDevice
                try? clearProc.run()
                clearProc.waitUntilExit()
                return .valid
            }
            let stderrText = String(data: stderrData, encoding: .utf8)?.lowercased() ?? ""
            if stderrText.contains("not in the sudoers") || stderrText.contains("may not run sudo") {
                return .notAdminAccount
            }
            if stderrText.contains("incorrect password") || stderrText.contains("sorry, try again") || stderrText.contains("password") {
                return .incorrectPassword
            }
            return .failed("管理员权限校验失败（退出码 \(proc.terminationStatus)）")
        }.value
    }

    /// Strictly validates a Homebrew Formula/Cask token (`pkg` or `user/repo/pkg`),
    /// rejecting leading `/`/`.`/`-`, `..`, and local `.rb` file paths.
    public static func isValidBrewToken(_ token: String) -> Bool {
        guard !token.isEmpty,
              !token.hasPrefix("-"),
              !token.hasPrefix("/"),
              !token.hasPrefix("."),
              !token.contains(".."),
              !token.lowercased().hasSuffix(".rb")
        else { return false }
        let segments = token.split(separator: "/", omittingEmptySubsequences: false)
        guard segments.count == 1 || segments.count == 3 else { return false }
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789@._+-")
        let alnum = CharacterSet.alphanumerics
        return segments.allSatisfy { seg in
            guard let first = seg.unicodeScalars.first, alnum.contains(first) else { return false }
            return seg.unicodeScalars.allSatisfy { allowed.contains($0) }
        }
    }

    /// Formats a previewable, POSIX-safe Homebrew shell command string without executing anything.
    public static func formatBrewCommandPreview(
        token: String,
        isCask: Bool,
        isAdoptCask: Bool = false,
        forceOverwrite: Bool = true,
        appdir: String? = nil
    ) -> String {
        let brewPath = FileManager.default.isExecutableFile(atPath: "/opt/homebrew/bin/brew")
            ? "/opt/homebrew/bin/brew"
            : "/usr/local/bin/brew"
        var parts = [brewPath]
        if isAdoptCask {
            parts.append(contentsOf: ["install", "--cask", forceOverwrite ? "--force" : "--adopt"])
            if let appdir, !appdir.isEmpty, appdir != "/Applications" {
                parts.append("--appdir=\(appdir)")
            }
        } else {
            parts.append("upgrade")
            if isCask { parts.append("--cask") }
        }
        parts.append(token)
        return parts.map(posixSingleQuote).joined(separator: " ")
    }

    private static func posixSingleQuote(_ s: String) -> String {
        if !s.isEmpty && s.unicodeScalars.allSatisfy({ CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789@._+-/:=").contains($0) }) {
            return s
        }
        return "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    /// Opens an interactive Terminal window running `brew upgrade [--cask] <token>` or
    /// `brew install --cask --force|--adopt [--appdir=...] <token>` via an isolated `0700` `.command`
    /// launcher using strict POSIX single-quoting (zero shell interpolation / command injection).
    @MainActor
    @discardableResult
    public static func openBrewUpgradeInTerminal(
        token: String,
        isCask: Bool,
        isAdoptCask: Bool = false,
        forceOverwrite: Bool = true,
        appdir: String? = nil
    ) -> Bool {
        guard isValidBrewToken(token) else { return false }
        if let appdir, !appdir.isEmpty {
            let norm = URL(fileURLWithPath: appdir).standardizedFileURL.path
            let homeApps = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Applications").path
            guard norm == "/Applications" || norm.hasPrefix("/Applications/") || norm == homeApps || norm.hasPrefix(homeApps + "/") else {
                return false
            }
        }

        let brewPath = FileManager.default.isExecutableFile(atPath: "/opt/homebrew/bin/brew")
            ? "/opt/homebrew/bin/brew"
            : "/usr/local/bin/brew"

        var argv: [String] = []
        if isAdoptCask {
            argv.append(contentsOf: ["install", "--cask", forceOverwrite ? "--force" : "--adopt"])
            if let appdir, !appdir.isEmpty, appdir != "/Applications" {
                argv.append("--appdir=\(appdir)")
            }
        } else {
            argv.append("upgrade")
            if isCask { argv.append("--cask") }
        }
        argv.append(token)

        let quotedDisplay = ([brewPath] + argv).map(posixSingleQuote).joined(separator: " ")
        let safeDisplayLiteral = posixSingleQuote("$ " + quotedDisplay)
        let quotedArgs = argv.map(posixSingleQuote).joined(separator: " ")
        let quotedBrew = posixSingleQuote(brewPath)

        // Create private 0700 per-operation directory with full 128-bit UUID and O_CREAT|O_EXCL file creation.
        let opDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("omm-term-\(UUID().uuidString)", isDirectory: true)
        let safeFileToken = token.replacingOccurrences(of: "/", with: "_")
        let scriptURL = opDir.appendingPathComponent("ohmymac-upgrade-\(safeFileToken).command")

        let script = """
        #!/bin/sh
        clear
        printf '%s\\n' '=== OhMyMac · Homebrew 终端升级 ==='
        printf '%s\\n\\n' \(safeDisplayLiteral)
        \(quotedBrew) \(quotedArgs)
        STATUS=$?
        printf '\\n'
        if [ $STATUS -eq 0 ]; then
          printf '%s\\n' '✅ 操作完成！请返回 OhMyMac 点击「重新检查更新」。'
        else
          printf '❌ 操作结束（退出码 %s），请查看上方日志。\\n' "$STATUS"
        fi
        rm -f "$0"
        rmdir "$(dirname "$0")" 2>/dev/null || true
        """

        do {
            try FileManager.default.createDirectory(
                at: opDir,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
            let fd = Darwin.open(scriptURL.path, O_CREAT | O_EXCL | O_WRONLY, 0o700)
            guard fd >= 0 else { return false }
            defer { Darwin.close(fd) }
            let bytes = Array(script.utf8)
            let written = bytes.withUnsafeBytes { buf in
                Darwin.write(fd, buf.baseAddress, buf.count)
            }
            guard written == bytes.count else { return false }
            return NSWorkspace.shared.open(scriptURL)
        } catch {
            return false
        }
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
    /// Terminates the current process ONLY if launching the new instance succeeds.
    @MainActor
    public static func relaunchCurrentApp() {
        let bundleURL = currentAppBundleURL
        guard bundleURL.pathExtension == "app" else { return }

        let config = NSWorkspace.OpenConfiguration()
        config.createsNewApplicationInstance = true
        NSWorkspace.shared.openApplication(at: bundleURL, configuration: config) { _, error in
            guard error == nil else { return }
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
