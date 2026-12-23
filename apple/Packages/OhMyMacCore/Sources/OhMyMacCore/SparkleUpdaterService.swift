import CryptoKit
import Foundation
import Synchronization

/// Hardened Route B updater: downloads a Sparkle Appcast enclosure (blocking HTTPS->HTTP redirects
/// and filename traversal), enforces Ed25519 + macOS Developer Team ID / Bundle ID verification
/// (fail-closed on unsigned apps or missing signatures when `SUPublicEDKey` is declared), extracts
/// `.zip`/`.dmg`/`.tar.*` (using private `0700` mount points & concurrent pipe draining), and performs
/// atomic same-volume `.app` replacement with automatic rollback and Trash-first backup.
public final class SparkleUpdaterService: Sendable {
    private static let maxDownloadBytes: Int64 = 4 * 1024 * 1024 * 1024 // 4 GB safety cap

    private let sessionConfiguration: URLSessionConfiguration
    private let activeDownloadTasks = Mutex<[String: URLSessionDownloadTask]>([:])
    private let activeProcesses = Mutex<[String: Process]>([:])
    private let cancelledOperations = Mutex<Set<String>>([])

    public init(sessionConfiguration: URLSessionConfiguration? = nil) {
        if let sessionConfiguration {
            self.sessionConfiguration = (sessionConfiguration.copy() as? URLSessionConfiguration) ?? sessionConfiguration
        } else {
            let cfg = URLSessionConfiguration.ephemeral
            cfg.timeoutIntervalForRequest = 30
            cfg.timeoutIntervalForResource = 1800
            cfg.waitsForConnectivity = false
            self.sessionConfiguration = cfg
        }
    }

    public func cancel(operationID: String) {
        cancelledOperations.withLock { _ = $0.insert(operationID) }
        let task = activeDownloadTasks.withLock { $0.removeValue(forKey: operationID) }
        task?.cancel()
        let proc = activeProcesses.withLock { $0.removeValue(forKey: operationID) }
        if let proc, proc.isRunning {
            proc.terminate()
        }
    }

    private func isCancelled(_ operationID: String) -> Bool {
        cancelledOperations.withLock { $0.contains(operationID) }
    }

    private func clearOperationTracking(_ operationID: String) {
        activeDownloadTasks.withLock { _ = $0.removeValue(forKey: operationID) }
        activeProcesses.withLock { _ = $0.removeValue(forKey: operationID) }
        cancelledOperations.withLock { _ = $0.remove(operationID) }
    }

    /// Executes a complete Route B Sparkle direct update for an installed `.app` bundle.
    public func updateApp(
        operationID: String,
        item: SoftwareItem,
        latestVersion: String,
        downloadURL: URL,
        edSignature: String?,
        expectedLength: UInt64?,
        minimumSystemVersion: String?,
        engine: any OhMyMacEngineProtocol,
        onLog: @escaping @Sendable (OperationLogEvent) -> Void,
        onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)? = nil
    ) async -> Bool {
        defer { clearOperationTracking(operationID) }

        func emit(_ stream: String, _ line: String, progress: Double? = nil, finished: Bool = false, succeeded: Bool? = nil) {
            onLog(
                OperationLogEvent(
                    operationID: operationID,
                    stream: stream,
                    line: line,
                    progress: progress,
                    isFinished: finished,
                    succeeded: succeeded
                )
            )
        }

        func fail(_ reason: String) -> Bool {
            emit("stderr", "Error: \(reason)")
            emit("status", "Sparkle 更新失败：\(reason)", progress: 0.0, finished: true, succeeded: false)
            return false
        }

        // 1. Pre-flight safety & eligibility checks
        emit("status", "$ sparkle-update \(item.name) \(item.version ?? "?") → \(latestVersion)", progress: 0.04)

        guard !item.isProtected else {
            return fail("受系统保护的应用不允许替换")
        }
        guard item.installPath.hasSuffix(".app") else {
            return fail("目标路径不是有效的 .app 应用包：\(item.installPath)")
        }
        do {
            _ = try engine.validateRemovablePath(item.installPath)
        } catch {
            return fail("安全护栏拒绝修改目标路径：\(error.localizedDescription)")
        }

        let targetURL = URL(fileURLWithPath: item.installPath)
        guard FileManager.default.fileExists(atPath: targetURL.path) else {
            return fail("目标应用不存在：\(targetURL.path)")
        }
        if let vals = try? targetURL.resourceValues(forKeys: [.isSymbolicLinkKey]), vals.isSymbolicLink == true {
            return fail("目标路径是符号链接，拒绝覆盖替换：\(targetURL.path)")
        }

        if downloadURL.pathExtension.lowercased() == "delta" {
            return fail("不支持 Sparkle 增量差分包（.delta），请在应用内更新")
        }

        if let minOS = minimumSystemVersion, !minOS.isEmpty {
            let v = ProcessInfo.processInfo.operatingSystemVersion
            let hostOS = "\(v.majorVersion).\(v.minorVersion).\(v.patchVersion)"
            if VersionComparator.compare(hostOS, minOS) == .orderedAscending {
                return fail("该新版本要求 macOS \(minOS)+，当前系统版本为 \(hostOS)")
            }
        }

        let publicEDKey = item.sparklePublicEDKey ?? Self.readInfoPlistString(at: targetURL, key: "SUPublicEDKey")
        let requireEdSignature = publicEDKey != nil && !(publicEDKey!.isEmpty)
        if requireEdSignature && (edSignature == nil || edSignature!.isEmpty) {
            return fail("当前应用声明了 SUPublicEDKey，但 Appcast 缺少 sparkle:edSignature，已拒绝降级校验")
        }

        let scheme = downloadURL.scheme?.lowercased() ?? ""
        let allowHTTPRedirect = requireEdSignature && edSignature != nil
        if scheme != "https" {
            guard scheme == "http", allowHTTPRedirect else {
                return fail("非 HTTPS 下载链接缺少 Sparkle Ed25519 签名，已拒绝下载")
            }
        }

        // 2. Create fresh owner-only 0700 staging directory with full 128-bit UUID
        let stagingDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("omm-sparkle-\(UUID().uuidString)", isDirectory: true)
        do {
            try FileManager.default.createDirectory(
                at: stagingDir,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
        } catch {
            return fail("无法创建临时暂存目录：\(error.localizedDescription)")
        }
        defer { try? FileManager.default.removeItem(at: stagingDir) }

        // 3. Download archive with live byte/speed telemetry & redirect protection
        emit("stdout", "==> Downloading \(downloadURL.absoluteString)", progress: 0.08)
        let archiveURL: URL
        do {
            archiveURL = try await downloadArchive(
                operationID: operationID,
                appName: item.name,
                from: downloadURL,
                into: stagingDir,
                expectedLength: expectedLength,
                allowHTTPRedirect: allowHTTPRedirect,
                onLog: onLog
            )
        } catch is CancellationError {
            emit("status", "任务已由用户取消", progress: 0.0, finished: true, succeeded: false)
            return false
        } catch {
            if isCancelled(operationID) {
                emit("status", "任务已由用户取消", progress: 0.0, finished: true, succeeded: false)
                return false
            }
            return fail("下载失败：\(error.localizedDescription)")
        }

        if isCancelled(operationID) {
            emit("status", "任务已由用户取消", progress: 0.0, finished: true, succeeded: false)
            return false
        }

        // 4. Fail-closed Ed25519 signature verification whenever SUPublicEDKey is declared
        var edSignatureVerified = false
        if let publicEDKey, !publicEDKey.isEmpty, let edSignature, !edSignature.isEmpty {
            emit("stdout", "==> Verifying Sparkle Ed25519 signature...", progress: 0.62)
            do {
                let valid = try Self.verifyEd25519Signature(
                    fileURL: archiveURL,
                    base64PublicKey: publicEDKey,
                    base64Signature: edSignature
                )
                guard valid else {
                    return fail("Sparkle Ed25519 数字签名校验失败，安装包可能已损坏或被篡改")
                }
                edSignatureVerified = true
                emit("stdout", "✓ Sparkle Ed25519 签名校验通过", progress: 0.65)
            } catch {
                return fail("Sparkle Ed25519 签名校验异常：\(error.localizedDescription)")
            }
        }

        // 5. Extract archive (`.zip`, `.dmg`, `.tar.*`, or direct `.pkg`)
        let extractDir = stagingDir.appendingPathComponent("extracted", isDirectory: true)
        let mountRoot = stagingDir.appendingPathComponent("mnt", isDirectory: true)
        do {
            try FileManager.default.createDirectory(at: extractDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            try FileManager.default.createDirectory(at: mountRoot, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        } catch {
            return fail("无法创建解压目录：\(error.localizedDescription)")
        }

        emit("stdout", "==> Extracting \(archiveURL.lastPathComponent)...", progress: 0.68)
        let extractedPayload: ExtractedPayload
        do {
            extractedPayload = try await extractArchive(
                archiveURL,
                into: extractDir,
                mountRoot: mountRoot,
                operationID: operationID,
                preferredAppFilename: targetURL.lastPathComponent,
                expectedBundleID: item.bundleID,
                skipDMGVerify: edSignatureVerified
            )
        } catch {
            if isCancelled(operationID) {
                emit("status", "任务已由用户取消", progress: 0.0, finished: true, succeeded: false)
                return false
            }
            return fail("解压或挂载安装包失败：\(error.localizedDescription)")
        }

        if isCancelled(operationID) {
            emit("status", "任务已由用户取消", progress: 0.0, finished: true, succeeded: false)
            return false
        }

        let oldCodesign = Self.inspectCodeSignature(at: targetURL)

        switch extractedPayload {
        case .pkgInstaller(let pkgURL):
            // Verify pkg signature AND bind certificate Team ID to the installed app (fail-closed!)
            emit("stdout", "==> Verifying macOS installer package signature (\(pkgURL.lastPathComponent))...", progress: 0.72)
            let pkgSig = Self.inspectPkgSignature(at: pkgURL)
            if !pkgSig.isTrusted {
                return fail("安装包（\(pkgURL.lastPathComponent)）未通过 Apple 信任链签名校验，已拒绝以管理员权限安装")
            }
            if let oldTeam = oldCodesign.teamID, !oldTeam.isEmpty {
                guard pkgSig.teamID == oldTeam || edSignatureVerified else {
                    return fail("安装包（\(pkgURL.lastPathComponent)）开发者 Team ID 与当前应用不一致（期望 \(oldTeam)，实际 \(pkgSig.teamID ?? "未知")），已拦截")
                }
            } else if !edSignatureVerified {
                return fail("当前应用无 Team ID 且缺少 Sparkle Ed25519 签名，拒绝自动以管理员权限运行 .pkg 安装包")
            }
            emit("stdout", "✓ 安装包签名校验通过（\(pkgSig.authoritySummary)）", progress: 0.74)

            if await MacOSHostServices.isApplicationRunning(bundleID: item.bundleID, installPath: item.installPath) {
                emit("stdout", "==> 正在优雅关闭运行中的 \(item.name)…", progress: 0.76)
                let closed = await MacOSHostServices.terminateApplication(bundleID: item.bundleID, installPath: item.installPath)
                if !closed {
                    return fail("\(item.name) 仍在运行且未响应退出请求，请手动关闭后重试")
                }
            }

            do {
                return try await engine.runPkgInstaller(
                    operationID: operationID,
                    pkgPath: pkgURL.path,
                    onLog: onLog,
                    onSudoPrompt: onSudoPrompt
                )
            } catch {
                return fail("运行系统安装包失败：\(error.localizedDescription)")
            }

        case .appBundle(let stagedAppURL):
            // 6. Verify Bundle ID, anti-downgrade, and fail-closed Code Signature / Team ID
            emit("stdout", "==> Verifying application identity and macOS code signature...", progress: 0.78)

            let newBundleID = Self.readInfoPlistString(at: stagedAppURL, key: "CFBundleIdentifier")
            let newShortVersion = Self.readInfoPlistString(at: stagedAppURL, key: "CFBundleShortVersionString")
                ?? Self.readInfoPlistString(at: stagedAppURL, key: "CFBundleVersion")
                ?? latestVersion

            if let expectedBid = item.bundleID, !expectedBid.isEmpty {
                guard let actualBid = newBundleID,
                      actualBid.caseInsensitiveCompare(expectedBid) == .orderedSame
                else {
                    return fail("安装包 Bundle ID 不匹配（期望 \(expectedBid)，实际 \(newBundleID ?? "未知")），已拒绝替换")
                }
            }

            if let installedVer = item.version, !installedVer.isEmpty,
               VersionComparator.compare(newShortVersion, installedVer) == .orderedAscending {
                return fail("安装包版本（\(newShortVersion)）低于当前已安装版本（\(installedVer)），已阻止降级")
            }

            let newCodesign = Self.inspectCodeSignature(at: stagedAppURL)
            if oldCodesign.isSigned {
                let verify = Self.runProcess("/usr/bin/codesign", arguments: ["--verify", "--strict", stagedAppURL.path])
                if verify.exitCode != 0 {
                    return fail("新版应用 macOS 代码签名验证失败：\(verify.stderr.trimmingCharacters(in: .whitespacesAndNewlines))")
                }

                if let oldTeam = oldCodesign.teamID, !oldTeam.isEmpty {
                    guard newCodesign.teamID == oldTeam else {
                        return fail("新版应用开发者 Team ID 不一致（期望 \(oldTeam)，实际 \(newCodesign.teamID ?? "无")），已拦截替换")
                    }
                    emit("stdout", "✓ macOS 开发者代码签名校验通过（Team ID: \(oldTeam)）", progress: 0.84)
                } else if !edSignatureVerified {
                    return fail("应用缺少可验证的开发者 Team ID 且未提供 Ed25519 签名，已拦截替换")
                }
            } else if !edSignatureVerified {
                // Fail closed on unsigned apps without Ed25519 cryptographic proof
                return fail("当前应用无 macOS 代码签名且缺少 Sparkle Ed25519 签名，已拒绝自动替换")
            }

            // Strip com.apple.quarantine ONLY after cryptographic verification succeeds
            _ = Self.runProcess("/usr/bin/xattr", arguments: ["-dr", "com.apple.quarantine", stagedAppURL.path])

            // 7. Re-validate SafetyGuard (close TOCTOU gap), check writability & quit running app
            do {
                _ = try engine.validateRemovablePath(targetURL.path)
            } catch {
                return fail("替换前安全复核失败：\(error.localizedDescription)")
            }
            let parentDir = targetURL.deletingLastPathComponent()
            guard FileManager.default.isWritableFile(atPath: parentDir.path),
                  FileManager.default.isWritableFile(atPath: targetURL.path)
            else {
                return fail("当前用户对 \(targetURL.path) 无写入权限，请前往官网下载后手动覆盖安装")
            }

            if await MacOSHostServices.isApplicationRunning(bundleID: item.bundleID, installPath: item.installPath) {
                emit("stdout", "==> 正在优雅关闭运行中的 \(item.name)…", progress: 0.88)
                let closed = await MacOSHostServices.terminateApplication(bundleID: item.bundleID, installPath: item.installPath)
                if !closed {
                    return fail("\(item.name) 仍在运行且未响应退出请求，请手动关闭后重试")
                }
            }

            if isCancelled(operationID) {
                emit("status", "任务已由用户取消", progress: 0.0, finished: true, succeeded: false)
                return false
            }

            // 8. Atomic same-volume swap with rollback & Trash-first backup
            emit("stdout", "==> Installing \(targetURL.lastPathComponent) v\(newShortVersion)...", progress: 0.92)
            let trashNote: String
            do {
                let trashed = try Self.atomicReplaceAppBundle(
                    stagedNewApp: stagedAppURL,
                    targetApp: targetURL
                )
                trashNote = trashed ? "旧版本已移入废纸篓" : "旧版本备份已保留于原目录旁"
            } catch {
                return fail("替换应用本体失败（已自动回滚旧版本）：\(error.localizedDescription)")
            }

            _ = Self.runProcess(
                "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister",
                arguments: ["-f", targetURL.path]
            )

            emit(
                "stdout",
                "🍺  \(item.name) 已更新至 v\(newShortVersion)（\(trashNote)，用户配置已保留）",
                progress: 0.98
            )
            emit(
                "status",
                "Sparkle 直装更新完成（v\(newShortVersion)）",
                progress: 1.0,
                finished: true,
                succeeded: true
            )
            return true
        }
    }

    // MARK: - Ed25519 Signature Verification

    public static func verifyEd25519Signature(
        fileURL: URL,
        base64PublicKey: String,
        base64Signature: String
    ) throws -> Bool {
        guard let pubKeyData = Data(base64Encoded: base64PublicKey.trimmingCharacters(in: .whitespacesAndNewlines)),
              let sigData = Data(base64Encoded: base64Signature.trimmingCharacters(in: .whitespacesAndNewlines))
        else {
            return false
        }
        let publicKey = try Curve25519.Signing.PublicKey(rawRepresentation: pubKeyData)
        let archiveData = try Data(contentsOf: fileURL, options: .mappedIfSafe)
        return publicKey.isValidSignature(sigData, for: archiveData)
    }

    // MARK: - Atomic Same-Volume Replacement with Rollback

    /// Stages `stagedNewApp` onto the same volume as `targetApp`, atomically swaps it into place,
    /// rolls back on any move failure, and moves the previous bundle into macOS Trash.
    /// Never silently permanently deletes user backups on real application volumes.
    @discardableResult
    public static func atomicReplaceAppBundle(
        stagedNewApp: URL,
        targetApp: URL
    ) throws -> Bool {
        let fm = FileManager.default
        if let vals = try? targetApp.resourceValues(forKeys: [.isSymbolicLinkKey]), vals.isSymbolicLink == true {
            throw NSError(
                domain: "OhMyMac.SparkleUpdater",
                code: -10,
                userInfo: [NSLocalizedDescriptionKey: "目标应用为符号链接，已阻止替换"]
            )
        }

        let parentDir = targetApp.deletingLastPathComponent()
        let token = UUID().uuidString
        let siblingNew = parentDir.appendingPathComponent(".omm-new-\(token)-\(targetApp.lastPathComponent)")
        let siblingBackup = parentDir.appendingPathComponent(".omm-backup-\(token)-\(targetApp.lastPathComponent)")

        defer {
            if fm.fileExists(atPath: siblingNew.path) {
                try? fm.removeItem(at: siblingNew)
            }
        }

        let copyResult = runProcess("/usr/bin/ditto", arguments: [stagedNewApp.path, siblingNew.path])
        guard copyResult.exitCode == 0 else {
            throw NSError(
                domain: "OhMyMac.SparkleUpdater",
                code: Int(copyResult.exitCode),
                userInfo: [NSLocalizedDescriptionKey: "复制到目标卷失败：\(copyResult.stderr.trimmingCharacters(in: .whitespacesAndNewlines))"]
            )
        }

        try fm.moveItem(at: targetApp, to: siblingBackup)
        do {
            try fm.moveItem(at: siblingNew, to: targetApp)
        } catch {
            try? fm.moveItem(at: siblingBackup, to: targetApp)
            throw error
        }

        try? fm.setAttributes([.modificationDate: Date()], ofItemAtPath: targetApp.path)

        var trashedURL: NSURL?
        do {
            try fm.trashItem(at: siblingBackup, resultingItemURL: &trashedURL)
            return true
        } catch {
            // Only remove temporary test fixtures under temp dir; on real volumes keep backup intact per ADR-005!
            let tmpPath = fm.temporaryDirectory.standardizedFileURL.path
            if siblingBackup.standardizedFileURL.path.hasPrefix(tmpPath) {
                try? fm.removeItem(at: siblingBackup)
            }
            return false
        }
    }

    // MARK: - Download Delegate with Real-Time Telemetry & Redirect Protection

    private func downloadArchive(
        operationID: String,
        appName: String,
        from url: URL,
        into stagingDir: URL,
        expectedLength: UInt64?,
        allowHTTPRedirect: Bool,
        onLog: @escaping @Sendable (OperationLogEvent) -> Void
    ) async throws -> URL {
        if isCancelled(operationID) { throw CancellationError() }

        let delegate = SparkleDownloadDelegate(
            operationID: operationID,
            appName: appName,
            stagingDir: stagingDir,
            fallbackFilename: url.lastPathComponent.isEmpty ? "update.zip" : url.lastPathComponent,
            expectedLength: expectedLength,
            maxBytes: Self.maxDownloadBytes,
            allowHTTPRedirect: allowHTTPRedirect,
            onLog: onLog
        )
        let cfgCopy = (sessionConfiguration.copy() as? URLSessionConfiguration) ?? sessionConfiguration
        let session = URLSession(configuration: cfgCopy, delegate: delegate, delegateQueue: nil)

        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                if isCancelled(operationID) {
                    session.invalidateAndCancel()
                    continuation.resume(throwing: CancellationError())
                    return
                }
                delegate.setContinuation(continuation)
                let task = session.downloadTask(with: url)
                activeDownloadTasks.withLock { $0[operationID] = task }
                task.resume()
            }
        } onCancel: { [weak self] in
            self?.cancel(operationID: operationID)
            session.invalidateAndCancel()
        }
    }

    // MARK: - Archive Extraction (`.zip`, `.dmg`, `.tar.*`, `.pkg`)

    private enum ExtractedPayload {
        case appBundle(URL)
        case pkgInstaller(URL)
    }

    private func extractArchive(
        _ archiveURL: URL,
        into extractDir: URL,
        mountRoot: URL,
        operationID: String,
        preferredAppFilename: String,
        expectedBundleID: String?,
        skipDMGVerify: Bool
    ) async throws -> ExtractedPayload {
        try await Task.detached(priority: .userInitiated) { [weak self] in
            let ext = archiveURL.pathExtension.lowercased()
            let lowerName = archiveURL.lastPathComponent.lowercased()

            if ext == "pkg" || ext == "mpkg" {
                return .pkgInstaller(archiveURL)
            }

            if ext == "dmg" {
                return try self?.extractDMG(
                    archiveURL,
                    into: extractDir,
                    mountRoot: mountRoot,
                    operationID: operationID,
                    preferredAppFilename: preferredAppFilename,
                    expectedBundleID: expectedBundleID,
                    skipVerify: skipDMGVerify
                ) ?? { throw CancellationError() }()
            }

            let run: (String, [String]) -> ProcessResult = { exe, args in
                self?.runTrackedProcess(operationID: operationID, executable: exe, arguments: args)
                    ?? Self.runProcess(exe, arguments: args)
            }

            if ext == "zip" {
                let res = run("/usr/bin/ditto", ["-x", "-k", archiveURL.path, extractDir.path])
                guard res.exitCode == 0 else {
                    throw NSError(
                        domain: "OhMyMac.SparkleUpdater",
                        code: Int(res.exitCode),
                        userInfo: [NSLocalizedDescriptionKey: "ditto 解压失败：\(res.stderr)"]
                    )
                }
            } else if lowerName.hasSuffix(".tar.gz") || ext == "tgz"
                || lowerName.hasSuffix(".tar.xz") || ext == "txz"
                || lowerName.hasSuffix(".tar.bz2") || ext == "tbz" || ext == "tbz2"
                || ext == "tar"
            {
                let res = run("/usr/bin/tar", ["-xf", archiveURL.path, "-C", extractDir.path])
                guard res.exitCode == 0 else {
                    throw NSError(
                        domain: "OhMyMac.SparkleUpdater",
                        code: Int(res.exitCode),
                        userInfo: [NSLocalizedDescriptionKey: "tar 解压失败：\(res.stderr)"]
                    )
                }
            } else {
                let zipTry = run("/usr/bin/ditto", ["-x", "-k", archiveURL.path, extractDir.path])
                if zipTry.exitCode != 0 {
                    let tarTry = run("/usr/bin/tar", ["-xf", archiveURL.path, "-C", extractDir.path])
                    guard tarTry.exitCode == 0 else {
                        throw NSError(
                            domain: "OhMyMac.SparkleUpdater",
                            code: Int(tarTry.exitCode),
                            userInfo: [NSLocalizedDescriptionKey: "不支持的归档格式：\(archiveURL.lastPathComponent)"]
                        )
                    }
                }
            }

            if let foundApp = Self.findCandidateBundle(
                in: extractDir,
                extension: "app",
                preferredFilename: preferredAppFilename,
                expectedBundleID: expectedBundleID
            ) {
                return .appBundle(foundApp)
            }
            if let foundPkg = Self.findCandidateBundle(
                in: extractDir,
                extension: "pkg",
                preferredFilename: "",
                expectedBundleID: nil
            ) {
                return .pkgInstaller(foundPkg)
            }

            throw NSError(
                domain: "OhMyMac.SparkleUpdater",
                code: -1,
                userInfo: [NSLocalizedDescriptionKey: "解压后的安装包中未找到 .app 或 .pkg"]
            )
        }.value
    }

    private func extractDMG(
        _ dmgURL: URL,
        into extractDir: URL,
        mountRoot: URL,
        operationID: String,
        preferredAppFilename: String,
        expectedBundleID: String?,
        skipVerify: Bool
    ) throws -> ExtractedPayload {
        var args = ["attach", "-nobrowse", "-readonly", "-noautoopen", "-plist", "-mountrandom", mountRoot.path]
        if skipVerify {
            args.append("-noverify")
        }
        args.append(dmgURL.path)

        let attach = runTrackedProcess(
            operationID: operationID,
            executable: "/usr/bin/hdiutil",
            arguments: args
        )
        guard attach.exitCode == 0 else {
            throw NSError(
                domain: "OhMyMac.SparkleUpdater",
                code: Int(attach.exitCode),
                userInfo: [NSLocalizedDescriptionKey: "hdiutil 挂载 DMG 失败：\(attach.stderr)"]
            )
        }

        let rawOut = attach.stdout
        let plistStr = rawOut.range(of: "<?xml").map { String(rawOut[$0.lowerBound...]) } ?? rawOut
        var mountPoints: [String] = []
        if let plistData = plistStr.data(using: .utf8),
           let plist = try? PropertyListSerialization.propertyList(from: plistData, format: nil) as? [String: Any],
           let entities = plist["system-entities"] as? [[String: Any]] {
            mountPoints = entities.compactMap { $0["mount-point"] as? String }
        }

        // Also sweep any mounted child inside our private mountRoot in `defer` even if plist parsing failed!
        defer {
            var toDetach = Set(mountPoints)
            if let kids = try? FileManager.default.contentsOfDirectory(atPath: mountRoot.path) {
                for k in kids {
                    toDetach.insert(mountRoot.appendingPathComponent(k).path)
                }
            }
            for mp in toDetach {
                _ = Self.runProcess("/usr/bin/hdiutil", arguments: ["detach", "-force", mp])
            }
        }

        guard !mountPoints.isEmpty else {
            throw NSError(
                domain: "OhMyMac.SparkleUpdater",
                code: -2,
                userInfo: [NSLocalizedDescriptionKey: "无法解析 DMG 挂载点"]
            )
        }

        for mountPoint in mountPoints {
            let mountURL = URL(fileURLWithPath: mountPoint, isDirectory: true)
            if let appOnDMG = Self.findCandidateBundle(
                in: mountURL,
                extension: "app",
                preferredFilename: preferredAppFilename,
                expectedBundleID: expectedBundleID
            ) {
                let copiedApp = extractDir.appendingPathComponent(appOnDMG.lastPathComponent)
                let res = runTrackedProcess(operationID: operationID, executable: "/usr/bin/ditto", arguments: [appOnDMG.path, copiedApp.path])
                guard res.exitCode == 0 else {
                    throw NSError(
                        domain: "OhMyMac.SparkleUpdater",
                        code: Int(res.exitCode),
                        userInfo: [NSLocalizedDescriptionKey: "从 DMG 拷贝应用失败：\(res.stderr)"]
                    )
                }
                return .appBundle(copiedApp)
            }
            if let pkgOnDMG = Self.findCandidateBundle(
                in: mountURL,
                extension: "pkg",
                preferredFilename: "",
                expectedBundleID: nil
            ) {
                let copiedPkg = extractDir.appendingPathComponent(pkgOnDMG.lastPathComponent)
                try FileManager.default.copyItem(at: pkgOnDMG, to: copiedPkg)
                return .pkgInstaller(copiedPkg)
            }
        }

        throw NSError(
            domain: "OhMyMac.SparkleUpdater",
            code: -3,
            userInfo: [NSLocalizedDescriptionKey: "DMG 镜像内未找到 .app 或 .pkg"]
        )
    }

    private static func findCandidateBundle(
        in root: URL,
        extension ext: String,
        preferredFilename: String,
        expectedBundleID: String?
    ) -> URL? {
        let fm = FileManager.default
        let canonicalRoot = root.resolvingSymlinksInPath().path
        var candidates: [URL] = []

        func scan(_ dir: URL, depth: Int) {
            guard depth <= 2,
                  let entries = try? fm.contentsOfDirectory(
                    at: dir,
                    includingPropertiesForKeys: [.isDirectoryKey, .isSymbolicLinkKey],
                    options: [.skipsHiddenFiles]
                  )
            else { return }
            for entry in entries {
                if entry.lastPathComponent == "__MACOSX" { continue }
                let vals = try? entry.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
                if vals?.isSymbolicLink == true { continue }
                let resolvedPath = entry.resolvingSymlinksInPath().path
                guard resolvedPath == canonicalRoot || resolvedPath.hasPrefix(canonicalRoot + "/") else {
                    continue
                }
                if entry.pathExtension.lowercased() == ext {
                    candidates.append(entry)
                } else if depth < 2, vals?.isDirectory == true, entry.pathExtension.isEmpty {
                    scan(entry, depth: depth + 1)
                }
            }
        }
        scan(root, depth: 0)

        guard !candidates.isEmpty else { return nil }
        if !preferredFilename.isEmpty,
           let exactName = candidates.first(where: { $0.lastPathComponent.caseInsensitiveCompare(preferredFilename) == .orderedSame }) {
            return exactName
        }
        if ext == "app", let expectedBundleID, !expectedBundleID.isEmpty,
           let exactBid = candidates.first(where: {
               readInfoPlistString(at: $0, key: "CFBundleIdentifier")?.caseInsensitiveCompare(expectedBundleID) == .orderedSame
           }) {
            return exactBid
        }
        return candidates.first
    }

    // MARK: - Bundle Plist & Code Signing Inspection

    private struct CodeSignatureInfo {
        let isSigned: Bool
        let teamID: String?
    }

    private struct PkgSignatureInfo {
        let isTrusted: Bool
        let teamID: String?
        let authoritySummary: String
    }

    private static func inspectCodeSignature(at appURL: URL) -> CodeSignatureInfo {
        let res = runProcess("/usr/bin/codesign", arguments: ["-dvv", appURL.path])
        let combined = res.stderr + "\n" + res.stdout
        guard res.exitCode == 0 else {
            return CodeSignatureInfo(isSigned: false, teamID: nil)
        }
        var teamID: String?
        for line in combined.split(whereSeparator: \.isNewline) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("TeamIdentifier=") {
                let value = String(trimmed.dropFirst("TeamIdentifier=".count)).trimmingCharacters(in: .whitespaces)
                if !value.isEmpty && value.lowercased() != "not set" {
                    teamID = value
                }
                break
            }
        }
        return CodeSignatureInfo(isSigned: true, teamID: teamID)
    }

    private static func inspectPkgSignature(at pkgURL: URL) -> PkgSignatureInfo {
        let res = runProcess("/usr/sbin/pkgutil", arguments: ["--check-signature", pkgURL.path])
        let text = res.stdout + "\n" + res.stderr
        let trusted = res.exitCode == 0 && text.contains("signed by a developer certificate issued by Apple for distribution")
        var teamID: String?
        var firstAuthority = "Apple Developer ID Installer"
        for line in text.split(whereSeparator: \.isNewline) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("1. Developer ID Installer:") {
                firstAuthority = trimmed
                if let open = trimmed.lastIndex(of: "("),
                   let close = trimmed.lastIndex(of: ")"),
                   open < close {
                    let candidate = String(trimmed[trimmed.index(after: open)..<close]).trimmingCharacters(in: .whitespaces)
                    if candidate.count == 10 && candidate.allSatisfy({ $0.isLetter || $0.isNumber }) {
                        teamID = candidate
                    }
                }
                break
            }
        }
        return PkgSignatureInfo(isTrusted: trusted, teamID: teamID, authoritySummary: firstAuthority)
    }

    static func readInfoPlistString(at appURL: URL, key: String) -> String? {
        let plistURL = appURL.appendingPathComponent("Contents/Info.plist")
        guard let data = try? Data(contentsOf: plistURL),
              let dict = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
              let val = dict[key] as? String
        else { return nil }
        let trimmed = val.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    private struct ProcessResult {
        let exitCode: Int32
        let stdout: String
        let stderr: String
    }

    private func runTrackedProcess(
        operationID: String,
        executable: String,
        arguments: [String]
    ) -> ProcessResult {
        Self.runProcess(
            executable,
            arguments: arguments,
            onStarted: { [weak self] proc in
                self?.activeProcesses.withLock { $0[operationID] = proc }
                if self?.isCancelled(operationID) == true, proc.isRunning {
                    proc.terminate()
                }
            },
            onFinished: { [weak self] in
                self?.activeProcesses.withLock { _ = $0.removeValue(forKey: operationID) }
            }
        )
    }

    /// Concurrently drains both `stdout` and `stderr` pipes (preventing pipe-buffer deadlocks on verbose tools).
    private static func runProcess(
        _ executable: String,
        arguments: [String],
        onStarted: ((Process) -> Void)? = nil,
        onFinished: (() -> Void)? = nil
    ) -> ProcessResult {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: executable)
        proc.arguments = arguments
        proc.standardInput = FileHandle.nullDevice
        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = errPipe

        do {
            try proc.run()
        } catch {
            return ProcessResult(exitCode: -1, stdout: "", stderr: error.localizedDescription)
        }
        onStarted?(proc)
        defer { onFinished?() }

        let group = DispatchGroup()
        let outBox = Mutex<Data>(Data())
        let errBox = Mutex<Data>(Data())

        group.enter()
        DispatchQueue.global(qos: .utility).async {
            let data = outPipe.fileHandleForReading.readDataToEndOfFile()
            outBox.withLock { $0 = data }
            group.leave()
        }

        group.enter()
        DispatchQueue.global(qos: .utility).async {
            let data = errPipe.fileHandleForReading.readDataToEndOfFile()
            errBox.withLock { $0 = data }
            group.leave()
        }

        proc.waitUntilExit()
        group.wait()

        let outData = outBox.withLock { $0 }
        let errData = errBox.withLock { $0 }
        return ProcessResult(
            exitCode: proc.terminationStatus,
            stdout: String(data: outData, encoding: .utf8) ?? "",
            stderr: String(data: errData, encoding: .utf8) ?? ""
        )
    }

    /// Safely sanitizes a remote/suggested archive filename against path traversal (`..`, `.`, `/`, leading `-`).
    public static func sanitizeArchiveFilename(_ raw: String?, fallback: String) -> String {
        let knownExts: Set<String> = ["zip", "dmg", "pkg", "mpkg", "tgz", "txz", "tbz", "tbz2", "gz", "xz", "bz2", "tar"]
        func clean(_ input: String?) -> String? {
            guard let input, !input.isEmpty else { return nil }
            let lexicalLast = input
                .split(whereSeparator: { $0 == "/" || $0 == "\\" })
                .last
                .map(String.init) ?? ""
            let base = lexicalLast.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !base.isEmpty,
                  base != ".",
                  base != "..",
                  !base.hasPrefix("."),
                  !base.hasPrefix("-"),
                  !base.contains("/"),
                  !base.contains("\\"),
                  !base.contains("\0")
            else { return nil }
            return base
        }

        if let s = clean(raw), knownExts.contains(URL(fileURLWithPath: s).pathExtension.lowercased()) {
            return s
        }
        if let f = clean(fallback), knownExts.contains(URL(fileURLWithPath: f).pathExtension.lowercased()) {
            return f
        }
        return clean(raw) ?? clean(fallback) ?? "update.zip"
    }
}

// MARK: - URLSessionDownloadDelegate Bridge

private final class SparkleDownloadDelegate: NSObject, URLSessionDownloadDelegate, @unchecked Sendable {
    private let operationID: String
    private let appName: String
    private let stagingDir: URL
    private let fallbackFilename: String
    private let expectedLength: UInt64?
    private let maxBytes: Int64
    private let allowHTTPRedirect: Bool
    private let onLog: @Sendable (OperationLogEvent) -> Void

    private let stateLock = NSLock()
    private var continuation: CheckedContinuation<URL, Error>?
    private var lastEmitTime = Date.distantPast
    private var lastBytes: Int64 = 0
    private var lastSampleTime = Date()

    init(
        operationID: String,
        appName: String,
        stagingDir: URL,
        fallbackFilename: String,
        expectedLength: UInt64?,
        maxBytes: Int64,
        allowHTTPRedirect: Bool,
        onLog: @escaping @Sendable (OperationLogEvent) -> Void
    ) {
        self.operationID = operationID
        self.appName = appName
        self.stagingDir = stagingDir
        self.fallbackFilename = fallbackFilename
        self.expectedLength = expectedLength
        self.maxBytes = maxBytes
        self.allowHTTPRedirect = allowHTTPRedirect
        self.onLog = onLog
    }

    func setContinuation(_ cont: CheckedContinuation<URL, Error>) {
        stateLock.withLock { self.continuation = cont }
    }

    private func finish(_ result: Result<URL, Error>) {
        let cont: CheckedContinuation<URL, Error>? = stateLock.withLock {
            let c = self.continuation
            self.continuation = nil
            return c
        }
        cont?.resume(with: result)
    }

    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        let scheme = request.url?.scheme?.lowercased() ?? ""
        if scheme == "https" || (scheme == "http" && allowHTTPRedirect) {
            completionHandler(request)
        } else {
            finish(.failure(NSError(
                domain: "OhMyMac.SparkleUpdater",
                code: -1022,
                userInfo: [NSLocalizedDescriptionKey: "已拦截不安全的下载重定向（\(scheme)://）"]
            )))
            completionHandler(nil)
            session.invalidateAndCancel()
        }
    }

    func urlSession(
        _ session: URLSession,
        downloadTask: URLSessionDownloadTask,
        didWriteData bytesWritten: Int64,
        totalBytesWritten: Int64,
        totalBytesExpectedToWrite: Int64
    ) {
        if totalBytesWritten > maxBytes || totalBytesExpectedToWrite > maxBytes {
            finish(.failure(NSError(
                domain: "OhMyMac.SparkleUpdater",
                code: -1023,
                userInfo: [NSLocalizedDescriptionKey: "安装包体积超过安全上限（4 GB），已中止下载"]
            )))
            downloadTask.cancel()
            session.invalidateAndCancel()
            return
        }

        let now = Date()
        let shouldEmit: (dt: TimeInterval, delta: Int64)? = stateLock.withLock {
            let elapsedSinceEmit = now.timeIntervalSince(lastEmitTime)
            guard elapsedSinceEmit >= 0.45 else { return nil }
            let dt = max(now.timeIntervalSince(lastSampleTime), 0.1)
            let delta = max(totalBytesWritten - lastBytes, 0)
            lastEmitTime = now
            lastSampleTime = now
            lastBytes = totalBytesWritten
            return (dt, delta)
        }
        guard let sample = shouldEmit else { return }

        let totalExpected: Int64 = totalBytesExpectedToWrite > 0
            ? totalBytesExpectedToWrite
            : Int64(expectedLength ?? 0)
        let fraction: Double
        let sizeText: String
        if totalExpected > 0 {
            fraction = min(max(Double(totalBytesWritten) / Double(totalExpected), 0.0), 1.0)
            sizeText = "\(Self.formatBytes(UInt64(max(totalBytesWritten, 0)))) / \(Self.formatBytes(UInt64(totalExpected)))"
        } else {
            let mb = Double(max(totalBytesWritten, 0)) / (1024.0 * 1024.0)
            fraction = 1.0 - exp(-mb / 80.0)
            sizeText = "已下载 \(Self.formatBytes(UInt64(max(totalBytesWritten, 0))))"
        }

        let speed = Double(sample.delta) / sample.dt
        let speedText = speed >= 512 ? " · \(Self.formatSpeed(speed))" : ""
        let overallProgress = 0.08 + 0.50 * fraction

        onLog(
            OperationLogEvent(
                operationID: operationID,
                stream: "progress",
                line: "正在下载 \(appName)（\(sizeText)\(speedText)）",
                progress: overallProgress
            )
        )
    }

    func urlSession(
        _ session: URLSession,
        downloadTask: URLSessionDownloadTask,
        didFinishDownloadingTo location: URL
    ) {
        if let http = downloadTask.response as? HTTPURLResponse, !(200..<300).contains(http.statusCode) {
            finish(.failure(NSError(
                domain: "OhMyMac.SparkleUpdater",
                code: http.statusCode,
                userInfo: [NSLocalizedDescriptionKey: "服务器返回 HTTP \(http.statusCode)"]
            )))
            session.finishTasksAndInvalidate()
            return
        }

        let safeName = SparkleUpdaterService.sanitizeArchiveFilename(
            downloadTask.response?.suggestedFilename,
            fallback: fallbackFilename
        )
        let dest = stagingDir.appendingPathComponent(safeName)
        guard dest.standardizedFileURL.deletingLastPathComponent() == stagingDir.standardizedFileURL else {
            finish(.failure(NSError(
                domain: "OhMyMac.SparkleUpdater",
                code: -1024,
                userInfo: [NSLocalizedDescriptionKey: "非法下载文件名：\(safeName)"]
            )))
            session.finishTasksAndInvalidate()
            return
        }

        do {
            try? FileManager.default.removeItem(at: dest)
            try FileManager.default.moveItem(at: location, to: dest)
            onLog(
                OperationLogEvent(
                    operationID: operationID,
                    stream: "stdout",
                    line: "✔︎ 下载完成：\(dest.lastPathComponent)",
                    progress: 0.60
                )
            )
            finish(.success(dest))
        } catch {
            finish(.failure(error))
        }
        session.finishTasksAndInvalidate()
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        if let error {
            let nsErr = error as NSError
            if nsErr.domain == NSURLErrorDomain && nsErr.code == NSURLErrorCancelled {
                finish(.failure(CancellationError()))
            } else {
                finish(.failure(error))
            }
            session.invalidateAndCancel()
        } else {
            // Ensure continuation is never leaked if server closed without delivering a file.
            finish(.failure(NSError(
                domain: "OhMyMac.SparkleUpdater",
                code: -1025,
                userInfo: [NSLocalizedDescriptionKey: "下载未返回有效安装包文件"]
            )))
            session.finishTasksAndInvalidate()
        }
    }

    private static func formatBytes(_ bytes: UInt64) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(clamping: bytes), countStyle: .file)
    }

    private static func formatSpeed(_ bps: Double) -> String {
        if bps >= 1024 * 1024 {
            return String(format: "%.1f MB/s", bps / (1024 * 1024))
        }
        return String(format: "%.0f KB/s", bps / 1024)
    }
}
