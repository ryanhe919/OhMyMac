// 提供 Sparkle 更新包签名核验、身份校验、应用退出协调与同卷原子替换能力。

import CryptoKit
import Foundation

extension SparkleUpdaterService {
  private static let developerTeamIDLength = 10  // 苹果开发者团队标识的标准字符长度

  /// 记录应用包当前的代码签名状态、Apple 信任链锚定状态与开发者团队标识。
  struct CodeSignatureInfo: Sendable {
    let isSigned: Bool
    let hasAppleGenericAnchor: Bool
    let teamID: String?
  }

  /// 记录系统安装包文件的信任链校验状态与证书摘要。
  struct PkgSignatureInfo: Sendable {
    let isTrusted: Bool
    let teamID: String?
    let authoritySummary: String
  }

  /// 封装已解包载荷安装阶段所需的上下文与签名状态。
  struct PayloadInstallContext: Sendable {
    let request: SparkleUpdateRequest
    let oldCodesign: CodeSignatureInfo
    let edSignatureVerified: Bool
    let targetURL: URL
    let logger: OperationLogger
  }

  /// 根据解包得到的载荷类型分发系统安装包安装或应用包原子替换流程。
  func installExtractedPayload(
    _ payload: ExtractedPayload,
    context: PayloadInstallContext,
    engine: any OhMyMacEngineProtocol,
    onLog: @escaping @Sendable (OperationLogEvent) -> Void,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async -> Bool {
    switch payload {
    case .pkgInstaller(let pkgURL):
      return await installPkgPayload(
        pkgURL: pkgURL,
        context: context,
        engine: engine,
        onLog: onLog,
        onSudoPrompt: onSudoPrompt
      )
    case .appBundle(let stagedAppURL):
      return await installAppBundlePayload(
        stagedAppURL: stagedAppURL,
        context: context,
        engine: engine
      )
    }
  }

  /// 校验指定安装包文件的 Ed25519 签名与公钥是否匹配。
  public static func verifyEd25519Signature(
    fileURL: URL,
    base64PublicKey: String,
    base64Signature: String
  ) throws -> Bool {
    guard
      let pubKeyData = Data(
        base64Encoded: base64PublicKey.trimmingCharacters(in: .whitespacesAndNewlines)
      ),
      let sigData = Data(
        base64Encoded: base64Signature.trimmingCharacters(in: .whitespacesAndNewlines)
      )
    else {
      return false
    }
    let publicKey = try Curve25519.Signing.PublicKey(rawRepresentation: pubKeyData)
    let archiveData = try Data(contentsOf: fileURL, options: .mappedIfSafe)
    return publicKey.isValidSignature(sigData, for: archiveData)
  }

  /// 在目标所在卷完成新旧应用包的原子替换、失败自动回滚与旧版移入废纸篓。
  @discardableResult
  public static func atomicReplaceAppBundle(
    stagedNewApp: URL,
    targetApp: URL
  ) throws -> Bool {
    let fm = FileManager.default
    if let vals = try? targetApp.resourceValues(forKeys: [.isSymbolicLinkKey]),
      vals.isSymbolicLink == true
    {
      throw NSError(
        domain: "OhMyMac.SparkleUpdater",
        code: -10,
        userInfo: [NSLocalizedDescriptionKey: "目标应用为符号链接，已阻止替换"]
      )
    }

    let parentDir = targetApp.deletingLastPathComponent()
    let token = UUID().uuidString
    let siblingNew = parentDir.appendingPathComponent(
      ".omm-new-\(token)-\(targetApp.lastPathComponent)"
    )
    let siblingBackup = parentDir.appendingPathComponent(
      ".omm-backup-\(token)-\(targetApp.lastPathComponent)"
    )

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
        userInfo: [
          NSLocalizedDescriptionKey:
            "复制到目标卷失败：\(copyResult.stderr.trimmingCharacters(in: .whitespacesAndNewlines))"
        ]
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
      let tmpPath = fm.temporaryDirectory.standardizedFileURL.path
      if siblingBackup.standardizedFileURL.path.hasPrefix(tmpPath) {
        try? fm.removeItem(at: siblingBackup)
      }
      return false
    }
  }

  /// 检查应用包的代码签名有效性、Apple 信任链锚定状态并提取开发者团队标识。
  static func inspectCodeSignature(at appURL: URL) -> CodeSignatureInfo {
    let res = runBoundedProcess("/usr/bin/codesign", arguments: ["-dvv", appURL.path])
    let combined = res.stderr + "\n" + res.stdout
    guard res.exitCode == 0 else {
      return CodeSignatureInfo(isSigned: false, hasAppleGenericAnchor: false, teamID: nil)
    }
    let anchorCheck = runBoundedProcess(
      "/usr/bin/codesign",
      arguments: ["--verify", "--strict", "-R", "anchor apple generic", appURL.path]
    )
    let hasAnchor = anchorCheck.exitCode == 0
    var teamID: String?
    for line in combined.split(whereSeparator: \.isNewline) {
      let trimmed = line.trimmingCharacters(in: .whitespaces)
      if trimmed.hasPrefix("TeamIdentifier=") {
        let value = String(trimmed.dropFirst("TeamIdentifier=".count)).trimmingCharacters(
          in: .whitespaces
        )
        if !value.isEmpty && value.lowercased() != "not set" {
          teamID = value
        }
        break
      }
    }
    return CodeSignatureInfo(isSigned: true, hasAppleGenericAnchor: hasAnchor, teamID: teamID)
  }

  /// 在固定英文区域与超时限制下校验系统安装包的受信任签名链并提取开发者团队标识。
  static func inspectPkgSignature(at pkgURL: URL) -> PkgSignatureInfo {
    let res = runBoundedProcess(
      "/usr/sbin/pkgutil",
      arguments: ["--check-signature", pkgURL.path],
      timeoutSeconds: pkgCheckTimeoutSeconds
    )
    let text = res.stdout + "\n" + res.stderr
    let trusted =
      res.exitCode == 0
      && text.contains("signed by a developer certificate issued by Apple for distribution")
    var teamID: String?
    var firstAuthority = "Apple Developer ID Installer"
    for line in text.split(whereSeparator: \.isNewline) {
      let trimmed = line.trimmingCharacters(in: .whitespaces)
      if trimmed.hasPrefix("1. Developer ID Installer:") {
        firstAuthority = trimmed
        teamID = extractDeveloperTeamID(from: trimmed)
        break
      }
    }
    return PkgSignatureInfo(isTrusted: trusted, teamID: teamID, authoritySummary: firstAuthority)
  }

  /// 以 O_NOFOLLOW 与 1 MiB 上限安全读取应用包 Info.plist 中指定键的非空字符串值。
  static func readInfoPlistString(at appURL: URL, key: String) -> String? {
    MacOSAppUpdateInstaller.readInfoPlistString(at: appURL, key: key)
  }

  /// 从证书机构描述字符串尾部括号中提取标准开发者团队标识。
  private static func extractDeveloperTeamID(from authorityLine: String) -> String? {
    guard let open = authorityLine.lastIndex(of: "("),
      let close = authorityLine.lastIndex(of: ")"),
      open < close
    else {
      return nil
    }
    let candidate = String(authorityLine[authorityLine.index(after: open)..<close])
      .trimmingCharacters(in: .whitespaces)
    guard candidate.count == developerTeamIDLength,
      candidate.allSatisfy({ $0.isLetter || $0.isNumber })
    else {
      return nil
    }
    return candidate
  }

  /// 核验系统安装包签名并协调退出旧应用后调用系统安装器完成升级。
  private func installPkgPayload(
    pkgURL: URL,
    context: PayloadInstallContext,
    engine: any OhMyMacEngineProtocol,
    onLog: @escaping @Sendable (OperationLogEvent) -> Void,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async -> Bool {
    let logger = context.logger
    logger.emit(
      "stdout",
      "==> Verifying macOS installer package signature (\(pkgURL.lastPathComponent))...",
      progress: 0.72
    )
    let pkgSig = Self.inspectPkgSignature(at: pkgURL)
    if !pkgSig.isTrusted {
      return logger.fail(
        "安装包（\(pkgURL.lastPathComponent)）未通过 Apple 信任链签名校验，已拒绝以管理员权限安装"
      )
    }
    if let oldTeam = context.oldCodesign.teamID, !oldTeam.isEmpty {
      guard pkgSig.teamID == oldTeam else {
        return logger.fail(
          "安装包（\(pkgURL.lastPathComponent)）开发者 Team ID 与当前应用不一致（期望 \(oldTeam)，实际 \(pkgSig.teamID ?? "未知")），已拦截"
        )
      }
    } else if !context.edSignatureVerified {
      return logger.fail(
        "当前应用无 Team ID 且缺少 Sparkle Ed25519 签名，拒绝自动以管理员权限运行 .pkg 安装包"
      )
    }
    if let gatekeeperError = Self.verifyPkgGatekeeperAssessment(at: pkgURL) {
      return logger.fail(gatekeeperError)
    }
    if let metaError = validatePkgMetadata(at: pkgURL, item: context.request.item) {
      return logger.fail(metaError)
    }
    logger.emit("stdout", "✓ 安装包签名与元数据校验通过（\(pkgSig.authoritySummary)）", progress: 0.74)

    if let closeError = await terminateRunningAppIfNeeded(
      item: context.request.item,
      logger: logger,
      progress: 0.76
    ) {
      return logger.fail(closeError)
    }

    do {
      return try await engine.runPkgInstaller(
        operationID: context.request.operationID,
        pkgPath: pkgURL.path,
        onLog: onLog,
        onSudoPrompt: onSudoPrompt
      )
    } catch {
      return logger.fail("运行系统安装包失败：\(error.localizedDescription)")
    }
  }

  /// 核验新版应用身份与签名并在关闭运行中进程后完成原子覆盖安装。
  private func installAppBundlePayload(
    stagedAppURL: URL,
    context: PayloadInstallContext,
    engine: any OhMyMacEngineProtocol
  ) async -> Bool {
    let logger = context.logger
    let newShortVersion: String
    switch verifyStagedAppBundle(stagedAppURL, context: context) {
    case .success(let version):
      newShortVersion = version
    case .failure(let error):
      return logger.fail(error.message)
    }

    _ = Self.runProcess(
      "/usr/bin/xattr",
      arguments: ["-dr", "com.apple.quarantine", stagedAppURL.path]
    )

    if let prepError = await prepareTargetForReplacement(context: context, engine: engine) {
      return logger.fail(prepError)
    }
    if isCancelled(context.request.operationID) {
      return logger.emitCancelled()
    }

    logger.emit(
      "stdout",
      "==> Installing \(context.targetURL.lastPathComponent) v\(newShortVersion)...",
      progress: 0.92
    )
    let trashNote: String
    do {
      let trashed = try Self.atomicReplaceAppBundle(
        stagedNewApp: stagedAppURL,
        targetApp: context.targetURL
      )
      trashNote = trashed ? "旧版本已移入废纸篓" : "旧版本备份已保留于原目录旁"
    } catch {
      return logger.fail("替换应用本体失败（已自动回滚旧版本）：\(error.localizedDescription)")
    }

    _ = Self.runProcess(
      "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister",
      arguments: ["-f", context.targetURL.path]
    )

    logger.emit(
      "stdout",
      "🍺  \(context.request.item.name) 已更新至 v\(newShortVersion)（\(trashNote)，用户配置已保留）",
      progress: 0.98
    )
    logger.emit(
      "status",
      "Sparkle 直装更新完成（v\(newShortVersion)）",
      progress: 1.0,
      finished: true,
      succeeded: true
    )
    return true
  }

  /// 校验暂存新版应用的标识一致性、防降级版本顺序与开发者代码签名。
  private func verifyStagedAppBundle(
    _ stagedAppURL: URL,
    context: PayloadInstallContext
  ) -> Result<String, UpdateFailure> {
    let item = context.request.item
    context.logger.emit(
      "stdout",
      "==> Verifying application identity and macOS code signature...",
      progress: 0.78
    )

    let newBundleID = Self.readInfoPlistString(at: stagedAppURL, key: "CFBundleIdentifier")
    let newShortVersion =
      Self.readInfoPlistString(at: stagedAppURL, key: "CFBundleShortVersionString")
      ?? Self.readInfoPlistString(at: stagedAppURL, key: "CFBundleVersion")
      ?? context.request.latestVersion

    if let expectedBid = item.bundleID, !expectedBid.isEmpty {
      guard let actualBid = newBundleID,
        actualBid.caseInsensitiveCompare(expectedBid) == .orderedSame
      else {
        return .failure(
          UpdateFailure(
            message: "安装包 Bundle ID 不匹配（期望 \(expectedBid)，实际 \(newBundleID ?? "未知")），已拒绝替换"
          )
        )
      }
    }

    if let installedVer = item.version, !installedVer.isEmpty,
      VersionComparator.compare(newShortVersion, installedVer) == .orderedAscending
    {
      return .failure(
        UpdateFailure(
          message: "安装包版本（\(newShortVersion)）低于当前已安装版本（\(installedVer)），已阻止降级"
        )
      )
    }

    do {
      try MacOSAppUpdateInstaller.validateNoEscapingSymlinks(inside: stagedAppURL)
    } catch {
      return .failure(UpdateFailure(message: "安装包包含指向包外的非法符号链接，已拦截替换"))
    }

    if let sigError = verifyAppCodeSignature(stagedAppURL: stagedAppURL, context: context) {
      return .failure(UpdateFailure(message: sigError))
    }
    return .success(newShortVersion)
  }

  /// 对照 .pkg 元数据 XML 校验包标识匹配与防降级版本约束。
  private func validatePkgMetadata(at pkgURL: URL, item: SoftwareItem) -> String? {
    let summary = Self.inspectPkgMetadata(at: pkgURL)
    if let expectedBid = item.bundleID, !expectedBid.isEmpty, !summary.bundleIDs.isEmpty {
      let matched = summary.bundleIDs.contains { bid in
        bid.caseInsensitiveCompare(expectedBid) == .orderedSame
          || bid.lowercased().hasPrefix(expectedBid.lowercased() + ".")
      }
      guard matched else {
        return "安装包内未包含预期 Bundle ID（\(expectedBid)），已拒绝提权安装"
      }
    }
    if let installedVer = item.version, !installedVer.isEmpty, !summary.versions.isEmpty {
      let hasNonDowngrade = summary.versions.contains { ver in
        VersionComparator.compare(ver, installedVer) != .orderedAscending
      }
      guard hasNonDowngrade else {
        return "安装包声明版本低于当前已安装版本（\(installedVer)），已阻止降级安装"
      }
    }
    return nil
  }

  /// 对照旧版本签名状态严格校验新版应用的代码签名完整性、Apple 信任链锚定与团队归属。
  private func verifyAppCodeSignature(
    stagedAppURL: URL,
    context: PayloadInstallContext
  ) -> String? {
    if context.oldCodesign.isSigned {
      if context.oldCodesign.hasAppleGenericAnchor,
        let oldTeam = context.oldCodesign.teamID,
        PrivilegedHelperAuditValidator.isValidTeamIdentifier(oldTeam)
      {
        let requirement =
          "anchor apple generic and certificate leaf[subject.OU] = \"\(oldTeam)\""
        let verify = Self.runBoundedProcess(
          "/usr/bin/codesign",
          arguments: ["--verify", "--strict", "-R", requirement, stagedAppURL.path]
        )
        guard verify.exitCode == 0 else {
          return
            "新版应用未通过 Apple 信任链与 Team ID（\(oldTeam)）签名校验：\(verify.stderr.trimmingCharacters(in: .whitespacesAndNewlines))"
        }
        context.logger.emit("stdout", "✓ macOS 开发者代码签名校验通过（Team ID: \(oldTeam)）", progress: 0.84)
        return nil
      }

      let verify = Self.runBoundedProcess(
        "/usr/bin/codesign",
        arguments: ["--verify", "--strict", stagedAppURL.path]
      )
      if verify.exitCode != 0 {
        return
          "新版应用 macOS 代码签名验证失败：\(verify.stderr.trimmingCharacters(in: .whitespacesAndNewlines))"
      }
      let newCodesign = Self.inspectCodeSignature(at: stagedAppURL)
      if let oldTeam = context.oldCodesign.teamID, !oldTeam.isEmpty {
        guard newCodesign.teamID == oldTeam else {
          return "新版应用开发者 Team ID 不一致（期望 \(oldTeam)，实际 \(newCodesign.teamID ?? "无")），已拦截替换"
        }
        context.logger.emit("stdout", "✓ macOS 开发者代码签名校验通过（Team ID: \(oldTeam)）", progress: 0.84)
      } else if !context.edSignatureVerified {
        return "应用缺少可验证的开发者 Team ID 且未提供 Ed25519 签名，已拦截替换"
      }
      return nil
    }

    if !context.edSignatureVerified {
      return "当前应用无 macOS 代码签名且缺少 Sparkle Ed25519 签名，已拒绝自动替换"
    }
    return nil
  }

  /// 替换前复核安全路径护栏、检查目录写权限并优雅关闭正在运行的目标应用。
  private func prepareTargetForReplacement(
    context: PayloadInstallContext,
    engine: any OhMyMacEngineProtocol
  ) async -> String? {
    do {
      _ = try engine.validateRemovablePath(context.targetURL.path)
    } catch {
      return "替换前安全复核失败：\(error.localizedDescription)"
    }
    let parentDir = context.targetURL.deletingLastPathComponent()
    guard FileManager.default.isWritableFile(atPath: parentDir.path),
      FileManager.default.isWritableFile(atPath: context.targetURL.path)
    else {
      return "当前用户对 \(context.targetURL.path) 无写入权限，请前往官网下载后手动覆盖安装"
    }
    return await terminateRunningAppIfNeeded(
      item: context.request.item,
      logger: context.logger,
      progress: 0.88
    )
  }

  /// 在目标应用处于运行态时请求其优雅退出并确认进程关闭完成。
  private func terminateRunningAppIfNeeded(
    item: SoftwareItem,
    logger: OperationLogger,
    progress: Double
  ) async -> String? {
    guard
      await MacOSHostServices.isApplicationRunning(
        bundleID: item.bundleID,
        installPath: item.installPath
      )
    else {
      return nil
    }
    logger.emit("stdout", "==> 正在优雅关闭运行中的 \(item.name)…", progress: progress)
    let closed = await MacOSHostServices.terminateApplication(
      bundleID: item.bundleID,
      installPath: item.installPath
    )
    if !closed {
      return "\(item.name) 仍在运行且未响应退出请求，请手动关闭后重试"
    }
    return nil
  }
}
