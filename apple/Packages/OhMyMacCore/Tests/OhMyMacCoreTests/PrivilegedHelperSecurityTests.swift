// 验证特权 XPC 助手的参数白名单拦截、符号链接逃逸阻断、audit_token_t 签名鉴权与 askpass 自动回退路由安全测试。

import Darwin
import Foundation
import Security
import Synchronization
import Testing

@testable import OhMyMacCore

/// 覆盖特权 XPC 助手白名单参数防护、符号链接阻断、代码签名鉴权与自动 askpass 回退的安全测试套件。
@Suite("Security: Privileged XPC Helper & askpass Fallback")
struct PrivilegedHelperSecurityTests {
  private static let validTeamID = "A1B2C3D4E5"  // 测试用合法 10 位 Apple Developer Team ID

  /// 构造包含预设 PID 的确定性测试 audit_token_t 结构。
  private func makeAuditToken(pid: pid_t = 4_242) -> audit_token_t {
    var token = audit_token_t()
    token.val.5 = UInt32(bitPattern: pid)
    return token
  }

  /// 构造测试用调用方签名身份快照以精简重复样板代码。
  private func makeCallerIdentity(
    bundleID: String? = PrivilegedHelperConstants.appBundleIdentifier,
    teamID: String? = PrivilegedHelperSecurityTests.validTeamID,
    isAdHoc: Bool = false,
    satisfiesRequirement: Bool = true
  ) -> PrivilegedCallerSigningIdentity {
    PrivilegedCallerSigningIdentity(
      bundleIdentifier: bundleID,
      teamIdentifier: teamID,
      signingFlags: isAdHoc ? SecCodeSignatureFlags.adhoc.rawValue : 0,
      isAdHocSigned: isAdHoc,
      satisfiesDesignatedRequirement: satisfiesRequirement,
      auditPID: 4_242
    )
  }

  /// 构造测试用主应用代码签名探测快照。
  private func makeSigningSnapshot(
    signed: Bool,
    hasDaemonPlist: Bool = true
  ) -> AppCodeSigningSnapshot {
    AppCodeSigningSnapshot(
      isSignedWithDeveloperID: signed,
      isAdHocSigned: !signed,
      teamID: signed ? Self.validTeamID : nil,
      bundleIdentifier: PrivilegedHelperConstants.appBundleIdentifier,
      hasEmbeddedDaemonPlist: hasDaemonPlist
    )
  }

  /// 构造基于独立临时目录的沙盒根文件系统以测试真实 POSIX lstat 符号链接阻断。
  private func makePOSIXSandbox() throws -> URL {
    let raw = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-helper-sec-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: raw, withIntermediateDirectories: true)
    return raw.resolvingSymlinksInPath()
  }

  /// 验证 ThinSnapshots 对越界字节数与非法紧急度参数的严格拒绝及合法边界放行。
  @Test("ThinSnapshots rejects out-of-range bytes and urgency while accepting valid bounds")
  func thinSnapshotsParameterValidation() throws {
    let validator = PrivilegedHelperRequestValidator()
    let rejectedBytes: [UInt64] = [
      0,
      1,
      PrivilegedHelperConstants.minThinSnapshotBytes - 1,
      PrivilegedHelperConstants.maxThinSnapshotBytes + 1,
    ]
    for bytes in rejectedBytes {
      #expect(throws: PrivilegedHelperValidationFailure.thinSnapshotsBytesOutOfRange) {
        try validator.validate(.thinSnapshots(bytesToFree: bytes, urgency: 2))
      }
    }

    for urgency in [-1, 0, 5, 99] {
      #expect(throws: PrivilegedHelperValidationFailure.thinSnapshotsUrgencyOutOfRange) {
        try validator.validate(
          .thinSnapshots(
            bytesToFree: PrivilegedHelperConstants.minThinSnapshotBytes,
            urgency: urgency
          )
        )
      }
    }

    try validator.validate(.flushDNS)
    try validator.validate(.purgeRAM)
    try validator.validate(
      .thinSnapshots(bytesToFree: PrivilegedHelperConstants.minThinSnapshotBytes, urgency: 1)
    )
    try validator.validate(
      .thinSnapshots(bytesToFree: PrivilegedHelperConstants.maxThinSnapshotBytes, urgency: 4)
    )
  }

  /// 验证 LaunchctlDaemon 拒绝 Shell 元字符、Apple 与自身标签、路径穿越及真实符号链接。
  @Test("LaunchctlDaemon rejects shell metacharacters, Apple/self labels, traversal, and symlinks")
  func launchctlDaemonSecurityRejectionAndAcceptance() throws {
    let sandbox = try makePOSIXSandbox()
    defer { try? FileManager.default.removeItem(at: sandbox) }

    let daemonsDir = sandbox.appendingPathComponent("Library/LaunchDaemons", isDirectory: true)
    try FileManager.default.createDirectory(at: daemonsDir, withIntermediateDirectories: true)
    let validPlist = daemonsDir.appendingPathComponent("com.example.tool.plist")
    try Data("<plist/>".utf8).write(to: validPlist)
    let outsideTarget = sandbox.appendingPathComponent("outside.plist")
    try Data("<plist/>".utf8).write(to: outsideTarget)
    try FileManager.default.createSymbolicLink(
      at: daemonsDir.appendingPathComponent("com.example.evil.plist"),
      withDestinationURL: outsideTarget
    )

    let validator = PrivilegedHelperRequestValidator(
      inspector: POSIXPrivilegedPathInspector(),
      requireTargetExists: true,
      filesystemRootPrefix: sandbox.path
    )
    let validPath = "/Library/LaunchDaemons/com.example.tool.plist"

    for label in ["com.foo;rm -rf /", "com.foo$(id)", "-leading.dash", "a..b", "a b", "ab"] {
      #expect(throws: PrivilegedHelperValidationFailure.invalidDaemonLabel) {
        try validator.validate(
          .launchctlDaemon(action: .disable, label: label, plistPath: validPath))
      }
    }
    for protectedLabel in ["com.apple.Finder", "COM.APPLE.mDNSResponder", "dev.ohmymac.app.helper"]
    {
      #expect(throws: PrivilegedHelperValidationFailure.protectedDaemonLabel) {
        try validator.validate(
          .launchctlDaemon(action: .bootout, label: protectedLabel, plistPath: validPath)
        )
      }
    }
    #expect(throws: PrivilegedHelperValidationFailure.pathTraversalDetected) {
      try validator.validate(
        .launchctlDaemon(
          action: .bootout,
          label: "com.example.tool",
          plistPath: "/Library/LaunchDaemons/../../etc/passwd"
        )
      )
    }
    #expect(throws: PrivilegedHelperValidationFailure.daemonPlistDepthInvalid) {
      try validator.validate(
        .launchctlDaemon(
          action: .bootout,
          label: "com.example.tool",
          plistPath: "/System/Library/LaunchDaemons/com.apple.x.plist"
        )
      )
    }
    #expect(throws: PrivilegedHelperValidationFailure.symlinkDetected) {
      try validator.validate(
        .launchctlDaemon(
          action: .bootout,
          label: "com.example.evil",
          plistPath: "/Library/LaunchDaemons/com.example.evil.plist"
        )
      )
    }
    try validator.validate(
      .launchctlDaemon(action: .disable, label: "com.example.tool", plistPath: validPath)
    )
  }

  /// 验证 TrashRootOwnedPath 阻断系统路径、Apple 应用、自身资源、控制字符、符号链接与外部守卫拒收。
  @Test(
    "TrashRootOwnedPath blocks system roots, Apple apps, self paths, control chars, and symlinks")
  func trashRootOwnedPathSecurityAttacksAndAllowlist() throws {
    let sandbox = try makePOSIXSandbox()
    defer { try? FileManager.default.removeItem(at: sandbox) }

    let cacheTarget = sandbox.appendingPathComponent("Library/Caches/com.example.cache/tmp")
    try FileManager.default.createDirectory(
      at: cacheTarget.deletingLastPathComponent(),
      withIntermediateDirectories: true
    )
    try Data("cache".utf8).write(to: cacheTarget)

    let outsideDir = sandbox.appendingPathComponent("OutsideSecret", isDirectory: true)
    try FileManager.default.createDirectory(at: outsideDir, withIntermediateDirectories: true)
    try FileManager.default.createSymbolicLink(
      at: sandbox.appendingPathComponent("Library/Caches/com.example.link"),
      withDestinationURL: outsideDir
    )

    let validator = PrivilegedHelperRequestValidator(
      inspector: POSIXPrivilegedPathInspector(),
      requireTargetExists: true,
      filesystemRootPrefix: sandbox.path
    )
    let blockedPaths = [
      "/", "/System/Library/CoreServices", "/usr/bin/env", "/bin/sh", "/sbin/mount",
      "/etc/hosts", "/private/var/db/dslocal", "/Library/Apple/System",
      "/Library/Extensions/Bad.kext", "/Library/PrivilegedHelperTools/dev.other.helper",
    ]
    for path in blockedPaths {
      #expect(throws: PrivilegedHelperValidationFailure.blockedSystemPath) {
        try validator.validate(.trashRootOwnedPath(path: path))
      }
    }
    for selfPath in [
      "/Applications/OhMyMac.app", "/Library/LaunchDaemons/dev.ohmymac.app.helper.plist",
    ] {
      #expect(throws: PrivilegedHelperValidationFailure.protectedSelfResource) {
        try validator.validate(.trashRootOwnedPath(path: selfPath))
      }
    }
    #expect(throws: PrivilegedHelperValidationFailure.protectedAppleApplication) {
      try validator.validate(.trashRootOwnedPath(path: "/Applications/Safari.app"))
    }
    #expect(throws: PrivilegedHelperValidationFailure.pathTraversalDetected) {
      try validator.validate(.trashRootOwnedPath(path: "/Library/Caches/../Extensions/a"))
    }
    #expect(throws: PrivilegedHelperValidationFailure.invalidPathSyntax) {
      try validator.validate(.trashRootOwnedPath(path: "/Library/Caches/foo\u{0000}bar"))
    }
    #expect(throws: PrivilegedHelperValidationFailure.invalidPathSyntax) {
      try validator.validate(.trashRootOwnedPath(path: "/Library/Caches/foo\nbar"))
    }
    #expect(throws: PrivilegedHelperValidationFailure.symlinkDetected) {
      try validator.validate(.trashRootOwnedPath(path: "/Library/Caches/com.example.link/target"))
    }
    #expect(throws: PrivilegedHelperValidationFailure.externalSafetyGuardRejected) {
      try validator.validate(
        .trashRootOwnedPath(path: "/Library/Caches/com.example.cache/tmp"),
        externalPathValidator: { _ in false }
      )
    }
    try validator.validate(
      .trashRootOwnedPath(path: "/Library/Caches/com.example.cache/tmp"),
      externalPathValidator: { _ in true }
    )
  }

  /// 验证通过 Info.plist 识别出 com.apple.* Bundle ID 的应用包同样会被阻断。
  @Test("TrashRootOwnedPath blocks application bundles declaring Apple com.apple.* identifier")
  func trashRootOwnedPathRejectsAppleBundleIdentifier() throws {
    let stubInspector = StubPrivilegedPathInspector(
      stats: [
        "/Applications": PrivilegedPathStat(exists: true, isDirectory: true),
        "/Applications/CustomAppleTool.app": PrivilegedPathStat(exists: true, isDirectory: true),
        "/Applications/ThirdPartyTool.app": PrivilegedPathStat(exists: true, isDirectory: true),
      ],
      bundleIDs: [
        "/Applications/CustomAppleTool.app": "com.apple.CustomTool",
        "/Applications/ThirdPartyTool.app": "com.example.ThirdPartyTool",
      ]
    )
    let validator = PrivilegedHelperRequestValidator(
      inspector: stubInspector,
      requireTargetExists: true
    )

    #expect(throws: PrivilegedHelperValidationFailure.protectedAppleApplication) {
      try validator.validate(.trashRootOwnedPath(path: "/Applications/CustomAppleTool.app"))
    }
    try validator.validate(.trashRootOwnedPath(path: "/Applications/ThirdPartyTool.app"))
  }

  /// 验证 audit_token_t 签名鉴权器拦截未签名、Ad-hoc、错误 Bundle ID、错误 Team ID 及自身无 Team ID。
  @Test(
    "Audit validator rejects unsigned, ad-hoc, wrong bundle/team IDs, and accepts verified Developer ID"
  )
  func callerAuditTokenAndCodeSigningEnforcement() throws {
    let token = makeAuditToken()
    let unsignedVerifier = StubPrivilegedCallerVerifier { _, _ in
      throw PrivilegedAuditRejectionReason.unsignedCaller
    }
    #expect(throws: PrivilegedAuditRejectionReason.unsignedCaller) {
      _ = try PrivilegedHelperAuditValidator(
        expectedTeamIdentifier: Self.validTeamID,
        verifier: unsignedVerifier
      ).verifyCaller(auditToken: token)
    }

    let adHoc = makeCallerIdentity(isAdHoc: true)
    #expect(throws: PrivilegedAuditRejectionReason.adHocSignedCaller) {
      _ = try PrivilegedHelperAuditValidator(
        expectedTeamIdentifier: Self.validTeamID,
        verifier: StubPrivilegedCallerVerifier { _, _ in adHoc }
      ).verifyCaller(auditToken: token)
    }

    let wrongBundle = makeCallerIdentity(bundleID: "com.evil.client")
    #expect(throws: PrivilegedAuditRejectionReason.bundleIdentifierMismatch) {
      _ = try PrivilegedHelperAuditValidator(
        expectedTeamIdentifier: Self.validTeamID,
        verifier: StubPrivilegedCallerVerifier { _, _ in wrongBundle }
      ).verifyCaller(auditToken: token)
    }

    let wrongTeam = makeCallerIdentity(teamID: "ZZZZZZZZZZ")
    #expect(throws: PrivilegedAuditRejectionReason.teamIdentifierMismatch) {
      _ = try PrivilegedHelperAuditValidator(
        expectedTeamIdentifier: Self.validTeamID,
        verifier: StubPrivilegedCallerVerifier { _, _ in wrongTeam }
      ).verifyCaller(auditToken: token)
    }

    let reqFailed = makeCallerIdentity(satisfiesRequirement: false)
    #expect(throws: PrivilegedAuditRejectionReason.designatedRequirementFailed) {
      _ = try PrivilegedHelperAuditValidator(
        expectedTeamIdentifier: Self.validTeamID,
        verifier: StubPrivilegedCallerVerifier { _, _ in reqFailed }
      ).verifyCaller(auditToken: token)
    }

    let validIdentity = makeCallerIdentity()
    let validVerifier = StubPrivilegedCallerVerifier { _, _ in validIdentity }
    for badSelfTeam in [nil, "", "SHORT", "A1B2C3D4E\"", "a1b2c3d4e5"] {
      #expect(throws: PrivilegedAuditRejectionReason.invalidHelperTeamID) {
        _ = try PrivilegedHelperAuditValidator(
          expectedTeamIdentifier: badSelfTeam,
          verifier: validVerifier
        ).verifyCaller(auditToken: token)
      }
    }
    #expect(validVerifier.capturedRequirements().isEmpty)

    let verified = try PrivilegedHelperAuditValidator(
      expectedTeamIdentifier: Self.validTeamID,
      verifier: validVerifier
    ).verifyCaller(auditToken: token)
    #expect(verified.bundleIdentifier == PrivilegedHelperConstants.appBundleIdentifier)
    #expect(verified.teamIdentifier == Self.validTeamID)
    let capturedReq = try #require(validVerifier.capturedRequirements().first)
    #expect(capturedReq.contains("identifier \"dev.ohmymac.app\""))
    #expect(capturedReq.contains("certificate leaf[subject.OU] = \"\(Self.validTeamID)\""))
    #expect(capturedReq.contains("field.1.2.840.113635.100.6.2.6"))
    #expect(capturedReq.contains("field.1.2.840.113635.100.6.13"))
  }

  /// 验证未签名构建自动进入 askpass 回退且已签名构建完整流转未注册、待批准、已启用与卸载状态。
  @Test("PrivilegedHelperManager enforces unsigned fallback and signed lifecycle transitions")
  func helperManagerStateMachineAndUnsignedFallback() async {
    let unsignedController = StubPrivilegedDaemonController(initialStatus: .notRegistered)
    let unsignedManager = await MainActor.run {
      PrivilegedHelperManager(
        codeSigningProbe: StubPrivilegedSigningProbe(snapshot: makeSigningSnapshot(signed: false)),
        daemonController: unsignedController
      )
    }
    #expect(
      await MainActor.run { unsignedManager.effectiveExecutionMode }
        == .askpassFallback(reason: .unsignedOrAdHocBuild)
    )
    #expect(await MainActor.run { !unsignedManager.canInstallHelper })
    #expect(await MainActor.run { !unsignedManager.registerHelper() })
    #expect(unsignedController.counts().register == 0)

    let missingPlistManager = await MainActor.run {
      PrivilegedHelperManager(
        codeSigningProbe: StubPrivilegedSigningProbe(
          snapshot: makeSigningSnapshot(signed: true, hasDaemonPlist: false)
        ),
        daemonController: StubPrivilegedDaemonController(initialStatus: .notRegistered)
      )
    }
    #expect(
      await MainActor.run { missingPlistManager.helperState }
        == .unsignedFallback(reason: .missingEmbeddedDaemonPlist)
    )

    let signedController = StubPrivilegedDaemonController(
      initialStatus: .notRegistered,
      postRegisterStatus: .requiresApproval
    )
    let signedManager = await MainActor.run {
      PrivilegedHelperManager(
        codeSigningProbe: StubPrivilegedSigningProbe(snapshot: makeSigningSnapshot(signed: true)),
        daemonController: signedController
      )
    }
    #expect(await MainActor.run { signedManager.helperState } == .notRegistered)
    #expect(await MainActor.run { signedManager.registerHelper() })
    #expect(await MainActor.run { signedManager.helperState } == .requiresApproval)

    signedController.setStatus(.enabled)
    await MainActor.run { signedManager.refreshStatus() }
    #expect(await MainActor.run { signedManager.helperState } == .active)
    #expect(await MainActor.run { signedManager.effectiveExecutionMode } == .privilegedXPCHelper)

    #expect(await MainActor.run { signedManager.unregisterHelper() })
    #expect(await MainActor.run { signedManager.helperState } == .notRegistered)
  }

  /// 验证路由器在已激活态直连 XPC、未签名或瞬态连接失败时无缝回退 askpass，且非法命令零执行阻断。
  @Test(
    "PrivilegedExecutionRouter routes XPC, recovers transient failures via askpass, and blocks invalid commands"
  )
  func executionRouterRoutingFallbackAndSecurityPriority() async throws {
    let unusedXPC = StubPrivilegedXPCTransport { _ in
      PrivilegedHelperCommandOutput(succeeded: true, detail: "unexpected")
    }
    let fallbackRouter = PrivilegedExecutionRouter(
      availability: StaticPrivilegedHelperAvailability(
        mode: .askpassFallback(reason: .unsignedOrAdHocBuild)
      ),
      xpcTransport: unusedXPC
    )
    let fallbackOutcome = try await fallbackRouter.execute(.flushDNS) { _ in
      PrivilegedHelperCommandOutput(succeeded: true, detail: "askpass-ok")
    }
    #expect(fallbackOutcome.routeUsed == .askpassFallback)
    #expect(fallbackOutcome.fallbackReason == .unsignedOrAdHocBuild)
    #expect(fallbackOutcome.output.detail == "askpass-ok")
    #expect(unusedXPC.recordedCommands().isEmpty)

    let activeXPC = StubPrivilegedXPCTransport { _ in
      PrivilegedHelperCommandOutput(succeeded: true, detail: "xpc-ok")
    }
    let activeRouter = PrivilegedExecutionRouter(
      availability: StaticPrivilegedHelperAvailability(mode: .privilegedXPCHelper),
      xpcTransport: activeXPC
    )
    let fallbackCounter = Mutex(0)
    let activeOutcome = try await activeRouter.execute(.purgeRAM) { _ in
      fallbackCounter.withLock { $0 += 1 }
      return PrivilegedHelperCommandOutput(succeeded: true, detail: "askpass-unused")
    }
    #expect(activeOutcome.routeUsed == .xpcHelper)
    #expect(activeOutcome.fallbackReason == nil)
    #expect(activeOutcome.output.detail == "xpc-ok")
    #expect(fallbackCounter.withLock { $0 } == 0)

    let transientFailXPC = StubPrivilegedXPCTransport { _ in
      throw PrivilegedXPCTransportError.connectionUnavailable("daemon restarting")
    }
    let resilientRouter = PrivilegedExecutionRouter(
      availability: StaticPrivilegedHelperAvailability(mode: .privilegedXPCHelper),
      xpcTransport: transientFailXPC
    )
    let resilientOutcome = try await resilientRouter.execute(.flushDNS) { _ in
      PrivilegedHelperCommandOutput(succeeded: true, detail: "fallback-recovered")
    }
    #expect(resilientOutcome.routeUsed == .askpassFallback)
    #expect(resilientOutcome.fallbackReason == .helperConnectionUnavailable)

    let rejectedXPC = StubPrivilegedXPCTransport { _ in
      throw PrivilegedXPCTransportError.remoteRejected("server-denied")
    }
    let strictRouter = PrivilegedExecutionRouter(
      availability: StaticPrivilegedHelperAvailability(mode: .privilegedXPCHelper),
      xpcTransport: rejectedXPC
    )
    await #expect(throws: PrivilegedRouterError.helperRejected("server-denied")) {
      _ = try await strictRouter.execute(.purgeRAM) { _ in
        PrivilegedHelperCommandOutput(succeeded: true)
      }
    }

    let guardedXPC = StubPrivilegedXPCTransport { _ in
      PrivilegedHelperCommandOutput(succeeded: true, detail: "must-not-run")
    }
    let guardedRouter = PrivilegedExecutionRouter(
      availability: StaticPrivilegedHelperAvailability(mode: .privilegedXPCHelper),
      xpcTransport: guardedXPC
    )
    let guardedFallbackCalls = Mutex(0)
    await #expect(throws: PrivilegedRouterError.validationRejected(.blockedSystemPath)) {
      _ = try await guardedRouter.execute(
        .trashRootOwnedPath(path: "/System/Library/CoreServices")
      ) { _ in
        guardedFallbackCalls.withLock { $0 += 1 }
        return PrivilegedHelperCommandOutput(succeeded: true)
      }
    }
    #expect(guardedXPC.recordedCommands().isEmpty)
    #expect(guardedFallbackCalls.withLock { $0 } == 0)
  }

  /// 验证 NSSecureCoding 回执对象可安全完成编码与解码往返并保留完整字段。
  @Test("PrivilegedHelperReply supports strict NSSecureCoding round-trip")
  func secureCodingReplyRoundTrip() throws {
    let original = PrivilegedHelperReply(
      succeeded: true,
      exitCode: 0,
      detail: "Trashed safely",
      trashedPath: "/var/root/.Trash/OhMyMacQuarantine/sample"
    )
    let archived = try NSKeyedArchiver.archivedData(
      withRootObject: original,
      requiringSecureCoding: true
    )
    let decoded = try NSKeyedUnarchiver.unarchivedObject(
      ofClass: PrivilegedHelperReply.self,
      from: archived
    )
    let reply = try #require(decoded)
    #expect(reply.succeeded)
    #expect(reply.exitCode == 0)
    #expect(reply.detail == original.detail)
    #expect(reply.trashedPath == original.trashedPath)
    #expect(reply.toCommandOutput().trashedPath == original.trashedPath)
  }
}
