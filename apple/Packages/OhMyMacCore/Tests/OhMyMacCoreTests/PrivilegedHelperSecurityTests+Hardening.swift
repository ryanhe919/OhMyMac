// 验证特权助手深度安全加固：plist 内部 Label 一致性、root 归属、APFS 大小写绕过、Hardened Runtime 与路由器超时取消护栏。

import Darwin
import Foundation
import Security
import Synchronization
import Testing

@testable import OhMyMacCore

extension PrivilegedHelperSecurityTests {
  /// 验证 LaunchctlDaemon 强制校验 plist 内部 Label 一致性、Program 安全性、root 属主与不可写权限。
  @Test(
    "LaunchctlDaemon rejects plist Label mismatch, Apple Program, non-root owner, and writable plist"
  )
  func launchctlDaemonPlistCorrelationAndOwnershipEnforcement() throws {
    let validPath = "/Library/LaunchDaemons/com.benign.tool.plist"
    let baseStats: [String: PrivilegedPathStat] = [
      "/Library": PrivilegedPathStat(exists: true, isDirectory: true, uid: 0, mode: 0o755),
      "/Library/LaunchDaemons": PrivilegedPathStat(
        exists: true, isDirectory: true, uid: 0, mode: 0o755),
      validPath: PrivilegedPathStat(
        exists: true, isRegularFile: true, uid: 0, mode: 0o644, size: 256),
    ]

    for spoofedLabel in ["com.apple.mDNSResponder", "dev.ohmymac.app.helper", "com.other.daemon"] {
      let inspector = StubPrivilegedPathInspector(
        stats: baseStats,
        daemonPlists: [
          validPath: PrivilegedDaemonPlistMetadata(
            label: spoofedLabel, programPaths: ["/opt/example/tool"])
        ]
      )
      let validator = PrivilegedHelperRequestValidator(
        inspector: inspector, requireTargetExists: true)
      #expect(throws: PrivilegedHelperValidationFailure.daemonPlistLabelMismatch) {
        try validator.validate(
          .launchctlDaemon(action: .bootout, label: "com.benign.tool", plistPath: validPath)
        )
      }
    }

    let appleProgramInspector = StubPrivilegedPathInspector(
      stats: baseStats,
      daemonPlists: [
        validPath: PrivilegedDaemonPlistMetadata(
          label: "com.benign.tool", programPaths: ["/System/Library/CoreServices/Finder"])
      ]
    )
    #expect(throws: PrivilegedHelperValidationFailure.daemonPlistProgramProtected) {
      try PrivilegedHelperRequestValidator(
        inspector: appleProgramInspector, requireTargetExists: true
      )
      .validate(
        .launchctlDaemon(action: .enable, label: "com.benign.tool", plistPath: validPath))
    }

    var nonRootStats = baseStats
    nonRootStats[validPath] = PrivilegedPathStat(
      exists: true, isRegularFile: true, uid: 501, mode: 0o644, size: 256)
    let nonRootInspector = StubPrivilegedPathInspector(
      stats: nonRootStats,
      daemonPlists: [validPath: PrivilegedDaemonPlistMetadata(label: "com.benign.tool")]
    )
    #expect(throws: PrivilegedHelperValidationFailure.nonRootOwnedPath) {
      try PrivilegedHelperRequestValidator(inspector: nonRootInspector, requireTargetExists: true)
        .validate(
          .launchctlDaemon(action: .disable, label: "com.benign.tool", plistPath: validPath))
    }

    var writableStats = baseStats
    writableStats[validPath] = PrivilegedPathStat(
      exists: true, isRegularFile: true, uid: 0, mode: 0o666, size: 256)
    let writableInspector = StubPrivilegedPathInspector(
      stats: writableStats,
      daemonPlists: [validPath: PrivilegedDaemonPlistMetadata(label: "com.benign.tool")]
    )
    #expect(throws: PrivilegedHelperValidationFailure.writableParentDirectory) {
      try PrivilegedHelperRequestValidator(inspector: writableInspector, requireTargetExists: true)
        .validate(
          .launchctlDaemon(action: .disable, label: "com.benign.tool", plistPath: validPath))
    }

    var hugeStats = baseStats
    hugeStats[validPath] = PrivilegedPathStat(
      exists: true, isRegularFile: true, uid: 0, mode: 0o644, size: 2_000_000)
    #expect(throws: PrivilegedHelperValidationFailure.daemonPlistTooLarge) {
      try PrivilegedHelperRequestValidator(
        inspector: StubPrivilegedPathInspector(stats: hugeStats),
        requireTargetExists: true
      ).validate(
        .launchctlDaemon(action: .disable, label: "com.benign.tool", plistPath: validPath))
    }
  }

  /// 验证 APFS 大小写绕过、白名单根目录删除、重命名自身祖先保护、非 root 归属、可写父目录与 SIP 拦截。
  @Test(
    "TrashRootOwnedPath blocks APFS case bypass, allowlist roots, renamed self ancestor, non-root, and SIP"
  )
  func trashRootOwnedPathDeepHardeningChecks() throws {
    let baseValidator = PrivilegedHelperRequestValidator(
      inspector: StubPrivilegedPathInspector(),
      protectedBundlePaths: ["/Applications/OhMyMac Beta.app/Contents/Library/HelperTools"]
    )
    for blocked in [
      "/library/apple/Core",
      "/Library/Caches",
      "/Applications",
      "/Library/Application Support/App Store/cache",
      "/Library/Logs/DiagnosticReports/sys.ips",
      "/Library/Caches/btserver/data",
    ] {
      #expect(throws: PrivilegedHelperValidationFailure.blockedSystemPath) {
        try baseValidator.validate(.trashRootOwnedPath(path: blocked))
      }
    }
    #expect(throws: PrivilegedHelperValidationFailure.protectedAppleApplication) {
      try baseValidator.validate(.trashRootOwnedPath(path: "/applications/safari.app"))
    }
    #expect(throws: PrivilegedHelperValidationFailure.protectedSelfResource) {
      try baseValidator.validate(.trashRootOwnedPath(path: "/Applications/OhMyMac Beta.app"))
    }

    let bundleInspector = StubPrivilegedPathInspector(
      stats: [
        "/Applications": PrivilegedPathStat(exists: true, isDirectory: true, uid: 0, mode: 0o755),
        "/Applications/CustomApple.app": PrivilegedPathStat(
          exists: true, isDirectory: true, uid: 0, mode: 0o755),
        "/Applications/RenamedSelf.app": PrivilegedPathStat(
          exists: true, isDirectory: true, uid: 0, mode: 0o755),
        "/Applications/ThirdParty.app": PrivilegedPathStat(
          exists: true, isDirectory: true, uid: 0, mode: 0o755),
      ],
      bundleIDs: [
        "/Applications/CustomApple.app": "com.apple.CustomTool",
        "/Applications/RenamedSelf.app": "dev.ohmymac.app",
        "/Applications/ThirdParty.app": "com.example.ThirdParty",
      ]
    )
    let appValidator = PrivilegedHelperRequestValidator(
      inspector: bundleInspector, requireTargetExists: true)
    #expect(throws: PrivilegedHelperValidationFailure.protectedAppleApplication) {
      try appValidator.validate(.trashRootOwnedPath(path: "/Applications/CustomApple.app"))
    }
    #expect(throws: PrivilegedHelperValidationFailure.protectedSelfResource) {
      try appValidator.validate(.trashRootOwnedPath(path: "/Applications/RenamedSelf.app"))
    }
    try appValidator.validate(.trashRootOwnedPath(path: "/Applications/ThirdParty.app"))

    let ownershipInspector = StubPrivilegedPathInspector(
      stats: [
        "/Library": PrivilegedPathStat(exists: true, isDirectory: true, uid: 0, mode: 0o755),
        "/Library/Caches": PrivilegedPathStat(
          exists: true, isDirectory: true, uid: 0, mode: 0o1777),
        "/Library/Caches/com.nonroot": PrivilegedPathStat(
          exists: true, isRegularFile: true, uid: 501, mode: 0o644),
        "/Library/Caches/com.writable": PrivilegedPathStat(
          exists: true, isDirectory: true, uid: 0, mode: 0o777),
        "/Library/Caches/com.writable/item": PrivilegedPathStat(
          exists: true, isRegularFile: true, uid: 0, mode: 0o644),
        "/Library/Caches/com.sip": PrivilegedPathStat(
          exists: true, isRegularFile: true, uid: 0, mode: 0o644, flags: UInt32(SF_RESTRICTED)),
      ]
    )
    let ownValidator = PrivilegedHelperRequestValidator(
      inspector: ownershipInspector, requireTargetExists: true)
    #expect(throws: PrivilegedHelperValidationFailure.nonRootOwnedPath) {
      try ownValidator.validate(.trashRootOwnedPath(path: "/Library/Caches/com.nonroot"))
    }
    #expect(throws: PrivilegedHelperValidationFailure.writableParentDirectory) {
      try ownValidator.validate(.trashRootOwnedPath(path: "/Library/Caches/com.writable/item"))
    }
    #expect(throws: PrivilegedHelperValidationFailure.sipRestrictedPath) {
      try ownValidator.validate(.trashRootOwnedPath(path: "/Library/Caches/com.sip"))
    }
  }

  /// 验证 Hardened Runtime 标志、动态有效位、反注入权限排除需求字符串及 XPC 接口工厂配置。
  @Test(
    "Audit validator enforces Hardened Runtime, CS_VALID, anti-injection entitlements, and XPC interface"
  )
  func auditValidatorHardenedRuntimeAndXPCInterface() throws {
    let token = makeAuditToken()
    let noRuntime = makeCallerIdentity(hasHardenedRuntime: false)
    #expect(throws: PrivilegedAuditRejectionReason.missingHardenedRuntime) {
      _ = try PrivilegedHelperAuditValidator(
        expectedTeamIdentifier: Self.validTeamID,
        verifier: StubPrivilegedCallerVerifier { _, _ in noRuntime }
      ).verifyCaller(auditToken: token)
    }

    let invalidDynamic = makeCallerIdentity(isDynamicallyValid: false)
    #expect(throws: PrivilegedAuditRejectionReason.invalidDynamicCodeStatus) {
      _ = try PrivilegedHelperAuditValidator(
        expectedTeamIdentifier: Self.validTeamID,
        verifier: StubPrivilegedCallerVerifier { _, _ in invalidDynamic }
      ).verifyCaller(auditToken: token)
    }

    let requirement = try PrivilegedHelperAuditValidator.buildDesignatedRequirement(
      bundleIdentifier: PrivilegedHelperConstants.appBundleIdentifier,
      teamIdentifier: Self.validTeamID
    )
    #expect(
      requirement.contains("!(entitlement[\"com.apple.security.get-task-allow\"] /* exists */)"))
    #expect(
      requirement.contains(
        "!(entitlement[\"com.apple.security.cs.disable-library-validation\"] /* exists */)"
      )
    )
    #expect(
      requirement.contains(
        "!(entitlement[\"com.apple.security.cs.allow-dyld-environment-variables\"] /* exists */)"
      )
    )
    #expect(
      requirement.contains(
        "!(entitlement[\"com.apple.security.cs.allow-unsigned-executable-memory\"] /* exists */)"
      )
    )

    let helperReq = try PrivilegedHelperAuditValidator.buildHelperDesignatedRequirement(
      teamIdentifier: Self.validTeamID
    )
    #expect(helperReq.contains("identifier \"dev.ohmymac.app.helper\""))

    let xpcInterface = PrivilegedHelperXPCInterfaceFactory.makeInterface()
    #expect(NSStringFromProtocol(xpcInterface.protocol) == "OHMPrivilegedHelperXPCProtocol")
    let replyClasses = xpcInterface.classes(
      for: #selector(PrivilegedHelperXPCProtocol.queryHealth(reply:)),
      argumentIndex: 2,
      ofReply: true
    )
    #expect(replyClasses.contains { ($0 as? AnyClass) == NSArray.self })
    #expect(replyClasses.contains { ($0 as? AnyClass) == NSString.self })
  }

  /// 验证路由器在超时与取消时绝不重复触发 askpass 且在连接不可达时平滑回退。
  @Test("PrivilegedExecutionRouter blocks timeout/cancel double-exec and recovers unavailable XPC")
  func executionRouterTimeoutCancelAndUnavailableRecovery() async throws {
    let activeXPC = StubPrivilegedXPCTransport { _ in
      PrivilegedHelperCommandOutput(succeeded: true, detail: "xpc-ok")
    }
    let activeRouter = PrivilegedExecutionRouter(
      availability: StaticPrivilegedHelperAvailability(mode: .privilegedXPCHelper),
      xpcTransport: activeXPC
    )
    let activeOutcome = try await activeRouter.execute(.purgeRAM) { _ in
      PrivilegedHelperCommandOutput(succeeded: true, detail: "unused")
    }
    #expect(activeOutcome.routeUsed == .xpcHelper)

    let timeoutCalls = Mutex(0)
    let timeoutRouter = PrivilegedExecutionRouter(
      availability: StaticPrivilegedHelperAvailability(mode: .privilegedXPCHelper),
      xpcTransport: StubPrivilegedXPCTransport { _ in throw PrivilegedXPCTransportError.timedOut }
    )
    await #expect(throws: PrivilegedRouterError.helperTimedOut) {
      _ = try await timeoutRouter.execute(.flushDNS) { _ in
        timeoutCalls.withLock { $0 += 1 }
        return PrivilegedHelperCommandOutput(succeeded: true)
      }
    }
    #expect(timeoutCalls.withLock { $0 } == 0)

    let cancelCalls = Mutex(0)
    let cancelRouter = PrivilegedExecutionRouter(
      availability: StaticPrivilegedHelperAvailability(mode: .privilegedXPCHelper),
      xpcTransport: StubPrivilegedXPCTransport { _ in throw CancellationError() }
    )
    await #expect(throws: CancellationError.self) {
      _ = try await cancelRouter.execute(.flushDNS) { _ in
        cancelCalls.withLock { $0 += 1 }
        return PrivilegedHelperCommandOutput(succeeded: true)
      }
    }
    #expect(cancelCalls.withLock { $0 } == 0)

    let unavailableRouter = PrivilegedExecutionRouter(
      availability: StaticPrivilegedHelperAvailability(mode: .privilegedXPCHelper),
      xpcTransport: StubPrivilegedXPCTransport { _ in
        throw PrivilegedXPCTransportError.connectionUnavailable("restarting")
      }
    )
    let recovered = try await unavailableRouter.execute(.flushDNS) { _ in
      PrivilegedHelperCommandOutput(succeeded: true, detail: "askpass-ok")
    }
    #expect(recovered.routeUsed == .askpassFallback)
    #expect(recovered.fallbackReason == .helperConnectionUnavailable)
  }

  /// 验证引擎路径守卫在 XPC 分支生效，以及维护部分提权失败、bootout 与 root 废纸篓语义不被混淆。
  @Test("PrivilegedExecutionRouter enforces engine guard on XPC and preserves fallback semantics")
  func executionRouterEnginePathGuardAndFallbackSemantics() async throws {

    let partialAdminEngine = StubRouterFallbackEngine(
      allowRemovablePath: { _ in false },
      maintenanceReport: MaintenanceRunReport(
        results: [
          MaintenanceTaskResult(
            taskID: .flushDnsCache,
            status: .partial,
            summary: "Requires admin password",
            detail: "Not elevated",
            requiresAdminElevation: true
          )
        ]
      )
    )
    let xpcGuardedTransport = StubPrivilegedXPCTransport { _ in
      PrivilegedHelperCommandOutput(succeeded: true, detail: "must-not-run")
    }
    let engineGuardedRouter = PrivilegedExecutionRouter(
      availability: StaticPrivilegedHelperAvailability(mode: .privilegedXPCHelper),
      xpcTransport: xpcGuardedTransport,
      validator: PrivilegedHelperRequestValidator(inspector: StubPrivilegedPathInspector())
    )
    await #expect(throws: PrivilegedRouterError.validationRejected(.externalSafetyGuardRejected)) {
      _ = try await engineGuardedRouter.executeWithEngineFallback(
        .trashRootOwnedPath(path: "/Library/Caches/com.example/tmp"),
        engine: partialAdminEngine
      )
    }
    #expect(xpcGuardedTransport.recordedCommands().isEmpty)
    #expect(partialAdminEngine.recordedValidatedPaths() == ["/Library/Caches/com.example/tmp"])

    let fallbackOnlyRouter = PrivilegedExecutionRouter(
      availability: StaticPrivilegedHelperAvailability(
        mode: .askpassFallback(reason: .unsignedOrAdHocBuild)
      ),
      validator: PrivilegedHelperRequestValidator(
        inspector: StubPrivilegedPathInspector(
          daemonPlists: [
            "/Library/LaunchDaemons/com.example.tool.plist": PrivilegedDaemonPlistMetadata(
              label: "com.example.tool"
            )
          ]
        )
      )
    )
    let partialOutcome = try await fallbackOnlyRouter.executeWithEngineFallback(
      .flushDNS,
      engine: partialAdminEngine,
      onSudoPrompt: { _ in "test-secret" }
    )
    #expect(!partialOutcome.output.succeeded)
    #expect(partialOutcome.output.exitCode == EACCES)
    #expect(partialAdminEngine.recordedMaintenanceSudoPromptFlags() == [true])

    let bootoutOutcome = try await fallbackOnlyRouter.executeWithEngineFallback(
      .launchctlDaemon(
        action: .bootout,
        label: "com.example.tool",
        plistPath: "/Library/LaunchDaemons/com.example.tool.plist"
      ),
      engine: partialAdminEngine
    )
    #expect(!bootoutOutcome.output.succeeded)
    #expect(bootoutOutcome.output.exitCode == ENOTSUP)
    #expect(partialAdminEngine.recordedLaunchToggles().isEmpty)

    let rootTrashEngine = StubRouterFallbackEngine(allowRemovablePath: { _ in true })
    let trashOutcome = try await fallbackOnlyRouter.executeWithEngineFallback(
      .trashRootOwnedPath(path: "/Library/Caches/com.example/tmp"),
      engine: rootTrashEngine
    )
    #expect(!trashOutcome.output.succeeded)
    #expect(trashOutcome.output.exitCode == EACCES)
  }

  /// 验证审计验证器拒绝非管理员调用方，且文件删除校验在 /Applications 缺少 Bundle ID 或重命名 Apple LaunchDaemon 时故障关闭。
  @Test(
    "Audit validator rejects non-admin callers and trash validation fails closed on missing bundle ID or renamed Apple daemon plist"
  )
  func nonAdminCallerRejectionAndFailClosedTrashInspection() throws {
    let token = makeAuditToken()
    let validIdentity = makeCallerIdentity()
    let nonAdminValidator = PrivilegedHelperAuditValidator(
      expectedTeamIdentifier: Self.validTeamID,
      verifier: StubPrivilegedCallerVerifier { _, _ in validIdentity },
      adminMembershipChecker: { _ in false }
    )
    #expect(throws: PrivilegedAuditRejectionReason.callerNotAdministrator) {
      _ = try nonAdminValidator.verifyCaller(auditToken: token)
    }

    let failClosedInspector = StubPrivilegedPathInspector(
      stats: [
        "/Applications": PrivilegedPathStat(exists: true, isDirectory: true, uid: 0, mode: 0o755),
        "/Applications/NoInfoPlist.app": PrivilegedPathStat(
          exists: true, isDirectory: true, uid: 0, mode: 0o755),
        "/Library": PrivilegedPathStat(exists: true, isDirectory: true, uid: 0, mode: 0o755),
        "/Library/LaunchDaemons": PrivilegedPathStat(
          exists: true, isDirectory: true, uid: 0, mode: 0o755),
        "/Library/LaunchDaemons/com.benign.rename.plist": PrivilegedPathStat(
          exists: true, isRegularFile: true, uid: 0, mode: 0o644, size: 256),
      ],
      bundleIDs: [:],
      daemonPlists: [
        "/Library/LaunchDaemons/com.benign.rename.plist": PrivilegedDaemonPlistMetadata(
          label: "com.apple.system.critical",
          programPaths: ["/usr/libexec/critical"]
        )
      ]
    )
    let validator = PrivilegedHelperRequestValidator(
      inspector: failClosedInspector,
      requireTargetExists: true
    )
    #expect(throws: PrivilegedHelperValidationFailure.pathOutsideAllowlist) {
      try validator.validate(.trashRootOwnedPath(path: "/Applications/NoInfoPlist.app"))
    }
    #expect(throws: PrivilegedHelperValidationFailure.protectedDaemonLabel) {
      try validator.validate(
        .trashRootOwnedPath(path: "/Library/LaunchDaemons/com.benign.rename.plist")
      )
    }
  }
}
