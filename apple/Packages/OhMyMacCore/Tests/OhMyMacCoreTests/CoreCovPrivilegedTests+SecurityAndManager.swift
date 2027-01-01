// 覆盖特权助手管理器、签名探测器、SMAppService 控制器、审计鉴权器与请求校验策略的边界与负例测试。

import AppKit
import Darwin
import Foundation
import Security
import ServiceManagement
import Synchronization
import Testing

@testable import OhMyMacCore

/// 可控失败与挂起门控的守护进程测试控制器，用于验证同步/异步失败、忙碌重入拦截与状态流转。
private final class ControlledDaemonStub: PrivilegedDaemonServiceControlling, @unchecked Sendable {
  /// 模拟系统注册或卸载失败的错误类型。
  struct OpError: LocalizedError {
    let message: String
    var errorDescription: String? { message }
  }

  private let lock = NSLock()
  private var status: PrivilegedDaemonServiceStatus
  private var registerError: String?
  private var unregisterError: String?
  private var openSettingsCalls = 0
  private var blockSemaphore: DispatchSemaphore?
  private var onEnterStatus: (@Sendable () -> Void)?

  /// 使用初始状态初始化可控守护进程测试桩。
  init(status: PrivilegedDaemonServiceStatus) {
    self.status = status
  }

  /// 配置注册与卸载操作的模拟错误及可选阻塞门控回调。
  func configure(
    status: PrivilegedDaemonServiceStatus? = nil,
    registerError: String? = nil,
    unregisterError: String? = nil,
    blockSemaphore: DispatchSemaphore? = nil,
    onEnterStatus: (@Sendable () -> Void)? = nil
  ) {
    lock.withLock {
      if let status { self.status = status }
      self.registerError = registerError
      self.unregisterError = unregisterError
      self.blockSemaphore = blockSemaphore
      self.onEnterStatus = onEnterStatus
    }
  }

  /// 返回记录的系统设置面板打开次数。
  func openSettingsCount() -> Int {
    lock.withLock { openSettingsCalls }
  }

  /// 读取当前模拟状态并在配置阻塞门控时挂起以测试 isBusy 重入防护。
  func currentStatus() -> PrivilegedDaemonServiceStatus {
    let (entered, blocker) = lock.withLock { () -> ((@Sendable () -> Void)?, DispatchSemaphore?) in
      let hook = onEnterStatus
      onEnterStatus = nil
      return (hook, blockSemaphore)
    }
    entered?()
    blocker?.wait()
    return lock.withLock { status }
  }

  /// 模拟注册操作并在配置错误时抛出。
  func register() throws {
    let err = lock.withLock { () -> String? in
      if let registerError { return registerError }
      status = .requiresApproval
      return nil
    }
    if let err { throw OpError(message: err) }
  }

  /// 模拟卸载操作并在配置错误时抛出。
  func unregister() throws {
    let err = lock.withLock { () -> String? in
      if let unregisterError { return unregisterError }
      status = .notRegistered
      return nil
    }
    if let err { throw OpError(message: err) }
  }

  /// 记录打开登录项设置调用次数而不触发真实系统应用。
  @MainActor
  func openLoginItemsSettings() {
    lock.withLock { openSettingsCalls += 1 }
  }
}

/// 覆盖特权助手管理器、SMAppService 映射、审计鉴权与 POSIX/策略请求校验器的完整边界测试套件。
@Suite("CoreCov: Privileged Manager, Audit & Validator Boundaries")
struct CoreCovPrivilegedSecurityAndManagerTests {
  private static let validTeamID = "A1B2C3D4E5"  // 测试用合规 10 位 Apple Developer Team ID

  /// 读取当前测试进程真实的 Mach audit_token_t 以便安全只读验证 SecurityFrameworkCallerVerifier。
  private static func currentProcessAuditToken() -> audit_token_t? {
    var token = audit_token_t()
    var count = mach_msg_type_number_t(
      MemoryLayout<audit_token_t>.size / MemoryLayout<natural_t>.size
    )
    let kr = withUnsafeMutablePointer(to: &token) { ptr in
      ptr.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { intPtr in
        task_info(mach_task_self_, task_flavor_t(TASK_AUDIT_TOKEN), intPtr, &count)
      }
    }
    return kr == KERN_SUCCESS ? token : nil
  }

  /// 验证 AppCodeSigningProbe 在缺失资源、无签名信息、无效要求与合法 Developer ID 下的全部分支。
  @Test("AppCodeSigningProbe inspects bundle resources, nil signing info, and Developer ID checks")
  func appCodeSigningProbeChecksBundleAndSigningBranches() throws {
    let tmpApp = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-probe-\(UUID().uuidString).app", isDirectory: true)
    let plistURL = tmpApp.appendingPathComponent(PrivilegedHelperConstants.daemonPlistRelativePath)
    let helperURL = tmpApp.appendingPathComponent(
      PrivilegedHelperConstants.helperBinaryRelativePath)
    try FileManager.default.createDirectory(
      at: plistURL.deletingLastPathComponent(), withIntermediateDirectories: true
    )
    try FileManager.default.createDirectory(
      at: helperURL.deletingLastPathComponent(), withIntermediateDirectories: true
    )
    defer { try? FileManager.default.removeItem(at: tmpApp) }

    let emptyProbe = AppCodeSigningProbe(bundleURL: tmpApp)
    let emptySnap = emptyProbe.probeCurrentApp()
    #expect(!emptySnap.hasEmbeddedDaemonPlist)
    #expect(!emptySnap.hasEmbeddedHelperBinary)
    #expect(!emptySnap.isSignedWithDeveloperID)

    try Data("plist".utf8).write(to: plistURL)
    try Data("#!/bin/sh\n".utf8).write(to: helperURL)
    try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: helperURL.path)

    let nilSigningProbe = AppCodeSigningProbe(
      bundleURL: tmpApp,
      signingInfoProvider: { nil },
      validityChecker: { _, _ in true }
    )
    let nilSnap = nilSigningProbe.probeCurrentApp()
    #expect(nilSnap.hasEmbeddedDaemonPlist)
    #expect(nilSnap.hasEmbeddedHelperBinary)
    #expect(!nilSnap.isSignedWithDeveloperID)

    let devIDInfo = CurrentProcessCodeSigningInfo(
      bundleIdentifier: PrivilegedHelperConstants.appBundleIdentifier,
      teamIdentifier: Self.validTeamID,
      signingFlags: SecCodeSignatureFlags.runtime.rawValue,
      isAdHocSigned: false,
      hasHardenedRuntime: true,
      isDynamicallyValid: true
    )
    let validDevProbe = AppCodeSigningProbe(
      bundleURL: tmpApp,
      signingInfoProvider: {
        var selfCode: SecCode?
        guard SecCodeCopySelf([], &selfCode) == errSecSuccess, let resolved = selfCode else {
          return nil
        }
        return (resolved, devIDInfo)
      },
      validityChecker: { _, _ in true }
    )
    let validSnap = validDevProbe.probeCurrentApp()
    #expect(validSnap.isSignedWithDeveloperID)
    #expect(validSnap.isHelperRegistrationEligible)

    let failingValidityProbe = AppCodeSigningProbe(
      bundleURL: tmpApp,
      signingInfoProvider: {
        var selfCode: SecCode?
        guard SecCodeCopySelf([], &selfCode) == errSecSuccess, let resolved = selfCode else {
          return nil
        }
        return (resolved, devIDInfo)
      },
      validityChecker: { _, _ in false }
    )
    #expect(!failingValidityProbe.probeCurrentApp().isSignedWithDeveloperID)
  }

  /// 验证 SMAppService 控制器注入闭环、状态映射枚举与全部回退文案本地化。
  @Test("SMAppServicePrivilegedDaemonController maps all statuses and delegates actions safely")
  @MainActor
  func smAppServiceControllerAndFallbackSummaries() throws {
    #expect(SMAppServicePrivilegedDaemonController.mapServiceStatus(.enabled) == .enabled)
    #expect(
      SMAppServicePrivilegedDaemonController.mapServiceStatus(.requiresApproval)
        == .requiresApproval
    )
    #expect(
      SMAppServicePrivilegedDaemonController.mapServiceStatus(.notRegistered) == .notRegistered
    )
    #expect(SMAppServicePrivilegedDaemonController.mapServiceStatus(.notFound) == .notFound)

    let flags = Mutex<(reg: Int, unreg: Int, open: Int)>((0, 0, 0))
    let controller = SMAppServicePrivilegedDaemonController(
      statusProvider: { .requiresApproval },
      registerAction: { flags.withLock { $0.reg += 1 } },
      unregisterAction: { flags.withLock { $0.unreg += 1 } },
      openSettingsAction: { flags.withLock { $0.open += 1 } }
    )
    #expect(controller.currentStatus() == .requiresApproval)
    try controller.register()
    try controller.unregister()
    controller.openLoginItemsSettings()
    let counts = flags.withLock { $0 }
    #expect(counts.reg == 1 && counts.unreg == 1 && counts.open == 1)

    for reason in PrivilegedFallbackReason.allCases {
      let zh = LocalizationStore.shared.withTemporaryLanguage(.chineseSimplified) {
        reason.localizedSummary
      }
      let en = LocalizationStore.shared.withTemporaryLanguage(.english) {
        reason.localizedSummary
      }
      #expect(!zh.isEmpty && !en.isEmpty)
    }
    #expect(PrivilegedExecutionMode.privilegedXPCHelper.isXPCHelperActive)
    #expect(!PrivilegedExecutionMode.askpassFallback(reason: .serviceNotFound).isXPCHelperActive)
  }

  /// 验证 PrivilegedHelperManager 的同步/异步错误、激活观察者注销、isBusy 防重入、卸载状态与 resolveState 边界。
  @Test(
    "PrivilegedHelperManager covers sync/async failures, activation observer, busy guard, and states"
  )
  @MainActor
  func helperManagerCoversErrorsBusyGuardAndObservers() async {
    let signedSnap = AppCodeSigningSnapshot(
      isSignedWithDeveloperID: true,
      isAdHocSigned: false,
      teamID: Self.validTeamID,
      bundleIdentifier: PrivilegedHelperConstants.appBundleIdentifier,
      hasEmbeddedDaemonPlist: true,
      hasEmbeddedHelperBinary: true
    )
    #expect(
      PrivilegedHelperManager.resolveState(signing: signedSnap, daemon: .notFound)
        == .unsignedFallback(reason: .serviceNotFound)
    )
    #expect(
      PrivilegedHelperManager.resolveState(signing: signedSnap, daemon: .unavailable)
        == .unsignedFallback(reason: .serviceNotFound)
    )

    let controller = ControlledDaemonStub(status: .notRegistered)
    let manager = PrivilegedHelperManager(
      codeSigningProbe: StubPrivilegedSigningProbe(snapshot: signedSnap),
      daemonController: controller,
      observeAppActivation: true
    )
    #expect(manager.canInstallHelper)
    #expect(!manager.canUninstallHelper)

    controller.configure(registerError: "btm-denied")
    #expect(!manager.registerHelper())
    #expect(manager.lastActionError?.contains("btm-denied") == true)

    controller.configure(status: .enabled, registerError: nil, unregisterError: nil)
    manager.refreshStatus()
    #expect(manager.helperState == .active)
    #expect(manager.lastActionError == nil)
    #expect(manager.canUninstallHelper)

    controller.configure(status: .requiresApproval, unregisterError: "cannot-unload")
    #expect(!manager.unregisterHelper())
    #expect(manager.lastActionError?.contains("cannot-unload") == true)
    controller.configure(status: .enabled, unregisterError: "cannot-unload")
    #expect(!(await manager.unregisterHelperAsync()))
    #expect(manager.lastActionError?.contains("cannot-unload") == true)

    controller.configure(unregisterError: nil)
    #expect(manager.unregisterHelper())
    #expect(manager.helperState == .notRegistered)

    manager.openLoginItemsSettings()
    #expect(controller.openSettingsCount() == 1)

    let unsignedManager = PrivilegedHelperManager(
      codeSigningProbe: StubPrivilegedSigningProbe(
        snapshot: AppCodeSigningSnapshot(
          isSignedWithDeveloperID: false,
          isAdHocSigned: true,
          teamID: nil,
          bundleIdentifier: nil,
          hasEmbeddedDaemonPlist: false,
          hasEmbeddedHelperBinary: false
        )
      ),
      daemonController: controller,
      observeAppActivation: false
    )
    #expect(!(await unsignedManager.registerHelperAsync()))
    #expect(unsignedManager.lastActionError != nil)

    let release = DispatchSemaphore(value: 0)
    var firstRefresh: Task<Void, Never>?
    await withCheckedContinuation { continuation in
      controller.configure(
        status: .enabled,
        blockSemaphore: release,
        onEnterStatus: { continuation.resume() }
      )
      firstRefresh = Task { @MainActor in
        await manager.refreshStatusAsync()
      }
    }
    #expect(manager.isBusy)
    await manager.refreshStatusAsync()
    #expect(!(await manager.registerHelperAsync()))
    #expect(!(await manager.unregisterHelperAsync()))
    controller.configure(blockSemaphore: nil, onEnterStatus: nil)
    release.signal()
    await firstRefresh?.value
    #expect(!manager.isBusy)

    NotificationCenter.default.post(name: NSApplication.didBecomeActiveNotification, object: nil)
    await Task.yield()
  }

  /// 验证 SecurityFrameworkCallerVerifier、管理员 UID 探测、forCurrentProcess 与缺失 Bundle ID 拦截。
  @Test(
    "PrivilegedHelperAuditValidator exercises SecurityFrameworkCallerVerifier and membership checks"
  )
  func auditValidatorSecurityFrameworkAndMembershipChecks() throws {
    #expect(PrivilegedHelperAuditValidator.isAdministratorUID(0))
    _ = PrivilegedHelperAuditValidator.isAdministratorUID(getuid())
    #expect(!PrivilegedHelperAuditValidator.isAdministratorUID(UInt32.max - 1))

    let currentValidator = PrivilegedHelperAuditValidator.forCurrentProcess()
    #expect(
      currentValidator.expectedBundleIdentifier == PrivilegedHelperConstants.appBundleIdentifier)
    _ = PrivilegedHelperAuditValidator.copyCurrentProcessSigningInfo()
    _ = PrivilegedHelperAuditValidator.currentProcessTeamIdentifier()

    let verifier = SecurityFrameworkCallerVerifier()
    if let realToken = Self.currentProcessAuditToken() {
      let validReq = "anchor apple generic"
      let inspected = try verifier.inspectCaller(
        auditToken: realToken,
        requirementString: validReq
      )
      #expect(inspected.auditPID == getpid())

      #expect(throws: PrivilegedAuditRejectionReason.securityFrameworkFailure) {
        _ = try verifier.inspectCaller(
          auditToken: realToken,
          requirementString: "invalid @@@ syntax"
        )
      }
    }

    var bogusToken = audit_token_t()
    bogusToken.val.5 = UInt32(999_999)
    #expect(throws: PrivilegedAuditRejectionReason.self) {
      _ = try verifier.inspectCaller(
        auditToken: bogusToken,
        requirementString: "anchor apple generic"
      )
    }

    let missingBundleIdentity = PrivilegedCallerSigningIdentity(
      bundleIdentifier: nil,
      teamIdentifier: Self.validTeamID,
      signingFlags: SecCodeSignatureFlags.runtime.rawValue,
      isAdHocSigned: false,
      hasHardenedRuntime: true,
      isDynamicallyValid: true,
      satisfiesDesignatedRequirement: true,
      auditPID: 100
    )
    let validator = PrivilegedHelperAuditValidator(
      expectedTeamIdentifier: Self.validTeamID,
      verifier: StubPrivilegedCallerVerifier { _, _ in missingBundleIdentity },
      adminMembershipChecker: { _ in true }
    )
    #expect(throws: PrivilegedAuditRejectionReason.unsignedCaller) {
      _ = try validator.verifyCaller(auditToken: bogusToken)
    }
  }

  /// 验证 POSIXPrivilegedPathInspector 有界读取与请求校验策略的全部剩余边界条件。
  @Test(
    "POSIXPrivilegedPathInspector and RequestValidator cover bounded reads and policy edge cases")
  func posixInspectorAndRequestValidatorEdgeCases() throws {
    let tmpDir = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-priv-val-\(UUID().uuidString)", isDirectory: true)
    let resolvedRoot: URL
    if let rp = Darwin.realpath(FileManager.default.temporaryDirectory.path, nil) {
      let base = String(cString: rp)
      Darwin.free(rp)
      resolvedRoot = URL(fileURLWithPath: base, isDirectory: true)
        .appendingPathComponent("omm-priv-val-\(UUID().uuidString)", isDirectory: true)
    } else {
      resolvedRoot = tmpDir
    }
    let appContents = resolvedRoot.appendingPathComponent("Demo.app/Contents", isDirectory: true)
    try FileManager.default.createDirectory(at: appContents, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: resolvedRoot) }

    let infoPlistData = try PropertyListSerialization.data(
      fromPropertyList: ["CFBundleIdentifier": "com.example.demo"],
      format: .xml,
      options: 0
    )
    try infoPlistData.write(to: appContents.appendingPathComponent("Info.plist"))

    let inspector = POSIXPrivilegedPathInspector()
    #expect(
      inspector.appBundleIdentifier(at: resolvedRoot.appendingPathComponent("Demo.app").path)
        == "com.example.demo"
    )
    #expect(
      inspector.appBundleIdentifier(at: resolvedRoot.appendingPathComponent("Missing.app").path)
        == nil)

    let plistWithProgram = resolvedRoot.appendingPathComponent("prog.plist")
    let progData = try PropertyListSerialization.data(
      fromPropertyList: [
        "Label": "com.example.prog",
        "Program": "/opt/demo/bin",
        "BundleProgram": "/opt/demo/bundle",
        "ProgramArguments": ["/opt/demo/arg0"],
      ],
      format: .xml,
      options: 0
    )
    try progData.write(to: plistWithProgram)
    let meta = try #require(inspector.inspectDaemonPlist(at: plistWithProgram.path))
    #expect(meta.isValidFormat && meta.label == "com.example.prog")
    #expect(meta.programPaths.count == 3)

    let corruptPlist = resolvedRoot.appendingPathComponent("corrupt.plist")
    try Data("not-valid-plist".utf8).write(to: corruptPlist)
    let corruptMeta = try #require(inspector.inspectDaemonPlist(at: corruptPlist.path))
    #expect(!corruptMeta.isValidFormat)
    #expect(
      inspector.inspectDaemonPlist(at: resolvedRoot.appendingPathComponent("none.plist").path)
        == nil)

    let relRead = POSIXPrivilegedPathInspector.readBoundedRegularFile(
      relativePath: "Demo.app/Contents/Info.plist",
      insideDirectory: resolvedRoot.path,
      maxBytes: 65_536
    )
    #expect(relRead != nil)
    #expect(
      POSIXPrivilegedPathInspector.readBoundedRegularFile(
        relativePath: "/abs/path", insideDirectory: resolvedRoot.path, maxBytes: 1024
      ) == nil
    )
    #expect(
      POSIXPrivilegedPathInspector.readBoundedRegularFile(
        relativePath: "../escape", insideDirectory: resolvedRoot.path, maxBytes: 1024
      ) == nil
    )
    #expect(
      POSIXPrivilegedPathInspector.readBoundedRegularFile(
        relativePath: "Demo.app/Contents/Info.plist", insideDirectory: resolvedRoot.path,
        maxBytes: 4
      ) == nil
    )

    try verifyRequestValidatorPolicyBranches()
  }

  /// 验证请求校验器的路径语法、根目录标准化、外置路径守卫异常、Preferences/LaunchAgents/LaunchDaemons 分支。
  private func verifyRequestValidatorPolicyBranches() throws {
    #expect(PrivilegedHelperRequestValidator.normalizeRootPrefix("/") == "")
    #expect(PrivilegedHelperRequestValidator.normalizeRootPrefix("/tmp/root///") == "/tmp/root")
    #expect(
      PrivilegedHelperRequestValidator.resolveEnclosingAppBundlePath(
        from: URL(fileURLWithPath: "/Applications/Test.app/Contents/MacOS/Test")
      ) == "/Applications/Test.app"
    )

    let missingInspector = StubPrivilegedPathInspector(
      stats: [
        "/Library": PrivilegedPathStat(exists: true, isDirectory: true),
        "/Library/LaunchDaemons": PrivilegedPathStat(exists: true, isDirectory: true),
        "/Library/LaunchDaemons/com.dir.plist": PrivilegedPathStat(exists: true, isDirectory: true),
        "/Library/LaunchDaemons/com.missing.plist": PrivilegedPathStat(exists: false),
        "/Library/Caches": PrivilegedPathStat(exists: true, isDirectory: true),
        "/Library/Caches/com.missing": PrivilegedPathStat(exists: false),
        "/Library/LaunchDaemons/com.badfmt.plist": PrivilegedPathStat(
          exists: true, isRegularFile: true, size: 64
        ),
        "/Library/LaunchDaemons/com.relprog.plist": PrivilegedPathStat(
          exists: true, isRegularFile: true, size: 64
        ),
      ],
      daemonPlists: [
        "/Library/LaunchDaemons/com.badfmt.plist": PrivilegedDaemonPlistMetadata(
          label: nil, isValidFormat: false
        ),
        "/Library/LaunchDaemons/com.relprog.plist": PrivilegedDaemonPlistMetadata(
          label: "com.relprog", programPaths: ["relative/bin"]
        ),
      ]
    )
    let validator = PrivilegedHelperRequestValidator(
      inspector: missingInspector,
      requireTargetExists: true
    )

    #expect(throws: PrivilegedHelperValidationFailure.invalidPathSyntax) {
      try validator.validate(.trashRootOwnedPath(path: ""))
    }
    #expect(throws: PrivilegedHelperValidationFailure.nonAbsolutePath) {
      try validator.validate(.trashRootOwnedPath(path: "Library/Caches/foo"))
    }
    #expect(throws: PrivilegedHelperValidationFailure.invalidPathSyntax) {
      try validator.validate(.trashRootOwnedPath(path: "/Library/Caches/foo/"))
    }
    #expect(throws: PrivilegedHelperValidationFailure.invalidPathSyntax) {
      try validator.validate(.trashRootOwnedPath(path: "/Library//Caches/foo"))
    }
    #expect(throws: PrivilegedHelperValidationFailure.pathTraversalDetected) {
      try validator.validate(.trashRootOwnedPath(path: "/Library/./Caches/foo"))
    }
    #expect(throws: PrivilegedHelperValidationFailure.daemonPlistNotRegularFile) {
      try validator.validate(
        .launchctlDaemon(
          action: .disable, label: "com.dir.svc", plistPath: "/Library/LaunchDaemons/com.dir.plist"
        )
      )
    }
    #expect(throws: PrivilegedHelperValidationFailure.targetPathNotFound) {
      try validator.validate(
        .launchctlDaemon(
          action: .disable, label: "com.missing.svc",
          plistPath: "/Library/LaunchDaemons/com.missing.plist"
        )
      )
    }
    #expect(throws: PrivilegedHelperValidationFailure.targetPathNotFound) {
      try validator.validate(.trashRootOwnedPath(path: "/Library/Caches/com.missing"))
    }
    #expect(throws: PrivilegedHelperValidationFailure.daemonPlistInvalidFormat) {
      try validator.validate(.trashRootOwnedPath(path: "/Library/LaunchDaemons/com.badfmt.plist"))
    }
    #expect(throws: PrivilegedHelperValidationFailure.daemonPlistProgramProtected) {
      try validator.validate(.trashRootOwnedPath(path: "/Library/LaunchDaemons/com.relprog.plist"))
    }
    try verifyAllowlistDomainAndExternalGuardBranches()
  }

  /// 验证白名单二级目录深度、隐藏应用、系统前缀 plist 与外部路径守卫异常分支。
  private func verifyAllowlistDomainAndExternalGuardBranches() throws {
    let allowValidator = PrivilegedHelperRequestValidator(
      inspector: StubPrivilegedPathInspector(),
      requireTargetExists: false
    )
    try allowValidator.validate(
      .trashRootOwnedPath(path: "/Library/Preferences/com.demo.app.plist"))
    try allowValidator.validate(
      .trashRootOwnedPath(path: "/Library/LaunchAgents/com.demo.agent.plist"))
    #expect(throws: PrivilegedHelperValidationFailure.pathOutsideAllowlist) {
      try allowValidator.validate(.trashRootOwnedPath(path: "/Library/Preferences/a/b.plist"))
    }
    #expect(throws: PrivilegedHelperValidationFailure.pathOutsideAllowlist) {
      try allowValidator.validate(.trashRootOwnedPath(path: "/Library/LaunchAgents/a/b.plist"))
    }
    #expect(throws: PrivilegedHelperValidationFailure.daemonPlistDepthInvalid) {
      try allowValidator.validate(.trashRootOwnedPath(path: "/Library/LaunchDaemons/a/b.plist"))
    }
    #expect(throws: PrivilegedHelperValidationFailure.pathOutsideAllowlist) {
      try allowValidator.validate(.trashRootOwnedPath(path: "/Library/UnknownDomain/foo"))
    }
    #expect(throws: PrivilegedHelperValidationFailure.pathOutsideAllowlist) {
      try allowValidator.validate(.trashRootOwnedPath(path: "/Applications/Demo.app/Contents"))
    }
    #expect(throws: PrivilegedHelperValidationFailure.pathOutsideAllowlist) {
      try allowValidator.validate(.trashRootOwnedPath(path: "/Applications/.hidden.app"))
    }
    #expect(throws: PrivilegedHelperValidationFailure.blockedSystemPath) {
      try allowValidator.validate(
        .trashRootOwnedPath(path: "/Library/Preferences/com.apple.finder.plist")
      )
    }
    #expect(throws: PrivilegedHelperValidationFailure.protectedSelfResource) {
      try allowValidator.validate(
        .trashRootOwnedPath(path: "/Library/Preferences/dev.ohmymac.prefs.plist")
      )
    }
    #expect(throws: PrivilegedHelperValidationFailure.externalSafetyGuardRejected) {
      try allowValidator.validate(
        .trashRootOwnedPath(path: "/Library/Caches/com.demo.cache"),
        externalPathValidator: { _ in throw ControlledDaemonStub.OpError(message: "guard-err") }
      )
    }
  }
}
