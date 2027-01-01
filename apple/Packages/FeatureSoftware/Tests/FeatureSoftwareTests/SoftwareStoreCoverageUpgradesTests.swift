// 覆盖多渠道升级队列、纳管运行中应用关闭、日志截断与阶段推断以及全部高危确认执行分发的单元测试。

import Foundation
import OhMyMacCore
import Synchronization
import Testing

@testable import FeatureSoftware

extension SoftwareStoreUnitTests {
  /// 验证多渠道升级队列覆盖 Brew 提权、MAS 成功、Sparkle 预检失败、去重与回退队列构建。
  @Test("upgradeItems handles multi-channel plans, sudo callback, errors, and fallback queue")
  func upgradeItemsMultiChannelSudoErrorsAndFallbackQueue() async throws {
    let fixture = try Self.makeMultiChannelUpgradeFixture()
    let (store, engine, _) = makeCoverageStore(items: fixture.items)
    store.updateStatuses = fixture.statuses
    store.autoCleanBrewCacheAfterUpgrade = true
    store.sudoPasswordValidator = { _ in .valid }

    engine.configure { s in
      s.outdated = [
        BrewOutdatedEntry(
          token: "jq", isCask: false, installedVersions: ["1.7.0"], currentVersion: "1.8.0"),
        BrewOutdatedEntry(
          token: "alacritty", isCask: true, installedVersions: ["0.13.0"], currentVersion: "0.14.0"),
      ]
    }
    let capturedSudo = Mutex<String?>(nil)
    Self.configureMultiChannelHandlers(engine: engine) { password in
      capturedSudo.withLock { $0 = password }
    }

    let upgradeTask = Task { @MainActor in
      await store.upgradeItems([fixture.items[0]] + fixture.items)
    }
    await waitUntil { store.pendingSudoPrompt != nil }
    #expect(await store.submitSudoPassword("admin-pass", rememberForQueue: true) == .valid)
    await upgradeTask.value

    #expect(capturedSudo.withLock { $0 } == "admin-pass")
    let snap = engine.snapshot()
    #expect(snap.brewUpgradeCalls.count == 3)
    #expect(snap.masUpgradeCalls == [[409_201_541]])
    #expect(snap.brewCleanupCalls == [["iterm2"]])
    #expect(store.upgradeCompletedCount == 2)
    #expect(store.upgradeItemStates["brew:cask:iterm2"] == nil)
    #expect(store.upgradeItemStates["mas:409201541"] == nil)
    if case .failed(let msg) = store.upgradeItemStates["brew:formula:jq"] {
      #expect(msg.contains("brew jq crashed"))
    } else {
      Issue.record("Expected fallbackFormula to fail with stderr message")
    }
    #expect(
      store.upgradeItemStates["brew:cask:alacritty"]
        == .failed(message: L10n.tr("store.status.upgradeFailed"))
    )
    #expect(
      store.operationLogs.contains {
        $0.stream == "stderr" && $0.line.contains("受系统保护的应用不允许替换")
      }
    )
  }

  /// 构造包含多渠道、回退令牌与受保护 Sparkle 条目的升级测试夹具。
  private static func makeMultiChannelUpgradeFixture() throws -> (
    items: [SoftwareItem],
    statuses: [SoftwareItem.ID: SoftwareUpdateStatus]
  ) {
    let cask = SoftwareItem(
      id: "brew:cask:iterm2", name: "iTerm", bundleID: "com.googlecode.iterm2", version: "3.5.0",
      source: .homebrewCask, installPath: "/Applications/iTerm.app", brewToken: "iterm2"
    )
    let fallbackFormula = SoftwareItem(
      id: "brew:formula:jq", name: "jq", version: "1.7.0", source: .homebrewFormula,
      installPath: "/opt/homebrew/Cellar/jq", brewToken: "jq"
    )
    let fallbackCask = SoftwareItem(
      id: "brew:cask:alacritty", name: "Alacritty", version: "0.13.0", source: .homebrewCask,
      installPath: "/Applications/Alacritty.app", brewToken: "alacritty"
    )
    let masApp = SoftwareItem(
      id: "mas:409201541", name: "Pages", bundleID: "com.apple.iWork.Pages", version: "14.1",
      source: .appStore, installPath: "/Applications/Pages.app", masAppID: 409_201_541
    )
    let sparkleApp = SoftwareItem(
      id: "app:sparkle-protected", name: "ProtectedSparkle",
      bundleID: "com.example.protectedsparkle", version: "1.0.0", source: .appBundle,
      installPath: "/Applications/ProtectedSparkle.app", isProtected: true
    )
    let plainApp = SoftwareItem(
      id: "app:plain", name: "PlainApp", source: .appBundle,
      installPath: "/Applications/PlainApp.app"
    )
    let sparkleURL = try #require(URL(string: "https://example.test/ProtectedSparkle-2.0.zip"))
    let statuses: [SoftwareItem.ID: SoftwareUpdateStatus] = [
      cask.id: .updateAvailable(
        latestVersion: "3.6.0", channel: .homebrewCask,
        execution: .brewUpgrade(token: "iterm2", isCask: true)
      ),
      masApp.id: .updateAvailable(
        latestVersion: "14.2", channel: .appStore, execution: .masUpgrade(appID: 409_201_541)
      ),
      sparkleApp.id: .updateAvailable(
        latestVersion: "2.0.0", channel: .sparkle,
        execution: .sparkleDirect(
          downloadURL: sparkleURL, edSignature: nil, expectedLength: nil,
          minimumSystemVersion: nil, releaseNotesURL: nil
        )
      ),
    ]
    return ([cask, fallbackFormula, fallbackCask, masApp, sparkleApp, plainApp], statuses)
  }

  /// 为多渠道升级测试配置 Brew 提权、抛错、MAS 与缓存清理回调桩。
  private static func configureMultiChannelHandlers(
    engine: CoverageSoftwareEngine,
    onCapturedSudo: @escaping @Sendable (String?) -> Void
  ) {
    engine.configure { s in
      s.brewUpgradeHandler = { opID, tokens, _, onLog, onSudo in
        let token = tokens.first ?? ""
        if token == "iterm2" {
          let password = await runBlockingOnBackgroundThread {
            onSudo?(SudoPromptRequest(operationID: opID, prompt: "Password:", attempt: 1))
          }
          onCapturedSudo(password)
          onLog?(OperationLogEvent(operationID: opID, stream: "stdout", line: "==> Pouring iterm2"))
          return password == "admin-pass"
        }
        if token == "jq" {
          throw OhMyMacEngineError.operationFailed("brew jq crashed")
        }
        return false
      }
      s.masUpgradeHandler = { opID, appIDs, onLog in
        onLog?(
          OperationLogEvent(
            operationID: opID, stream: "stdout", line: "Successfully upgraded \(appIDs)"
          )
        )
        return true
      }
      s.brewCleanupHandler = { opID, _, onLog in
        onLog?(
          OperationLogEvent(
            operationID: opID, stream: "stdout", line: "Removing old cask downloads"
          )
        )
        return true
      }
    }
  }

  /// 验证覆写纳管对运行中应用的退出失败拦截、退出成功继续纳管、异常日志及 MAS 异常路径。
  @Test("upgradeItems brewCaskAdopt handles running app refusal, clean termination, and throws")
  func upgradeItemsBrewCaskAdoptAndMasErrorPaths() async {
    let adoptApp = SoftwareItem(
      id: "app:adopt-app",
      name: "AdoptApp",
      bundleID: "com.example.adoptapp",
      version: "1.0.0",
      source: .appBundle,
      installPath: "/Users/tester/Applications/AdoptApp.app"
    )
    let masApp = SoftwareItem(
      id: "mas:999",
      name: "MasErrApp",
      bundleID: "com.example.maserr",
      version: "1.0.0",
      source: .appStore,
      installPath: "/Applications/MasErrApp.app",
      masAppID: 999
    )
    let (store, engine, _) = makeCoverageStore(items: [adoptApp, masApp])
    let adoptStatus: SoftwareUpdateStatus = .updateAvailable(
      latestVersion: "2.0.0",
      channel: .caskCatalog,
      execution: .brewCaskAdopt(token: "adopt-app", requiresAdmin: true, forceOverwrite: true)
    )
    store.updateStatuses = [
      adoptApp.id: adoptStatus,
      masApp.id: .updateAvailable(
        latestVersion: "2.0.0",
        channel: .appStore,
        execution: .masUpgrade(appID: 999)
      ),
    ]

    store.isApplicationRunningCheck = { _, _ in true }
    store.applicationTerminator = { _, _ in false }
    engine.configure { s in
      s.masOutdated = [
        MasOutdatedEntry(
          appID: 999, name: "MasErrApp", installedVersion: "1.0.0", latestVersion: "2.0.0")
      ]
      s.masUpgradeHandler = { _, _, _ in
        throw OhMyMacEngineError.operationFailed("mas daemon unavailable")
      }
    }

    await store.upgradeItems([adoptApp, masApp])
    #expect(engine.snapshot().brewAdoptCalls.isEmpty)
    #expect(
      store.operationLogs.contains {
        $0.stream == "stderr" && $0.line == L10n.tr("store.log.appStillRunning", adoptApp.name)
      }
    )
    if case .failed(let msg) = store.upgradeItemStates[masApp.id] {
      #expect(msg.contains("mas daemon unavailable"))
    } else {
      Issue.record("Expected masApp failure state from thrown error")
    }

    store.updateStatuses[adoptApp.id] = adoptStatus
    store.applicationTerminator = { _, _ in true }
    engine.configure { s in
      s.brewAdoptHandler = { _, _, _, _, _, _ in
        throw OhMyMacEngineError.operationFailed("adopt exec failed")
      }
    }
    await store.upgradeItems([adoptApp])
    #expect(engine.snapshot().brewAdoptCalls.count == 1)
    #expect(engine.snapshot().brewAdoptCalls.first?.appdir == "/Users/tester/Applications")
    #expect(
      store.operationLogs.contains {
        $0.stream == "stderr" && $0.line.contains("adopt exec failed")
      }
    )

    store.updateStatuses[adoptApp.id] = adoptStatus
    engine.configure { s in
      s.brewAdoptHandler = { _, _, _, _, _, _ in true }
    }
    await store.upgradeItems([adoptApp])
    #expect(store.upgradeCompletedCount == 1)
    #expect(store.upgradeItemStates[adoptApp.id] == nil)
  }

  /// 验证终端日志 500 条环形截断、进度心跳过滤、未匹配日志忽略以及全分支升级阶段推断。
  @Test(
    "Terminal log ring buffer, handleOperationLog guards, and inferUpgradeStage cover all branches")
  func terminalLogRingBufferAndStageInference() {
    let app = SoftwareItem(
      id: "brew:cask:demo",
      name: "Demo",
      source: .homebrewCask,
      installPath: "/Applications/Demo.app",
      brewToken: "demo"
    )
    let (store, _, _) = makeCoverageStore(items: [app])

    for idx in 0..<515 {
      store.appendTerminalLog(
        OperationLogEvent(operationID: "op-log", stream: "stdout", line: "line-\(idx)")
      )
    }
    #expect(store.operationLogs.count == 500)
    #expect(store.operationLogs.first?.line == "line-15")
    #expect(store.operationLogs.last?.line == "line-514")

    store.activeOperationID = "op-active"
    store.activeUpgradeItemID = app.id
    store.operationProgress = 0.0
    store.handleOperationLog(
      OperationLogEvent(operationID: "op-other", stream: "stdout", line: "ignored", progress: 0.9),
      itemID: app.id,
      itemIndex: 0,
      totalCount: 2
    )
    #expect(store.upgradeItemStates[app.id] == nil)

    store.handleOperationLog(
      OperationLogEvent(
        operationID: "op-active",
        stream: "stdout",
        line: "==> Extracting Demo.zip",
        progress: nil
      ),
      itemID: app.id,
      itemIndex: 0,
      totalCount: 2
    )
    #expect(
      store.upgradeItemStates[app.id]
        == .running(stage: L10n.tr("store.stage.extracting"), progress: 0.05)
    )

    store.handleOperationLog(
      OperationLogEvent(
        operationID: "op-active",
        stream: "progress",
        line: "正在解压安装包",
        progress: 0.6
      ),
      itemID: app.id,
      itemIndex: 0,
      totalCount: 2
    )
    #expect(
      store.upgradeItemStates[app.id]
        == .running(stage: L10n.tr("store.stage.installing"), progress: 0.6)
    )
    #expect(store.activeUpgradeStatusText == "正在解压安装包")

    let preparing = L10n.tr("store.stage.preparing")
    let stageCases: [(String, String, String, String)] = [
      ("progress", "正在下载 45%", preparing, L10n.tr("store.stage.downloading")),
      ("progress", "Extracting archive", preparing, L10n.tr("store.stage.installing")),
      ("progress", "准备环境中", preparing, preparing),
      ("progress", "等待中", L10n.tr("store.stage.verifying"), L10n.tr("store.stage.verifying")),
      ("status", "正在优雅关闭应用", preparing, L10n.tr("store.stage.closing")),
      ("stdout", "Extracting payload", preparing, L10n.tr("store.stage.extracting")),
      ("stdout", "==> Pouring bottle", preparing, L10n.tr("store.stage.installing")),
      ("stdout", "==> Verifying Ed25519 signature", preparing, L10n.tr("store.stage.verifying")),
      ("stdout", "  ✔ Downloaded file", preparing, L10n.tr("store.stage.downloading")),
      ("stdout", "  🍺 demo was successfully upgraded", preparing, L10n.tr("store.stage.finishing")),
      (
        "stdout", "plain info line", L10n.tr("store.stage.installing"),
        L10n.tr("store.stage.installing")
      ),
    ]
    for (stream, line, current, expected) in stageCases {
      let event = OperationLogEvent(operationID: "op", stream: stream, line: line)
      #expect(SoftwareStore.inferUpgradeStage(from: event, current: current) == expected)
    }
  }

  /// 验证高危二次确认弹窗分发升级、纳管与终端启动，含忙碌守卫与终端失败错误提示。
  @Test("confirmPendingHighRiskAction dispatches upgrade, adopt, and terminal open branches")
  func confirmHighRiskUpgradeAdoptAndTerminalBranches() async {
    let app = SoftwareItem(
      id: "brew:cask:raycast",
      name: "Raycast",
      bundleID: "com.raycast.macos",
      version: "1.80.0",
      source: .homebrewCask,
      installPath: "/Applications/Raycast.app",
      brewToken: "raycast"
    )
    let (store, engine, _) = makeCoverageStore(items: [app])
    store.updateStatuses = [
      app.id: .updateAvailable(
        latestVersion: "1.90.0",
        channel: .homebrewCask,
        execution: .brewUpgrade(token: "raycast", isCask: true)
      )
    ]

    store.confirmPendingHighRiskAction()
    #expect(engine.snapshot().brewUpgradeCalls.isEmpty)

    store.requestUpgradeConfirmation(for: [app])
    store.confirmPendingHighRiskAction()
    #expect(store.pendingHighRiskAction == nil)
    #expect(store.mode == .updates)
    await store.activeUpgradeTask?.value
    #expect(engine.snapshot().brewUpgradeCalls.count == 1)

    store.isUpgrading = true
    store.requestAdoptUpToDateCask(for: app, token: "raycast")
    #expect(store.lastError == L10n.tr("store.error.busy"))
    store.dismissError()
    store.isUpgrading = false

    store.requestAdoptUpToDateCask(for: app, token: "raycast")
    store.confirmPendingHighRiskAction()
    #expect(store.focusedUpdateAppID == app.id)
    await store.activeUpgradeTask?.value
    #expect(engine.snapshot().brewAdoptCalls.count == 1)

    var openedTokens: [String] = []
    store.terminalUpgradeOpener = { token, _, _, _, _ in
      openedTokens.append(token)
      return true
    }
    store.requestOpenUpgradeInTerminal(for: app)
    store.confirmPendingHighRiskAction()
    #expect(openedTokens == ["raycast"])
    #expect(store.lastError == nil)

    store.terminalUpgradeOpener = { _, _, _, _, _ in false }
    store.requestOpenUpgradeInTerminal(for: app)
    store.confirmPendingHighRiskAction()
    #expect(store.lastError == L10n.tr("store.error.terminalFailed"))
    store.dismissError()
  }

  /// 验证高危二次确认弹窗分发启动项、TCC、安装 mas、快照恢复、取消升级及并发快照隔离。
  @Test(
    "confirmPendingHighRiskAction dispatches governance, restore, cancel, and isolates snapshots")
  func confirmHighRiskGovernanceRestoreAndCancelBranches() async {
    let app = SoftwareItem(
      id: "brew:cask:raycast",
      name: "Raycast",
      bundleID: "com.raycast.macos",
      version: "1.80.0",
      source: .homebrewCask,
      installPath: "/Applications/Raycast.app",
      brewToken: "raycast"
    )
    let (store, engine, _) = makeCoverageStore(items: [app])

    let launchRecord = LaunchItemRecord(
      id: "l-confirm",
      label: "com.raycast.helper",
      plistPath: "/Users/tester/Library/LaunchAgents/com.raycast.helper.plist",
      scope: .userAgent
    )
    store.requestToggleLaunchItem(app: app, record: launchRecord, enabled: false)
    store.confirmPendingHighRiskAction()
    await waitUntil {
      !engine.snapshot().launchToggleCalls.isEmpty && !store.isExecutingGovernanceAction
    }
    #expect(engine.snapshot().launchToggleCalls.first?.label == "com.raycast.helper")

    let perm = TccPermissionRecord(
      service: "kTCCServiceCamera",
      tccutilServiceName: "Camera",
      displayName: "相机",
      symbolName: "camera",
      allowed: true,
      scope: .user,
      settingsURL: nil
    )
    store.requestResetTccPermission(app: app, permission: perm)
    store.confirmPendingHighRiskAction()
    await waitUntil {
      !engine.snapshot().tccResetCalls.isEmpty && !store.isExecutingGovernanceAction
    }
    #expect(engine.snapshot().tccResetCalls.first?.service == "Camera")

    store.requestInstallMasCLI()
    store.confirmPendingHighRiskAction()
    await store.activeUpgradeTask?.value
    #expect(engine.snapshot().brewInstallCalls.contains { $0.token == "mas" })

    let restoreItem = ManifestRestoreItem(
      id: "restore-1",
      name: "fd",
      detail: "brew install fd",
      action: .installFormula(token: "fd"),
      status: .missingInstallable
    )
    store.requestManifestRestore(items: [restoreItem])
    store.confirmPendingHighRiskAction()
    store.requestInstallMasCLI()
    #expect(store.pendingHighRiskAction != nil)
    await store.activeUpgradeTask?.value
    #expect(engine.snapshot().brewInstallCalls.contains { $0.token == "fd" })
    store.cancelPendingHighRiskAction()

    store.isUpgrading = true
    store.activeOperationID = "op-cancel-risky"
    store.activeUpgradeItemID = app.id
    store.upgradeItemStates[app.id] = .running(
      stage: L10n.tr("store.stage.installing"), progress: 0.7)
    store.requestCancelActiveUpgrade()
    #expect(store.pendingHighRiskAction != nil)
    store.confirmPendingHighRiskAction()
    #expect(engine.snapshot().cancelledOperationIDs.contains("op-cancel-risky"))

    store.isUpgrading = true
    store.isUpgradeCancellationRequested = false
    store.activeOperationID = "op-cancel-nonrunning"
    store.activeUpgradeItemID = nil
    store.requestCancelActiveUpgrade()
    #expect(store.pendingHighRiskAction == nil)
    #expect(engine.snapshot().cancelledOperationIDs.contains("op-cancel-nonrunning"))
  }
}
