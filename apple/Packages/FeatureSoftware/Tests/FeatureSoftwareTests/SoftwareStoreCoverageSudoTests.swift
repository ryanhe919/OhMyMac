// 覆盖管理员提权密码会话、安全内存清零、错误重试、取消竞态与终端回退启动的单元与边界测试。

import Foundation
import OhMyMacCore
import Synchronization
import Testing

@testable import FeatureSoftware

/// 记录终端升级窗口启动回调参数的轻量快照结构。
private struct RecordedTerminalLaunch: Equatable, Sendable {
  let token: String
  let isCask: Bool
  let isAdoptCask: Bool
  let forceOverwrite: Bool
  let appdir: String?
}

extension SoftwareStoreUnitTests {
  /// 验证管理员提权请求正例、错误密码拦截与会话密码缓存复用流程。
  @Test("Sudo blocking prompt validates password, caches session credentials, and reuses cache")
  func sudoPromptSessionCacheAndReuse() async throws {
    let cask = Self.makeSudoTestCask()
    let (store, _, _) = makeCoverageStore(items: [cask])
    store.isUpgrading = true
    store.activeOperationID = "op-sudo-1"
    store.upgradeItemStates[cask.id] = .running(
      stage: L10n.tr("store.stage.preparing"),
      progress: 0.3
    )
    store.sudoPasswordValidator = { password in
      password == "correct-secret" ? .valid : .incorrectPassword
    }

    let firstTask = Task {
      await runBlockingOnBackgroundThread {
        store.requestSudoPasswordBlocking(
          SudoPromptRequest(operationID: "op-sudo-1", prompt: "Password:", attempt: 1),
          for: cask,
          commandPreview: "brew upgrade --cask docker",
          allowsTerminalFallback: true,
          allowsSessionRemember: true
        )
      }
    }

    await waitUntil { store.pendingSudoPrompt != nil }
    let firstPrompt = try #require(store.pendingSudoPrompt)
    #expect(firstPrompt.operationID == "op-sudo-1")
    #expect(firstPrompt.attempt == 1)
    #expect(!firstPrompt.isRetry)
    #expect(firstPrompt.commandPreview == "brew upgrade --cask docker")
    #expect(store.activeUpgradeStatusText == L10n.tr("store.status.waitingAdmin", cask.name))
    #expect(
      store.upgradeItemStates[cask.id]
        == .running(stage: L10n.tr("store.stage.awaitingAuth"), progress: 0.3)
    )

    let wrongResult = await store.submitSudoPassword("wrong-pass", rememberForQueue: true)
    #expect(wrongResult == .incorrectPassword)
    #expect(store.pendingSudoPrompt?.id == firstPrompt.id)
    #expect(store.cachedSudoPasswordString() == nil)

    let validResult = await store.submitSudoPassword("correct-secret", rememberForQueue: true)
    #expect(validResult == .valid)
    #expect(store.pendingSudoPrompt == nil)
    #expect(
      store.upgradeItemStates[cask.id]
        == .running(stage: L10n.tr("store.stage.installing"), progress: 0.72)
    )
    #expect(store.activeUpgradeStatusText == L10n.tr("store.status.adminApproved", cask.name))
    #expect(await firstTask.value == "correct-secret")
    #expect(store.cachedSudoPasswordString() == "correct-secret")

    let reused = await runBlockingOnBackgroundThread {
      store.requestSudoPasswordBlocking(
        SudoPromptRequest(operationID: "op-sudo-1", prompt: "Password:", attempt: 2),
        for: cask,
        allowsSessionRemember: true
      )
    }
    #expect(reused == "correct-secret")
    #expect(store.pendingSudoPrompt == nil)

    store.clearSudoSessionCache()
    #expect(store.cachedSudoPasswordString() == nil)
  }

  /// 验证终端错误日志中出现管理员密码认证失败时清零缓存并触发重试弹窗。
  @Test("Sudo auth error stderr logs clear cached password and mark next prompt as retry")
  func sudoAuthErrorClearsCacheAndMarksRetry() async throws {
    let cask = Self.makeSudoTestCask()
    let (store, _, _) = makeCoverageStore(items: [cask])
    store.isUpgrading = true
    store.activeOperationID = "op-sudo-retry"
    store.sudoSessionPasswordBytes = Array("stale-secret".utf8)
    store.sudoPasswordValidator = { _ in .valid }

    store.appendTerminalLog(
      OperationLogEvent(
        operationID: "op-sudo-retry",
        stream: "stderr",
        line: "sudo: Sorry, try again."
      )
    )
    store.appendTerminalLog(
      OperationLogEvent(
        operationID: "op-sudo-retry",
        stream: "stdout",
        line: "Sorry, try again on stdout ignored"
      )
    )
    store.appendTerminalLog(
      OperationLogEvent(
        operationID: "other-op",
        stream: "stderr",
        line: "incorrect password on other op"
      )
    )
    #expect(store.countSudoAuthErrors(in: "op-sudo-retry") == 1)

    let retryTask = Task {
      await runBlockingOnBackgroundThread {
        store.requestSudoPasswordBlocking(
          SudoPromptRequest(operationID: "op-sudo-retry", prompt: "Password:", attempt: 2),
          for: cask,
          allowsSessionRemember: true
        )
      }
    }
    await waitUntil { store.pendingSudoPrompt != nil }
    let retryPrompt = try #require(store.pendingSudoPrompt)
    #expect(retryPrompt.isRetry)
    #expect(retryPrompt.attempt == 2)
    #expect(store.cachedSudoPasswordString() == nil)

    let retrySubmit = await store.submitSudoPassword("fresh-secret", rememberForQueue: false)
    #expect(retrySubmit == .valid)
    #expect(await retryTask.value == "fresh-secret")
    #expect(store.cachedSudoPasswordString() == nil)
  }

  /// 构造供管理员提权单元测试复用的 Homebrew Cask 测试软件条目。
  private static func makeSudoTestCask() -> SoftwareItem {
    SoftwareItem(
      id: "brew:cask:docker",
      name: "Docker",
      bundleID: "com.docker.docker",
      version: "4.38.0",
      source: .homebrewCask,
      installPath: "/Applications/Docker.app",
      brewToken: "docker",
      requiresAdminUpgrade: true
    )
  }

  /// 验证提权弹窗过期、校验期间操作取消竞态及操作标识失配或已取消时的安全拒绝边界。
  @Test("Sudo submission rejects expired prompts, mid-validation cancellation, and mismatched ops")
  func sudoPromptNegativeGuardsAndCancellationRaces() async throws {
    let cask = SoftwareItem(
      id: "brew:cask:iterm2",
      name: "iTerm",
      source: .homebrewCask,
      installPath: "/Applications/iTerm.app",
      brewToken: "iterm2"
    )
    let (store, _, _) = makeCoverageStore(items: [cask])

    let expired = await store.submitSudoPassword("any", rememberForQueue: false)
    #expect(expired == .failed(L10n.tr("store.sudo.expired")))

    store.activeOperationID = "op-active"
    let mismatched = await runBlockingOnBackgroundThread {
      store.requestSudoPasswordBlocking(
        SudoPromptRequest(operationID: "op-stale", prompt: "Password:", attempt: 1),
        for: cask
      )
    }
    #expect(mismatched == nil)
    #expect(store.pendingSudoPrompt == nil)

    store.isUpgradeCancellationRequested = true
    let whileCancelling = await runBlockingOnBackgroundThread {
      store.requestSudoPasswordBlocking(
        SudoPromptRequest(operationID: "op-active", prompt: "Password:", attempt: 1),
        for: cask
      )
    }
    #expect(whileCancelling == nil)
    store.isUpgradeCancellationRequested = false

    let cancelledTask = Task {
      await runBlockingOnBackgroundThread {
        store.requestSudoPasswordBlocking(
          SudoPromptRequest(operationID: "op-active", prompt: "Password:", attempt: 1),
          for: cask
        )
      }
    }
    await waitUntil { store.pendingSudoPrompt != nil }
    store.cancelSudoPrompt(openInTerminal: false)
    #expect(await cancelledTask.value == nil)

    let afterCancelledOp = await runBlockingOnBackgroundThread {
      store.requestSudoPasswordBlocking(
        SudoPromptRequest(operationID: "op-active", prompt: "Password:", attempt: 2),
        for: cask
      )
    }
    #expect(afterCancelledOp == nil)

    store.clearSudoSessionCache()
    store.isUpgrading = true
    let validatorStarted = Mutex<Bool>(false)
    let releaseValidator = Mutex<Bool>(false)
    store.sudoPasswordValidator = { _ in
      validatorStarted.withLock { $0 = true }
      for _ in 0..<100 where !releaseValidator.withLock({ $0 }) {
        try? await Task.sleep(for: .milliseconds(5))
      }
      return .valid
    }

    let raceTask = Task {
      await runBlockingOnBackgroundThread {
        store.requestSudoPasswordBlocking(
          SudoPromptRequest(operationID: "op-active", prompt: "Password:", attempt: 1),
          for: cask
        )
      }
    }
    await waitUntil { store.pendingSudoPrompt != nil }

    let submitTask = Task { @MainActor in
      await store.submitSudoPassword("secret", rememberForQueue: true)
    }
    await waitUntil { validatorStarted.withLock { $0 } }

    store.cancelSudoPrompt(openInTerminal: false)
    releaseValidator.withLock { $0 = true }

    let submitOutcome = await submitTask.value
    #expect(submitOutcome == .failed(L10n.tr("store.sudo.cancelled")))
    #expect(await raceTask.value == nil)
    #expect(store.cachedSudoPasswordString() == nil)
  }

  /// 验证终端升级入口覆盖默认与自定义目录纳管、Cask、Formula 以及无令牌拒绝路径。
  @Test(
    "openUpgradeInTerminal dispatches exact parameters for adopt, cask, formula, and plain apps")
  func openUpgradeInTerminalDispatchesExactParameters() {
    let adoptDefault = SoftwareItem(
      id: "app:default-adopt",
      name: "AdoptDefault",
      source: .appBundle,
      installPath: "/Applications/AdoptDefault.app"
    )
    let adoptCustom = SoftwareItem(
      id: "app:custom-adopt",
      name: "AdoptCustom",
      source: .appBundle,
      installPath: "/Users/tester/Applications/AdoptCustom.app"
    )
    let cask = SoftwareItem(
      id: "brew:cask:raycast",
      name: "Raycast",
      source: .homebrewCask,
      installPath: "/Applications/Raycast.app",
      brewToken: "raycast"
    )
    let formula = SoftwareItem(
      id: "brew:formula:fd",
      name: "fd",
      source: .homebrewFormula,
      installPath: "/opt/homebrew/Cellar/fd",
      brewToken: "fd"
    )
    let plain = SoftwareItem(
      id: "app:plain",
      name: "Plain",
      source: .appBundle,
      installPath: "/Applications/Plain.app"
    )

    let (store, _, _) = makeCoverageStore(
      items: [adoptDefault, adoptCustom, cask, formula, plain]
    )
    store.updateStatuses = [
      adoptDefault.id: .updateAvailable(
        latestVersion: "2.0",
        channel: .caskCatalog,
        execution: .brewCaskAdopt(
          token: "adopt-default", requiresAdmin: true, forceOverwrite: false)
      ),
      adoptCustom.id: .updateAvailable(
        latestVersion: "3.0",
        channel: .caskCatalog,
        execution: .brewCaskAdopt(
          token: "adopt-custom", requiresAdmin: true, forceOverwrite: true)
      ),
    ]

    var launches: [RecordedTerminalLaunch] = []
    store.terminalUpgradeOpener = { token, isCask, isAdopt, force, appdir in
      launches.append(
        RecordedTerminalLaunch(
          token: token,
          isCask: isCask,
          isAdoptCask: isAdopt,
          forceOverwrite: force,
          appdir: appdir
        )
      )
      return true
    }

    #expect(store.openUpgradeInTerminal(for: adoptDefault))
    #expect(store.openUpgradeInTerminal(for: adoptCustom))
    #expect(store.openUpgradeInTerminal(for: cask))
    #expect(store.openUpgradeInTerminal(for: formula))
    #expect(!store.openUpgradeInTerminal(for: plain))

    #expect(
      launches == [
        RecordedTerminalLaunch(
          token: "adopt-default", isCask: true, isAdoptCask: true, forceOverwrite: false,
          appdir: nil),
        RecordedTerminalLaunch(
          token: "adopt-custom", isCask: true, isAdoptCask: true, forceOverwrite: true,
          appdir: "/Users/tester/Applications"),
        RecordedTerminalLaunch(
          token: "raycast", isCask: true, isAdoptCask: false, forceOverwrite: true, appdir: nil),
        RecordedTerminalLaunch(
          token: "fd", isCask: false, isAdoptCask: false, forceOverwrite: true, appdir: nil),
      ]
    )
  }

  /// 验证取消管理员密码弹窗时严格按 allowsTerminalFallback 决定是否打开终端升级确认。
  @Test("cancelSudoPrompt honors allowsTerminalFallback when openInTerminal is requested")
  func cancelSudoPromptHonorsTerminalFallbackFlag() async {
    let cask = SoftwareItem(
      id: "brew:cask:raycast",
      name: "Raycast",
      source: .homebrewCask,
      installPath: "/Applications/Raycast.app",
      brewToken: "raycast"
    )
    let (store, _, _) = makeCoverageStore(items: [cask])

    store.activeOperationID = "op-term-fallback"
    let waitFallback = Task {
      await runBlockingOnBackgroundThread {
        store.requestSudoPasswordBlocking(
          SudoPromptRequest(operationID: "op-term-fallback", prompt: "Password:", attempt: 1),
          for: cask,
          allowsTerminalFallback: true
        )
      }
    }
    await waitUntil { store.pendingSudoPrompt != nil }
    store.cancelSudoPrompt(openInTerminal: true)
    #expect(await waitFallback.value == nil)
    #expect(store.pendingHighRiskAction != nil)
    store.cancelPendingHighRiskAction()

    store.activeOperationID = "op-no-fallback"
    let waitNoFallback = Task {
      await runBlockingOnBackgroundThread {
        store.requestSudoPasswordBlocking(
          SudoPromptRequest(operationID: "op-no-fallback", prompt: "Password:", attempt: 1),
          for: cask,
          allowsTerminalFallback: false
        )
      }
    }
    await waitUntil { store.pendingSudoPrompt != nil }
    store.cancelSudoPrompt(openInTerminal: true)
    #expect(await waitNoFallback.value == nil)
    #expect(store.pendingHighRiskAction == nil)
  }
}
