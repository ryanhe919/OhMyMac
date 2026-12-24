// 管理员提权密码会话桥接、安全内存清理与终端回退启动逻辑。

import Darwin
import Foundation
import OhMyMacCore
import Synchronization

extension SoftwareStore {
  /// 阻塞等待管理员密码授权输入或复用当前会话内有效凭证。
  nonisolated func requestSudoPasswordBlocking(
    _ request: SudoPromptRequest,
    for item: SoftwareItem,
    commandPreview: String? = nil,
    allowsTerminalFallback: Bool = true,
    allowsSessionRemember: Bool = true
  ) -> String? {
    let semaphore = DispatchSemaphore(value: 0)
    let box = Mutex<String?>(nil)

    Task { @MainActor [weak self] in
      guard let self else {
        semaphore.signal()
        return
      }
      guard !self.isUpgradeCancellationRequested,
        self.activeOperationID == request.operationID,
        !self.cancelledSudoOperationIDs.contains(request.operationID)
      else {
        semaphore.signal()
        return
      }

      let currentAuthErrors = self.countSudoAuthErrors(in: request.operationID)
      let isRetry = currentAuthErrors > self.sudoAuthErrorSeenCount
      self.sudoAuthErrorSeenCount = currentAuthErrors
      if isRetry {
        self.clearSudoSessionCache()
      }

      if !isRetry, allowsSessionRemember, request.attempt <= 3,
        let cached = self.cachedSudoPasswordString()
      {
        box.withLock { $0 = cached }
        semaphore.signal()
        return
      }

      if case .running(_, let p) = self.upgradeItemStates[item.id] {
        self.upgradeItemStates[item.id] = .running(
          stage: L10n.tr("store.stage.awaitingAuth"), progress: p)
      }
      self.activeUpgradeStatusText = L10n.tr("store.status.waitingAdmin", item.name)

      self.pendingSudoContinuation = { password in
        box.withLock { $0 = password }
        semaphore.signal()
      }
      self.pendingSudoPrompt = PendingSudoPrompt(
        operationID: request.operationID,
        item: item,
        prompt: request.prompt,
        attempt: request.attempt,
        isRetry: isRetry,
        commandPreview: commandPreview,
        allowsTerminalFallback: allowsTerminalFallback,
        allowsSessionRemember: allowsSessionRemember
      )
    }

    semaphore.wait()
    return box.withLock { $0 }
  }

  /// 校验用户提交的管理员密码并恢复阻塞中的提权请求。
  public func submitSudoPassword(
    _ password: String,
    rememberForQueue: Bool
  ) async -> MacOSHostServices.AdminPasswordValidationResult {
    guard let initialPrompt = pendingSudoPrompt else {
      return .failed(L10n.tr("store.sudo.expired"))
    }
    let result = await sudoPasswordValidator(password)
    guard result == .valid else {
      return result
    }
    guard isUpgrading || isExecutingGovernanceAction,
      !isUpgradeCancellationRequested,
      let currentPrompt = pendingSudoPrompt,
      currentPrompt.id == initialPrompt.id,
      activeOperationID == currentPrompt.operationID
    else {
      clearSudoSessionCache()
      return .failed(L10n.tr("store.sudo.cancelled"))
    }

    if rememberForQueue && currentPrompt.allowsSessionRemember {
      clearSudoSessionCache()
      sudoSessionPasswordBytes = Array(password.utf8)
    }
    let continuation = pendingSudoContinuation
    let item = currentPrompt.item
    pendingSudoContinuation = nil
    pendingSudoPrompt = nil
    if case .running(_, let p) = upgradeItemStates[item.id] {
      upgradeItemStates[item.id] = .running(
        stage: L10n.tr("store.stage.installing"), progress: max(p, 0.72))
      activeUpgradeStatusText = L10n.tr("store.status.adminApproved", item.name)
    }
    continuation?(password)
    return .valid
  }

  /// 取消当前管理员密码弹窗并按需转入系统终端升级确认流程。
  public func cancelSudoPrompt(openInTerminal: Bool = false) {
    let prompt = pendingSudoPrompt
    let continuation = pendingSudoContinuation
    pendingSudoContinuation = nil
    pendingSudoPrompt = nil
    if let prompt {
      cancelledSudoOperationIDs.insert(prompt.operationID)
    }
    continuation?(nil)
    if openInTerminal, let prompt, prompt.allowsTerminalFallback {
      requestOpenUpgradeInTerminal(for: prompt.item)
    }
  }

  /// 直接在系统终端中打开指定软件的升级命令窗口。
  @discardableResult
  public func openUpgradeInTerminal(for item: SoftwareItem) -> Bool {
    if case .brewCaskAdopt(let token, _, let force) = updateStatus(for: item).executionPlan {
      let parentDir = URL(fileURLWithPath: item.installPath).deletingLastPathComponent().path
      return MacOSHostServices.openBrewUpgradeInTerminal(
        token: token,
        isCask: true,
        isAdoptCask: true,
        forceOverwrite: force,
        appdir: parentDir == "/Applications" ? nil : parentDir
      )
    }
    guard let token = item.brewToken, !token.isEmpty else { return false }
    return MacOSHostServices.openBrewUpgradeInTerminal(
      token: token,
      isCask: item.source == .homebrewCask
    )
  }

  /// 读取当前内存中缓存的会话提权密码文本。
  func cachedSudoPasswordString() -> String? {
    guard let bytes = sudoSessionPasswordBytes, !bytes.isEmpty else { return nil }
    return String(decoding: bytes, as: UTF8.self)
  }

  /// 原地清零并释放内存中的提权密码字节缓存及重试状态。
  func clearSudoSessionCache() {
    if var bytes = sudoSessionPasswordBytes {
      sudoSessionPasswordBytes = nil
      bytes.withUnsafeMutableBytes { buffer in
        if let base = buffer.baseAddress, !buffer.isEmpty {
          _ = memset_s(base, buffer.count, 0, buffer.count)
        }
      }
    }
    sudoAuthErrorSeenCount = 0
    cancelledSudoOperationIDs.removeAll()
  }

  /// 统计指定操作日志中已出现的管理员密码验证失败次数。
  func countSudoAuthErrors(in operationID: String) -> Int {
    operationLogs.filter { entry in
      guard entry.operationID == operationID && entry.stream == "stderr" else { return false }
      let lower = entry.line.lowercased()
      return lower.contains("sorry, try again") || lower.contains("incorrect password")
    }.count
  }
}
