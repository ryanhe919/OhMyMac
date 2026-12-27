// 为菜单栏状态容器扩展浏览器管家（Browser Care）懒加载摘要与一键重复关闭/休眠不活跃标签动作。

import Foundation
import OhMyMacCore

extension MenuBarStore {
  /// 首次打开 Memory 详情页时懒加载浏览器管家实时标签负载摘要。
  public func loadBrowserCareIfNeeded() async {
    guard !hasLoadedBrowserCare, !isLoadingBrowserCare else { return }
    await loadBrowserCareNow()
  }

  /// 带代际号隔离地刷新浏览器管家实时总览快照，防止乱序覆盖最新结果。
  public func loadBrowserCareNow() async {
    browserCareGeneration &+= 1
    browserCareTask?.cancel()
    browserCareTask = nil
    let generation = browserCareGeneration
    await executeBrowserCareLoad(generation: generation)
  }

  /// 从菜单栏一键关闭全部在线 Chromium 浏览器的重复 URL 标签页并发布执行反馈。
  @discardableResult
  public func closeDuplicateBrowserTabsFromMenuBar() async -> Bool {
    await executeMenuBarBrowserCareAction(
      BrowserCareActionRequest(
        action: .closeDuplicates,
        browser: nil,
        minIdleMinutes: BrowserCareOverview.defaultIdleMinutes
      )
    )
  }

  /// 从菜单栏一键休眠全部在线 Chromium 浏览器的长期不活跃标签页并发布执行反馈。
  @discardableResult
  public func discardInactiveBrowserTabsFromMenuBar(
    minIdleMinutes: UInt32 = BrowserCareOverview.defaultIdleMinutes
  ) async -> Bool {
    await executeMenuBarBrowserCareAction(
      BrowserCareActionRequest(
        action: .discardInactive,
        browser: nil,
        minIdleMinutes: minIdleMinutes
      )
    )
  }

  /// 启动带代际号保护的异步浏览器管家摘要拉取任务。
  func startBrowserCareRefresh() {
    browserCareGeneration &+= 1
    browserCareTask?.cancel()
    let generation = browserCareGeneration
    browserCareTask = Task { [weak self] in
      await self?.executeBrowserCareLoad(generation: generation)
    }
  }

  /// 取消面板关闭时仍在运行中的浏览器管家摘要拉取任务。
  func cancelBrowserCareFetch() {
    browserCareGeneration &+= 1
    browserCareTask?.cancel()
    browserCareTask = nil
    isLoadingBrowserCare = false
  }

  /// 在指定代际号保护下从核心引擎读取浏览器管家实时总览。
  private func executeBrowserCareLoad(generation: UInt64) async {
    guard browserCareGeneration == generation, !Task.isCancelled else { return }
    isLoadingBrowserCare = true
    defer {
      if browserCareGeneration == generation {
        isLoadingBrowserCare = false
      }
    }
    let coreEngine = engine
    let latest = await Task.detached(priority: .userInitiated) {
      coreEngine.browserCareOverview()
    }.value
    guard browserCareGeneration == generation, !Task.isCancelled else { return }
    browserCareOverview = latest
    hasLoadedBrowserCare = true
  }

  /// 带重入互斥锁地执行单次菜单栏浏览器标签清理动作并更新反馈横幅与实时摘要。
  private func executeMenuBarBrowserCareAction(_ request: BrowserCareActionRequest) async -> Bool {
    guard !isRunningBrowserCareAction else { return false }
    isRunningBrowserCareAction = true
    defer { isRunningBrowserCareAction = false }

    do {
      let result = try await engine.executeBrowserCareAction(request)
      let coreEngine = engine
      let refreshed = await Task.detached(priority: .userInitiated) {
        coreEngine.browserCareOverview()
      }.value
      browserCareGeneration &+= 1
      browserCareOverview = refreshed
      hasLoadedBrowserCare = true
      if result.succeeded {
        publishFeedback(tone: .success, message: result.summary)
        mutationBus.publish(.browserCareChanged(source: .menuBar))
        return true
      }
      publishFeedback(tone: .warning, message: result.error ?? result.summary)
      return false
    } catch {
      publishFeedback(tone: .error, message: error.localizedDescription)
      return false
    }
  }
}
