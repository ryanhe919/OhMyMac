// 为核心引擎协议提供浏览器管家实时总览、标签治理动作与宿主清单注册卸载的默认兜底实现。

import Foundation

extension OhMyMacEngineProtocol {
  /// 默认返回空的浏览器管家总览快照。
  public func browserCareOverview() -> BrowserCareOverview {
    BrowserCareOverview()
  }

  /// 默认返回未连接扩展宿主的非致命治理回执。
  public func executeBrowserCareAction(
    _ request: BrowserCareActionRequest
  ) async throws -> BrowserCareActionResult {
    let message = L10n.tr("perf.browserCare.error.disconnected")
    return BrowserCareActionResult(
      succeeded: false,
      action: request.action,
      affectedTabs: 0,
      skippedProtectedTabs: 0,
      summary: message,
      error: message
    )
  }

  /// 默认校验 32 位扩展 ID 格式并返回空的 Native Messaging 宿主清单占位列表。
  public func registerBrowserCareHost(
    _ request: BrowserCareRegisterRequest
  ) throws -> [BrowserCareHostInstallEntry] {
    guard BrowserCareRegisterRequest.isValidChromiumExtensionID(request.extensionID) else {
      throw OhMyMacEngineError.invalidArgument(L10n.tr("perf.browserCare.host.invalidExtensionID"))
    }
    return []
  }

  /// 默认返回空的 Native Messaging Host 清单卸载后状态列表。
  public func unregisterBrowserCareHost(
    browsers: [ChromiumBrowserKind]
  ) throws -> [BrowserCareHostInstallEntry] {
    []
  }
}
