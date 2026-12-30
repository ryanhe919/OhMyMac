// 提供原生 macOS Quick Look 空格快速预览（含响应链生命周期协调）与文件夹选择对话框宿主服务。

import AppKit
import Foundation
@preconcurrency import QuickLookUI

extension MacOSHostServices {
  /// 为指定绝对路径的文件或目录拉起系统原生 Quick Look 预览面板。
  @MainActor
  @discardableResult
  public static func previewInQuickLook(path: String) -> Bool {
    guard !path.isEmpty, FileManager.default.fileExists(atPath: path) else {
      return false
    }
    return QuickLookPreviewCoordinator.shared.preview(url: URL(fileURLWithPath: path))
  }

  /// 打开系统目录选择面板并返回用户确认选取的文件夹绝对路径。
  @MainActor
  public static func chooseFolderPanel(
    title: String,
    initialDirectory: String? = nil
  ) -> String? {
    let panel = NSOpenPanel()
    panel.title = title
    panel.canChooseDirectories = true
    panel.canChooseFiles = false
    panel.allowsMultipleSelection = false
    panel.canCreateDirectories = false
    if let initialDirectory, !initialDirectory.isEmpty {
      panel.directoryURL = URL(fileURLWithPath: initialDirectory, isDirectory: true)
    }
    guard panel.runModal() == .OK, let url = panel.url else {
      return nil
    }
    return url.standardizedFileURL.path
  }

  /// 打开支持多选的文件与文件夹选择面板并返回用户选取的原始绝对路径列表。
  @MainActor
  public static func chooseFilesAndFoldersPanel(
    title: String,
    initialDirectory: String? = nil
  ) -> [String] {
    let panel = NSOpenPanel()
    panel.title = title
    panel.canChooseDirectories = true
    panel.canChooseFiles = true
    panel.allowsMultipleSelection = true
    panel.canCreateDirectories = false
    panel.resolvesAliases = false
    if let initialDirectory, !initialDirectory.isEmpty {
      panel.directoryURL = URL(fileURLWithPath: initialDirectory, isDirectory: true)
    }
    guard panel.runModal() == .OK else {
      return []
    }
    return panel.urls.map(\.path)
  }
}

/// 协调原生 QLPreviewPanel 数据源、代理与响应链重新绑定的主线程单例控制器。
@MainActor
private final class QuickLookPreviewCoordinator: NSResponder, QLPreviewPanelDataSource,
  QLPreviewPanelDelegate
{
  static let shared = QuickLookPreviewCoordinator()  // 全局共享的 Quick Look 预览协调器实例
  private var currentURL: URL?

  /// 更新当前待预览文件并在窗口前置及响应链刷新后稳健绑定数据源与代理。
  func preview(url: URL) -> Bool {
    currentURL = url
    guard let panel = QLPreviewPanel.shared() else {
      return false
    }
    bindPanel(panel)
    panel.makeKeyAndOrderFront(nil)
    bindPanel(panel)
    Task { @MainActor [weak self] in
      guard let self, let activePanel = QLPreviewPanel.shared(), activePanel.isVisible else {
        return
      }
      self.bindPanel(activePanel)
    }
    return true
  }

  /// 声明当前协调器支持接管 Quick Look 预览面板控制权。
  nonisolated override func acceptsPreviewPanelControl(_ panel: QLPreviewPanel?) -> Bool {
    true
  }

  /// 在 Quick Look 面板开始受控时绑定数据源与代理。
  nonisolated override func beginPreviewPanelControl(_ panel: QLPreviewPanel?) {
    guard let panel else { return }
    MainActor.assumeIsolated {
      bindPanel(panel)
    }
  }

  /// 在 Quick Look 面板结束受控时安全解除自身绑定。
  nonisolated override func endPreviewPanelControl(_ panel: QLPreviewPanel?) {
    guard let panel else { return }
    MainActor.assumeIsolated {
      if panel.dataSource === self {
        panel.dataSource = nil
      }
      if panel.delegate === self {
        panel.delegate = nil
      }
    }
  }

  /// 返回当前提交给 Quick Look 预览面板的文件条目数量。
  nonisolated func numberOfPreviewItems(in panel: QLPreviewPanel?) -> Int {
    MainActor.assumeIsolated {
      currentURL == nil ? 0 : 1
    }
  }

  /// 按索引向 Quick Look 面板返回对应的待预览本地文件对象。
  nonisolated func previewPanel(_ panel: QLPreviewPanel?, previewItemAt index: Int)
    -> (any QLPreviewItem)?
  {
    let url: URL? = MainActor.assumeIsolated {
      guard index == 0 else { return nil }
      return currentURL
    }
    return url as NSURL?
  }

  /// 将当前协调器重新绑定为预览面板的数据源与代理并刷新内容。
  private func bindPanel(_ panel: QLPreviewPanel) {
    panel.dataSource = self
    panel.delegate = self
    panel.reloadData()
  }
}
