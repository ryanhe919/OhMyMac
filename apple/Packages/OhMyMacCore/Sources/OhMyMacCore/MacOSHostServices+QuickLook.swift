// 提供原生 macOS Quick Look 空格快速预览面板与文件夹选择对话框宿主服务。

import AppKit
import Foundation
@preconcurrency import QuickLookUI

/// 协调系统共享 Quick Look 预览面板数据源与窗口显示状态的主线程协调器。
@MainActor
private final class QuickLookPanelCoordinator: NSObject, QLPreviewPanelDataSource,
  QLPreviewPanelDelegate
{
  static let shared = QuickLookPanelCoordinator()  // 全局共享的 Quick Look 面板数据源协调器
  private var currentURL: URL?

  /// 展示或刷新指定本地路径对应的原生 macOS Quick Look 预览浮窗。
  func showPreview(for url: URL) -> Bool {
    currentURL = url
    guard let panel = QLPreviewPanel.shared() else {
      return false
    }
    panel.dataSource = self
    panel.delegate = self
    panel.makeKeyAndOrderFront(nil)
    panel.dataSource = self
    panel.delegate = self
    panel.reloadData()
    return true
  }

  /// 返回当前预览面板包含的项目总数。
  nonisolated func numberOfPreviewItems(in panel: QLPreviewPanel?) -> Int {
    MainActor.assumeIsolated { currentURL == nil ? 0 : 1 }
  }

  /// 返回指定索引位置的 Quick Look 预览项。
  nonisolated func previewPanel(
    _ panel: QLPreviewPanel?,
    previewItemAt index: Int
  ) -> (any QLPreviewItem)? {
    let url: URL? = MainActor.assumeIsolated {
      index == 0 ? currentURL : nil
    }
    return url as NSURL?
  }
}

extension MacOSHostServices {
  /// 为指定绝对路径的文件或目录拉起系统原生 Quick Look 预览面板。
  @MainActor
  @discardableResult
  public static func previewInQuickLook(path: String) -> Bool {
    guard !path.isEmpty, FileManager.default.fileExists(atPath: path) else {
      return false
    }
    return QuickLookPanelCoordinator.shared.showPreview(for: URL(fileURLWithPath: path))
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
}
