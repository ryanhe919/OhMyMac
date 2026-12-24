// 提供深度清理界面复用的容量格式化与分类主题色映射辅助函数。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

/// 将无符号字节数格式化为面向用户的磁盘容量文本。
func formatBytes(_ bytes: UInt64) -> String {
  ByteCountFormatter.string(fromByteCount: Int64(clamping: bytes), countStyle: .file)
}

/// 返回清理条目面向用户展示的容量或零字节空间类型文案。
func formattedItemSize(_ item: CleanupItem, zeroByteFallbackKey: String) -> String {
  formattedItemSize(item, zeroByteFallbackText: L10n.tr(zeroByteFallbackKey))
}

/// 返回清理条目面向用户展示的容量或自定义零字节兜底文本。
func formattedItemSize(_ item: CleanupItem, zeroByteFallbackText: String) -> String {
  if item.sizeBytes > 0 {
    return formatBytes(item.sizeBytes)
  }
  if item.action == .timeMachineThinSnapshots {
    return L10n.tr("cleanup.row.purgeable")
  }
  return zeroByteFallbackText
}

/// 返回指定清理分类对应的语义强调色。
func cleanupCategoryTint(_ category: CleanupCategory) -> Color {
  switch category {
  case .staleProjectArtifacts: OhMyMacTheme.storeIndigo
  case .duplicateFiles: OhMyMacTheme.brewAmber
  case .oldInstallers: OhMyMacTheme.accentBlue
  case .dockerSlimming: OhMyMacTheme.caskViolet
  case .devToolCaches: OhMyMacTheme.safeEmerald
  case .xcodeAppleDev: OhMyMacTheme.accentBlue
  case .aiModelsAndCaches: OhMyMacTheme.caskViolet
  case .orphanedAppLeftovers: OhMyMacTheme.brewAmber
  case .largeOldFiles: OhMyMacTheme.dangerCoral
  case .systemAndAppCaches: OhMyMacTheme.safeEmerald
  }
}

/// 判断受保护应用瘦身条目的锁定原因是否属于代码签名或系统签名保护（而非运行中或权限受限）。
func isCodeSignProtectionItem(_ item: CleanupItem) -> Bool {
  guard item.id.hasPrefix("slimming:"), let reason = item.protectionReason else {
    return false
  }
  let lower = reason.lowercased()
  let isRunningOrPermission =
    reason.contains("正在运行")
    || lower.contains("running")
    || reason.contains("不可写")
    || reason.contains("无权")
    || lower.contains("root")
    || lower.contains("read-only")
    || lower.contains("not writable")
  return !isRunningOrPermission
}
