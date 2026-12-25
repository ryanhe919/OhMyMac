// 定义云盘清理工作台的筛选枚举、确认弹窗冻结快照模型与体积/时长格式化工具。

import Foundation
import OhMyMacCore
import OhMyMacUI
import SwiftUI

/// 标识云盘与邮箱工作台顶部的本地云盘、云端直连与邮箱清理三工作区切换模式。
public enum CloudWorkspaceMode: String, CaseIterable, Identifiable, Sendable, Hashable {
  case localDrives
  case cloudDirect
  case emailCleanup

  public var id: String { rawValue }

  /// 返回云盘与邮箱工作区模式的本地化分段导航标题。
  public var displayName: String {
    switch self {
    case .localDrives: L10n.tr("cloud.mode.localDrives")
    case .cloudDirect: L10n.tr("cloud.mode.cloudDirect")
    case .emailCleanup: L10n.tr("cloud.mode.emailCleanup")
    }
  }
}

/// 定义按云盘提供方筛选列表条目的过滤选项。
public enum CloudProviderFilter: String, CaseIterable, Identifiable, Sendable, Hashable {
  case all
  case iCloudDrive
  case googleDrive
  case oneDrive
  case dropbox
  case box
  case otherFileProvider

  public var id: String { rawValue }

  /// 返回筛选选项面向界面展示的本地化名称。
  public var displayName: String {
    switch self {
    case .all: L10n.tr("cloud.filter.provider.all")
    case .iCloudDrive: CloudProviderKind.iCloudDrive.displayName
    case .googleDrive: CloudProviderKind.googleDrive.displayName
    case .oneDrive: CloudProviderKind.oneDrive.displayName
    case .dropbox: CloudProviderKind.dropbox.displayName
    case .box: CloudProviderKind.box.displayName
    case .otherFileProvider: CloudProviderKind.otherFileProvider.displayName
    }
  }

  /// 返回筛选选项对应的底层云盘提供方枚举。
  public var providerKind: CloudProviderKind? {
    switch self {
    case .all: nil
    case .iCloudDrive: .iCloudDrive
    case .googleDrive: .googleDrive
    case .oneDrive: .oneDrive
    case .dropbox: .dropbox
    case .box: .box
    case .otherFileProvider: .otherFileProvider
    }
  }

  /// 从底层云盘提供方枚举构造对应的筛选选项。
  public static func from(_ provider: CloudProviderKind) -> CloudProviderFilter {
    switch provider {
    case .iCloudDrive: .iCloudDrive
    case .googleDrive: .googleDrive
    case .oneDrive: .oneDrive
    case .dropbox: .dropbox
    case .box: .box
    case .otherFileProvider: .otherFileProvider
    }
  }
}

/// 定义按本地下载态与云端占位态筛选列表的切换模式。
public enum CloudAvailabilityFilter: String, CaseIterable, Identifiable, Sendable, Hashable {
  case downloadedOnly
  case allIncludingCloudOnly

  public var id: String { rawValue }

  /// 返回下载态筛选模式的本地化标题。
  public var displayName: String {
    switch self {
    case .downloadedOnly: L10n.tr("cloud.filter.availability.local")
    case .allIncludingCloudOnly: L10n.tr("cloud.filter.availability.all")
    }
  }

  /// 返回下载态筛选模式对应的 SF Symbols 图标名。
  public var systemImage: String {
    switch self {
    case .downloadedOnly: "internaldrive.fill"
    case .allIncludingCloudOnly: "icloud"
    }
  }
}

/// 定义云盘文件列表的最小体积过滤阈值。
public enum CloudSizeThreshold: String, CaseIterable, Identifiable, Sendable, Hashable {
  case all
  case over10MB
  case over100MB
  case over500MB
  case over1GB

  public var id: String { rawValue }

  /// 返回当前阈值对应的最小字节数下限。
  public var minBytes: UInt64 {
    switch self {
    case .all: 0
    case .over10MB: 10_000_000
    case .over100MB: 100_000_000
    case .over500MB: 500_000_000
    case .over1GB: 1_000_000_000
    }
  }

  /// 返回当前体积阈值的本地化显示标签。
  public var displayName: String {
    switch self {
    case .all: L10n.tr("cloud.filter.size.all")
    case .over10MB: "≥ 10 MB"
    case .over100MB: "≥ 100 MB"
    case .over500MB: "≥ 500 MB"
    case .over1GB: "≥ 1 GB"
    }
  }
}

/// 标识云盘工作台横幅通知的严重程度级别。
public enum CloudNoticeSeverity: Equatable, Sendable {
  case info
  case warning
  case error
}

/// 封装确认驱逐弹窗中单条 iCloud 文件的冻结元数据与实时上传安全检查结果。
public struct CloudEvictionPreflightRow: Identifiable, Equatable, Sendable {
  public let item: CloudStorageItem
  public let check: CloudEvictionSafetyCheck

  public var id: String { item.id }
  public var canEvict: Bool { check.canEvict }

  /// 初始化单条驱逐前置检查展示行。
  public init(item: CloudStorageItem, check: CloudEvictionSafetyCheck) {
    self.item = item
    self.check = check
  }
}

/// 封装打开“仅移除本地副本”确认弹窗时的冻结选区与实时安全准入清单。
public struct CloudEvictConfirmation: Identifiable, Equatable, Sendable {
  public let id: UUID
  public let rows: [CloudEvictionPreflightRow]

  /// 初始化安全驱逐确认弹窗的冻结快照。
  public init(id: UUID = UUID(), rows: [CloudEvictionPreflightRow]) {
    self.id = id
    self.rows = rows
  }

  public var safeRows: [CloudEvictionPreflightRow] {
    rows.filter(\.canEvict)
  }

  public var blockedRows: [CloudEvictionPreflightRow] {
    rows.filter { !$0.canEvict }
  }

  public var estimatedReclaimBytes: UInt64 {
    safeRows.reduce(UInt64(0)) { acc, row in
      let effective = row.check.physicalBytes > 0 ? row.check.physicalBytes : row.item.physicalBytes
      return acc &+ effective
    }
  }
}

/// 封装打开“移入废纸篓（本地与云端同时删除）”确认弹窗时的冻结选区快照。
public struct CloudDeleteConfirmation: Identifiable, Equatable, Sendable {
  public let id: UUID
  public let items: [CloudStorageItem]

  /// 初始化彻底删除确认弹窗的冻结快照。
  public init(id: UUID = UUID(), items: [CloudStorageItem]) {
    self.id = id
    self.items = items
  }

  public var estimatedLocalBytes: UInt64 {
    items.reduce(UInt64(0)) { $0 &+ $1.physicalBytes }
  }

  public var estimatedLogicalBytes: UInt64 {
    items.reduce(UInt64(0)) { $0 &+ $1.logicalBytes }
  }
}

/// 提供云盘工作台统一的字节容量与闲置天数格式化辅助方法。
public enum CloudFormatting {
  /// 将字节数格式化为简洁稳定的可读容量字符串。
  public static func formatBytes(_ bytes: UInt64) -> String {
    if bytes == 0 {
      return "0 B"
    }
    let value = Double(bytes)
    if value >= 1_000_000_000 {
      return String(format: "%.2f GB", value / 1_000_000_000)
    }
    if value >= 1_000_000 {
      return String(format: "%.1f MB", value / 1_000_000)
    }
    if value >= 1_000 {
      return String(format: "%.0f KB", value / 1_000)
    }
    return "\(bytes) B"
  }

  /// 将文件未活跃天数格式化为本地化时长标签。
  public static func formatAgeDays(_ days: UInt32) -> String {
    if days == 0 {
      return L10n.tr("cloud.age.today")
    }
    return L10n.tr("cloud.age.days", Int64(days))
  }
}

extension RemoteCloudProvider {
  /// 返回第三方云盘直连提供方在工作台卡片与文件列表中统一使用的主题强调色。
  public var remoteThemeTint: Color {
    switch self {
    case .googleDrive: OhMyMacTheme.safeEmerald
    case .oneDrive: OhMyMacTheme.storeIndigo
    case .dropbox: OhMyMacTheme.caskViolet
    }
  }
}

extension CloudProviderKind {
  /// 返回云盘提供方在工作台卡片与文件列表中统一使用的主题强调色。
  public var cloudThemeTint: Color {
    switch self {
    case .iCloudDrive: OhMyMacTheme.accentBlue
    case .googleDrive: OhMyMacTheme.safeEmerald
    case .oneDrive: OhMyMacTheme.storeIndigo
    case .dropbox: OhMyMacTheme.caskViolet
    case .box: OhMyMacTheme.brewAmber
    case .otherFileProvider: OhMyMacTheme.detail
    }
  }
}

extension MailProviderPresetKind {
  /// 返回邮箱服务商预设在卡片与发件人列表中统一使用的主题强调色。
  public var mailThemeTint: Color {
    switch self {
    case .iCloud: OhMyMacTheme.accentBlue
    case .outlook: OhMyMacTheme.storeIndigo
    case .qqMail: OhMyMacTheme.safeEmerald
    case .netEase163: OhMyMacTheme.dangerCoral
    case .gmailAppPassword: OhMyMacTheme.brewAmber
    case .gmailOAuthByo: OhMyMacTheme.caskViolet
    case .customImap: OhMyMacTheme.detail
    }
  }
}
