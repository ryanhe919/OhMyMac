// 定义常驻菜单栏伴侣面板中的八大交互监控卡片类型、标题与图标元数据。

import Foundation
import OhMyMacCore

/// 标识菜单栏伴侣下拉面板中支持钻取详情页的八大核心监控卡片。
public enum MenuBarCardKind: String, CaseIterable, Identifiable, Hashable, Sendable {
  case macintoshHD
  case protection
  case memory
  case cpu
  case wifi
  case battery
  case trash
  case connectedDevices

  public var id: String { rawValue }

  /// 返回卡片面向界面展示的本地化标题。
  public var title: String {
    switch self {
    case .macintoshHD: return L10n.tr("menubar.card.disk.title")
    case .protection: return L10n.tr("menubar.card.protection.title")
    case .memory: return L10n.tr("menubar.card.memory.title")
    case .cpu: return L10n.tr("menubar.card.cpu.title")
    case .wifi: return L10n.tr("menubar.card.wifi.title")
    case .battery: return L10n.tr("menubar.card.battery.title")
    case .trash: return L10n.tr("menubar.card.trash.title")
    case .connectedDevices: return L10n.tr("menubar.card.devices.title")
    }
  }

  /// 返回卡片对应的 SF Symbols 系统图标名称。
  public var systemImage: String {
    switch self {
    case .macintoshHD: return "internaldrive.fill"
    case .protection: return "shield.lefthalf.filled"
    case .memory: return "memorychip.fill"
    case .cpu: return "cpu.fill"
    case .wifi: return "wifi"
    case .battery: return "battery.75percent"
    case .trash: return "trash.fill"
    case .connectedDevices: return "externaldrive.connected.to.line.below.fill"
    }
  }
}
