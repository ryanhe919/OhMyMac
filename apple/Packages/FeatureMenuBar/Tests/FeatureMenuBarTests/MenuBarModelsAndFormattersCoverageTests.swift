// 补充覆盖菜单栏八大监控卡片元数据、数值格式化边界与核心数据模型属性测试。

import AppKit
import Foundation
import OhMyMacCore
import Testing

@testable import FeatureMenuBar

/// 覆盖 MenuBarCardKind、MenuBarFormatters 与 MenuBarModels 全量正例、负例与极端边界的测试套件。
@Suite("Unit: FeatureMenuBar Models, Cards & Formatters Coverage")
struct MenuBarModelsAndFormattersCoverageTests {
  /// 验证八大监控卡片全部具备唯一 ID、非空本地化标题以及有效且互不重复的 SF Symbols 系统图标。
  @Test(
    "MenuBarCardKind exposes unique ids, localized titles, and valid SF Symbols for all 8 cards"
  )
  func cardKindMetadataInvariants() {
    let cards = MenuBarCardKind.allCases
    #expect(cards.count == 8)
    #expect(Set(cards.map(\.id)).count == 8)

    let symbols = cards.map(\.systemImage)
    #expect(Set(symbols).count == 8)
    for card in cards {
      #expect(card.id == card.rawValue)
      #expect(!card.title.isEmpty)
      #expect(!card.systemImage.isEmpty)
      #expect(NSImage(systemSymbolName: card.systemImage, accessibilityDescription: nil) != nil)
    }
  }

  /// 验证磁盘容量、二进制内存、网络吞吐率与带宽在零值、各量级边界与 UInt64.max 下的格式化输出。
  @Test("MenuBarFormatters handles zero, KB/MB/GB/TB boundaries, and UInt64.max without overflow")
  func diskMemoryRateAndMbpsBoundaries() {
    #expect(MenuBarFormatters.formatDiskBytes(0) == "0 B")
    #expect(MenuBarFormatters.formatDiskBytes(999) == "999 B")
    #expect(MenuBarFormatters.formatDiskBytes(1_000) == "1 KB")
    #expect(MenuBarFormatters.formatDiskBytes(1_000_000) == "1 MB")
    #expect(MenuBarFormatters.formatDiskBytes(1_000_000_000) == "1.0 GB")
    #expect(MenuBarFormatters.formatDiskBytes(1_000_000_000_000) == "1.00 TB")
    #expect(MenuBarFormatters.formatDiskBytes(UInt64.max).hasSuffix(" TB"))

    #expect(MenuBarFormatters.formatMemoryBytes(0) == "0 B")
    #expect(MenuBarFormatters.formatMemoryBytes(1_023) == "1023 B")
    #expect(MenuBarFormatters.formatMemoryBytes(1_024) == "1 KB")
    #expect(MenuBarFormatters.formatMemoryBytes(512 * 1_024) == "512 KB")
    #expect(MenuBarFormatters.formatMemoryBytes(1_048_576) == "1 MB")
    #expect(MenuBarFormatters.formatMemoryBytes(512 * 1_048_576) == "512 MB")
    #expect(MenuBarFormatters.formatMemoryBytes(1_073_741_824) == "1.0 GB")
    #expect(MenuBarFormatters.formatMemoryBytes(UInt64.max).hasSuffix(" GB"))

    #expect(MenuBarFormatters.formatTransferRate(0) == "0 B/s")
    #expect(MenuBarFormatters.formatTransferRate(999) == "999 B/s")
    #expect(MenuBarFormatters.formatTransferRate(1_000) == "1 KB/s")
    #expect(MenuBarFormatters.formatTransferRate(1_000_000) == "1.0 MB/s")
    #expect(MenuBarFormatters.formatTransferRate(1_500_000_000) == "1.50 GB/s")

    #expect(MenuBarFormatters.formatMbps(0.0) == "0.0 Mbps")
    #expect(MenuBarFormatters.formatMbps(99.9) == "99.9 Mbps")
    #expect(MenuBarFormatters.formatMbps(100.0) == "100 Mbps")
  }

  /// 验证系统运行时长、电池剩余续航、温度异常值、Wi-Fi RSSI 夹紧与 CPU 负载回退热分级。
  @Test(
    "MenuBarFormatters handles uptime, battery time, non-finite temps, RSSI clamp, and usage fallback"
  )
  func uptimeBatteryTemperatureRSSIAndThermalFallback() {
    #expect(MenuBarFormatters.formatUptime(0) == L10n.tr("menubar.format.uptimeMins", Int64(1)))
    #expect(MenuBarFormatters.formatUptime(180) == L10n.tr("menubar.format.uptimeMins", Int64(3)))
    #expect(
      MenuBarFormatters.formatUptime(7_320)
        == L10n.tr("menubar.format.uptimeHoursMins", Int64(2), Int64(2))
    )
    #expect(
      MenuBarFormatters.formatUptime(93_600)
        == L10n.tr("menubar.format.uptimeDaysHours", Int64(1), Int64(2))
    )

    #expect(MenuBarFormatters.formatTimeRemaining(nil) == nil)
    #expect(MenuBarFormatters.formatTimeRemaining(0) == nil)
    #expect(
      MenuBarFormatters.formatTimeRemaining(45) == L10n.tr("menubar.format.timeMins", Int64(45))
    )
    #expect(
      MenuBarFormatters.formatTimeRemaining(135)
        == L10n.tr("menubar.format.timeHoursMins", Int64(2), Int64(15))
    )

    #expect(MenuBarFormatters.formatTemperature(.nan) == nil)
    #expect(MenuBarFormatters.formatTemperature(.infinity) == nil)
    #expect(MenuBarFormatters.formatTemperature(-.infinity) == nil)
    #expect(MenuBarFormatters.formatTemperature(0.0) == "0.0°C")

    #expect(MenuBarFormatters.wifiSignalFraction(rssiDbm: nil) == 0.0)
    #expect(MenuBarFormatters.wifiSignalFraction(rssiDbm: -120) == 0.0)
    #expect(abs(MenuBarFormatters.wifiSignalFraction(rssiDbm: -60) - 0.5) < 0.0001)
    #expect(MenuBarFormatters.wifiSignalFraction(rssiDbm: -10) == 1.0)

    #expect(
      MenuBarFormatters.classifyThermalLevel(temperatureCelsius: nil, usagePercent: 30) == .nominal
    )
    #expect(
      MenuBarFormatters.classifyThermalLevel(temperatureCelsius: .nan, usagePercent: 60) == .warm
    )
    #expect(
      MenuBarFormatters.classifyThermalLevel(temperatureCelsius: .infinity, usagePercent: 85)
        == .hot
    )
    #expect(
      MenuBarFormatters.classifyThermalLevel(temperatureCelsius: 65.0, usagePercent: 5) == .warm
    )
    #expect(
      MenuBarFormatters.classifyThermalLevel(temperatureCelsius: 82.0, usagePercent: 5) == .hot
    )
  }

  /// 验证热档位名称、保护摘要关注判定、废纸篓目标标识、反馈横幅语义旗标与状态栏图标严重度派生。
  @Test(
    "MenuBarModels expose thermal labels, target ids, feedback tone flags, and indicator severity"
  )
  func modelsPropertiesAndDerivedFlags() {
    for level in MenuBarThermalLevel.allCases {
      #expect(!level.displayName.isEmpty)
    }

    #expect(!MenuBarProtectionSummary().hasAttentionItems)
    #expect(MenuBarProtectionSummary(highRiskAppCount: 1).hasAttentionItems)
    #expect(MenuBarProtectionSummary(orphanGrantCount: 1).hasAttentionItems)
    #expect(MenuBarProtectionSummary(malwareThreatCount: 1).hasAttentionItems)

    let target = MenuBarTrashTarget(volumeLabel: "Macintosh HD", path: "/Users/test/.Trash")
    #expect(target.id == "/Users/test/.Trash")

    let successBanner = MenuBarFeedbackBanner(tone: .success, message: "OK")
    let warnBanner = MenuBarFeedbackBanner(tone: .warning, message: "Partial")
    let errBanner = MenuBarFeedbackBanner(tone: .error, message: "Failed")
    #expect(!successBanner.isWarning && !successBanner.isError)
    #expect(warnBanner.isWarning && !warnBanner.isError)
    #expect(!errBanner.isWarning && errBanner.isError)

    let derivedHealthy = MenuBarStatusBarIndicator(
      hasWarning: false, symbolName: "ohmymac.brand", accessibilityLabel: "Healthy"
    )
    #expect(derivedHealthy.severity == .healthy && !derivedHealthy.hasWarning)

    let derivedWarning = MenuBarStatusBarIndicator(
      hasWarning: true, symbolName: "ohmymac.brand", accessibilityLabel: "Attention"
    )
    #expect(derivedWarning.severity == .warning && derivedWarning.hasWarning)

    let explicitCritical = MenuBarStatusBarIndicator(
      hasWarning: false, severity: .critical, symbolName: "ohmymac.brand",
      accessibilityLabel: "Critical"
    )
    #expect(explicitCritical.severity == .critical && explicitCritical.hasWarning)
  }
}
