// 实现菜单栏伴侣二级详情页（第一组）：Macintosh HD 磁盘、Protection 安全隐私、Memory 内存与 CPU 处理器。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 展示启动磁盘容量分布、可清除空间、SMART 状态与一键跳转清理/空间透镜的二级详情页。
struct MenuBarDiskDetailView: View {
  let store: MenuBarStore
  let onNavigateSection: (String) -> Void

  var body: some View {
    let disk = store.snapshot?.disk
    let total = max(UInt64(1), disk?.totalBytes ?? 1)
    let used = disk?.usedBytes ?? 0
    let purgeable = min(disk?.purgeableBytes ?? 0, used)
    let solidUsed = used &- purgeable

    VStack(spacing: 10) {
      GlassSurfaceCard(padding: 13, cornerRadius: 14) {
        VStack(alignment: .leading, spacing: 10) {
          HStack(alignment: .firstTextBaseline) {
            Text(MenuBarFormatters.formatDiskBytes(disk?.availableBytes ?? 0))
              .font(.system(size: 22, weight: .semibold, design: .rounded))
              .monospacedDigit()
            Text(L10n.tr("menubar.card.disk.freeSuffix"))
              .font(.system(size: 12))
              .foregroundStyle(Theme.detail)
            Spacer()
            StatusBadge(
              smartBadgeLabel(disk?.smartStatus ?? .unknown),
              systemImage: disk?.smartStatus == .failing
                ? "exclamationmark.triangle.fill" : "checkmark.seal.fill",
              tint: disk?.smartStatus == .failing ? Theme.dangerCoral : Theme.safeEmerald
            )
          }

          MenuBarSegmentedBar(
            segments: [
              MenuBarProgressSegment(
                id: "used",
                fraction: Double(solidUsed) / Double(total),
                color: Theme.accentBlue
              ),
              MenuBarProgressSegment(
                id: "purgeable",
                fraction: Double(purgeable) / Double(total),
                color: Theme.caskViolet
              ),
            ],
            height: 8
          )

          VStack(spacing: 5) {
            MenuBarMetricRow(
              L10n.tr("menubar.disk.total"),
              value: MenuBarFormatters.formatDiskBytes(disk?.totalBytes ?? 0)
            )
            MenuBarMetricRow(
              L10n.tr("menubar.disk.used"),
              value: MenuBarFormatters.formatDiskBytes(used)
            )
            MenuBarMetricRow(
              L10n.tr("menubar.disk.purgeable"),
              value: MenuBarFormatters.formatDiskBytes(purgeable),
              valueColor: Theme.caskViolet
            )
            if let temp = MenuBarFormatters.formatTemperature(disk?.temperatureCelsius) {
              MenuBarMetricRow(L10n.tr("menubar.disk.temperature"), value: temp)
            }
          }
        }
      }

      HStack(spacing: 8) {
        Button {
          onNavigateSection("deep_cleanup")
        } label: {
          Label(L10n.tr("menubar.disk.action.freeSpace"), systemImage: "sparkles")
        }
        .buttonStyle(MacButtonStyle(.primary, wide: true))

        Button {
          onNavigateSection("space_lens")
        } label: {
          Label(L10n.tr("menubar.disk.action.spaceLens"), systemImage: "circle.hexagongrid.fill")
        }
        .buttonStyle(MacButtonStyle(.secondary, wide: true))
      }
    }
  }

  /// 将 SMART 健康状态映射为详情页徽章本地化文本。
  private func smartBadgeLabel(_ status: SmartHealthStatus) -> String {
    switch status {
    case .verified: return L10n.tr("menubar.disk.smart.verified")
    case .failing: return L10n.tr("menubar.disk.smart.failing")
    case .unsupported, .unknown: return L10n.tr("menubar.disk.smart.unknown")
    }
  }
}

/// 展示全机 TCC 权限审计、隐私痕迹状态与透明威胁库规划说明的安全保护二级详情页。
struct MenuBarProtectionDetailView: View {
  let store: MenuBarStore
  let onNavigateSection: (String) -> Void

  var body: some View {
    let summary = store.protectionSummary

    VStack(spacing: 10) {
      GlassSurfaceCard(padding: 13, cornerRadius: 14) {
        VStack(alignment: .leading, spacing: 9) {
          HStack(spacing: 8) {
            Image(systemName: "shield.lefthalf.filled")
              .font(.system(size: 18, weight: .semibold))
              .foregroundStyle(summary.highRiskAppCount > 0 ? Theme.brewAmber : Theme.safeEmerald)
            VStack(alignment: .leading, spacing: 2) {
              Text(L10n.tr("menubar.protection.statusHeading"))
                .font(.system(size: 13, weight: .semibold))
              Text(L10n.tr("menubar.protection.honestStatusSubtitle"))
                .font(.system(size: 11))
                .foregroundStyle(Theme.detail)
                .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
          }

          MacRule()

          VStack(spacing: 5) {
            MenuBarMetricRow(
              L10n.tr("menubar.protection.allowedGrants"),
              value: "\(summary.totalAllowedGrants)"
            )
            MenuBarMetricRow(
              L10n.tr("menubar.protection.highRiskApps"),
              value: "\(summary.highRiskAppCount)",
              valueColor: summary.highRiskAppCount > 0 ? Theme.brewAmber : Theme.safeEmerald
            )
            MenuBarMetricRow(
              L10n.tr("menubar.protection.orphanGrants"),
              value: "\(summary.orphanGrantCount)"
            )
            MenuBarMetricRow(
              L10n.tr("menubar.protection.privacyTraces"),
              value: L10n.tr(
                "menubar.protection.privacyTracesValue",
                Int64(summary.privacyTraceCount),
                MenuBarFormatters.formatDiskBytes(summary.privacyTraceBytes)
              )
            )
            MenuBarMetricRow(
              L10n.tr("menubar.protection.threatDbLabel"),
              value: L10n.tr("menubar.protection.threatDbPlannedBadge"),
              valueColor: Theme.storeIndigo
            )
          }
        }
      }

      HStack(spacing: 8) {
        Button {
          onNavigateSection("protection")
        } label: {
          Label(L10n.tr("menubar.protection.action.openCenter"), systemImage: "shield.fill")
        }
        .buttonStyle(MacButtonStyle(.primary, wide: true))

        Button {
          onNavigateSection("privacy")
        } label: {
          Label(L10n.tr("menubar.protection.action.privacyCheck"), systemImage: "eye.slash.fill")
        }
        .buttonStyle(MacButtonStyle(.secondary, wide: true))
      }
    }
  }
}

/// 展示物理内存分布、压力状态、Top 5 内存进程列表与一键释放 RAM 动作的二级详情页。
struct MenuBarMemoryDetailView: View {
  let store: MenuBarStore

  var body: some View {
    let mem = store.snapshot?.memory
    let total = max(UInt64(1), mem?.totalBytes ?? 1)
    let pressure = mem?.pressure ?? .unknown

    VStack(spacing: 10) {
      GlassSurfaceCard(padding: 13, cornerRadius: 14) {
        VStack(alignment: .leading, spacing: 8) {
          HStack {
            Text(
              "\(MenuBarFormatters.formatMemoryBytes(mem?.usedBytes ?? 0)) / \(MenuBarFormatters.formatMemoryBytes(mem?.totalBytes ?? 0))"
            )
            .font(.system(size: 16, weight: .semibold, design: .rounded))
            .monospacedDigit()
            Spacer()
            StatusBadge(
              pressureText(pressure),
              tint: pressureTint(pressure)
            )
          }

          MenuBarSegmentedBar(
            segments: [
              MenuBarProgressSegment(
                id: "active",
                fraction: Double(mem?.activeBytes ?? 0) / Double(total),
                color: Theme.accentBlue
              ),
              MenuBarProgressSegment(
                id: "wired",
                fraction: Double(mem?.wiredBytes ?? 0) / Double(total),
                color: Theme.brewAmber
              ),
              MenuBarProgressSegment(
                id: "compressed",
                fraction: Double(mem?.compressedBytes ?? 0) / Double(total),
                color: Theme.caskViolet
              ),
            ],
            height: 7
          )

          HStack(spacing: 10) {
            compactPill(
              L10n.tr("menubar.memory.active"),
              MenuBarFormatters.formatMemoryBytes(mem?.activeBytes ?? 0),
              Theme.accentBlue
            )
            compactPill(
              L10n.tr("menubar.memory.wired"),
              MenuBarFormatters.formatMemoryBytes(mem?.wiredBytes ?? 0),
              Theme.brewAmber
            )
            compactPill(
              L10n.tr("menubar.memory.compressed"),
              MenuBarFormatters.formatMemoryBytes(mem?.compressedBytes ?? 0),
              Theme.caskViolet
            )
          }
        }
      }

      MenuBarTopProcessesCard(
        title: L10n.tr("menubar.memory.topProcessesTitle"),
        processes: store.displayedMemoryProcesses,
        isLoading: store.isLoadingProcesses,
        mode: .memory
      )

      Button {
        Task { await store.freeUpRam() }
      } label: {
        HStack(spacing: 6) {
          if store.isFreeingRam {
            ProgressView().controlSize(.small)
          } else {
            Image(systemName: "bolt.circle.fill")
          }
          Text(
            store.isFreeingRam
              ? L10n.tr("menubar.memory.action.freeing")
              : L10n.tr("menubar.memory.action.freeRam")
          )
        }
      }
      .buttonStyle(MacButtonStyle(.primary, wide: true))
      .disabled(store.isFreeingRam)
    }
  }

  /// 渲染带颜色指示圆点的紧凑内存分段标签块。
  private func compactPill(_ title: String, _ value: String, _ color: Color) -> some View {
    VStack(alignment: .leading, spacing: 2) {
      HStack(spacing: 4) {
        Circle().fill(color).frame(width: 6, height: 6)
        Text(title).font(.system(size: 10)).foregroundStyle(Theme.detail).lineLimit(1)
      }
      Text(value)
        .font(.system(size: 11.5, weight: .semibold))
        .monospacedDigit()
        .lineLimit(1)
    }
    .frame(maxWidth: .infinity, alignment: .leading)
  }

  /// 返回内存压力等级的本地化展示文本。
  private func pressureText(_ level: MemoryPressureLevel) -> String {
    switch level {
    case .normal: return L10n.tr("menubar.memory.pressure.normal")
    case .warning: return L10n.tr("menubar.memory.pressure.warning")
    case .critical: return L10n.tr("menubar.memory.pressure.critical")
    case .unknown: return L10n.tr("menubar.memory.pressure.unknown")
    }
  }

  /// 返回内存压力等级对应的语义颜色。
  private func pressureTint(_ level: MemoryPressureLevel) -> Color {
    switch level {
    case .normal: return Theme.safeEmerald
    case .warning: return Theme.brewAmber
    case .critical: return Theme.dangerCoral
    case .unknown: return Theme.detail
    }
  }
}

/// 展示 CPU 实时波形、分核负载网格、运行时长、芯片温度与 Top 5 高负载进程的二级详情页。
struct MenuBarCpuDetailView: View {
  let store: MenuBarStore

  var body: some View {
    let cpu = store.snapshot?.cpu
    let usage = cpu?.totalUsagePercent ?? 0
    let thermal = MenuBarFormatters.classifyThermalLevel(
      temperatureCelsius: cpu?.temperatureCelsius,
      usagePercent: usage
    )
    let history = store.metricsCoordinator.cpuHistory.samples.map { Double($0.totalUsagePercent) }

    VStack(spacing: 10) {
      GlassSurfaceCard(padding: 13, cornerRadius: 14) {
        VStack(alignment: .leading, spacing: 9) {
          HStack(alignment: .firstTextBaseline) {
            Text(String(format: "%.1f%%", usage))
              .font(.system(size: 22, weight: .semibold, design: .rounded))
              .monospacedDigit()
            Spacer()
            StatusBadge(
              MenuBarFormatters.formatTemperature(cpu?.temperatureCelsius) ?? thermal.displayName,
              systemImage: "thermometer.medium",
              tint: thermalTint(thermal)
            )
          }

          MenuBarSparklineView(
            values: history.isEmpty ? [Double(usage), Double(usage)] : history,
            maxValue: 100.0,
            tint: thermalTint(thermal)
          )
          .frame(height: 52)

          if let perCore = cpu?.perCoreUsagePercent, !perCore.isEmpty {
            MenuBarCoreGridView(coreLoads: perCore)
          }

          MenuBarMetricRow(
            L10n.tr("menubar.cpu.uptime"),
            value: MenuBarFormatters.formatUptime(cpu?.uptimeSecs ?? 0)
          )
          MenuBarMetricRow(
            L10n.tr("menubar.cpu.thermalState"),
            value: thermal.displayName,
            valueColor: thermalTint(thermal)
          )
        }
      }

      MenuBarTopProcessesCard(
        title: L10n.tr("menubar.cpu.topProcessesTitle"),
        processes: store.displayedCpuProcesses,
        isLoading: store.isLoadingProcesses,
        mode: .cpu
      )
    }
  }

  /// 返回散热压力对应的语义强调颜色。
  private func thermalTint(_ level: MenuBarThermalLevel) -> Color {
    switch level {
    case .nominal: return Theme.accentBlue
    case .warm: return Theme.brewAmber
    case .hot: return Theme.dangerCoral
    }
  }
}

/// 在内存与 CPU 详情页中复用的 Top 5 进程排行展示卡片。
private struct MenuBarTopProcessesCard: View {
  /// 区分进程排行按内存或按 CPU 占比格式化主指标列。
  enum DisplayMode {
    case memory
    case cpu
  }

  let title: String
  let processes: [TopConsumerEntry]
  let isLoading: Bool
  let mode: DisplayMode

  var body: some View {
    GlassSurfaceCard(padding: 12, cornerRadius: 14) {
      VStack(alignment: .leading, spacing: 7) {
        HStack {
          Text(title)
            .font(.system(size: 11.5, weight: .semibold))
            .foregroundStyle(Theme.detail)
          Spacer()
          if isLoading {
            ProgressView().controlSize(.mini)
          }
        }

        if processes.isEmpty {
          Text(L10n.tr("menubar.processes.empty"))
            .font(.system(size: 11.5))
            .foregroundStyle(Theme.detail)
            .padding(.vertical, 4)
        } else {
          ForEach(processes) { proc in
            HStack(spacing: 8) {
              TruncatedTooltipText(
                proc.name,
                font: .system(size: 11.5, weight: .medium),
                color: Theme.ink
              )
              Spacer(minLength: 6)
              Text(formattedMetric(for: proc))
                .font(.system(size: 11.5, weight: .semibold))
                .monospacedDigit()
                .foregroundStyle(Theme.detail)
            }
          }
        }
      }
    }
  }

  /// 按当前排行模式格式化单个进程的内存占用或 CPU 百分比。
  private func formattedMetric(for proc: TopConsumerEntry) -> String {
    switch mode {
    case .memory:
      return MenuBarFormatters.formatMemoryBytes(proc.memoryBytes)
    case .cpu:
      return String(format: "%.1f%%", proc.cpuPercent)
    }
  }
}
