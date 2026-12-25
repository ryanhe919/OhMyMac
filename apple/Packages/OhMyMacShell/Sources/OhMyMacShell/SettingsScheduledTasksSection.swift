// 偏好设置页严格只读定时计划任务配置分区，展示只读安全护盾徽章、周期与时段选择器及手动立即巡检入口。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 偏好设置中的严格只读定时计划任务（智能养护静默巡检与威胁库检查）配置分区视图。
public struct SettingsScheduledTasksSection: View {
  private static let hourOptions: [UInt8] = Array(0...23)  // 支持选择的 24 小时制偏好执行时段列表

  @Bindable private var coordinator: BackgroundDaemonCoordinator
  private let timeZone: TimeZone

  /// 使用共享后台守护协调器与可选展示时区初始化定时计划任务设置分区视图。
  public init(
    coordinator: BackgroundDaemonCoordinator,
    timeZone: TimeZone = .current
  ) {
    self.coordinator = coordinator
    self.timeZone = timeZone
  }

  public var body: some View {
    VStack(alignment: .leading, spacing: 7) {
      HStack(spacing: 8) {
        MacSectionTitle(L10n.tr("settings.scheduledTasks.section"))
        Spacer(minLength: 6)
        Label(
          L10n.tr("settings.scheduledTasks.readOnlyBadge"),
          systemImage: "checkmark.shield.fill"
        )
        .font(.system(size: 10, weight: .semibold))
        .lineLimit(1)
        .fixedSize()
        .foregroundStyle(Theme.safeEmerald)
        .padding(.horizontal, 7)
        .padding(.vertical, 3)
        .background(Theme.safeEmerald.opacity(0.12), in: Capsule())
      }

      MacGroup {
        VStack(spacing: 0) {
          readOnlyNoticeRow
          ForEach(coordinator.scheduledTaskRules) { rule in
            MacRule()
            ruleRow(rule)
          }
          if let error = coordinator.lastError {
            MacRule()
            Text(error)
              .font(.system(size: 11.5))
              .foregroundStyle(Theme.dangerCoral)
              .frame(maxWidth: .infinity, alignment: .leading)
              .padding(.vertical, 8)
          }
        }
      }
    }
  }

  private var readOnlyNoticeRow: some View {
    HStack(alignment: .top, spacing: 8) {
      Image(systemName: "lock.shield.fill")
        .font(.system(size: 13))
        .foregroundStyle(Theme.safeEmerald)
        .padding(.top, 1)
      Text(L10n.tr("settings.scheduledTasks.readOnlyNotice"))
        .font(.system(size: 11))
        .foregroundStyle(Theme.detail)
        .fixedSize(horizontal: false, vertical: true)
    }
    .frame(maxWidth: .infinity, alignment: .leading)
    .padding(.vertical, 9)
  }

  /// 渲染单条只读定时计划任务规则的开关、频率/小时选择器、上次执行摘要与立即巡检按钮。
  private func ruleRow(_ rule: ScheduledTaskRule) -> some View {
    VStack(alignment: .leading, spacing: 8) {
      ruleHeaderRow(rule)
      ruleScheduleControlsRow(rule)
      ruleFooterRow(rule)
    }
    .padding(.vertical, 10)
  }

  /// 渲染单条计划任务规则的标题、只读说明与启用切换开关。
  private func ruleHeaderRow(_ rule: ScheduledTaskRule) -> some View {
    HStack(spacing: 12) {
      VStack(alignment: .leading, spacing: 2) {
        Text(rule.kind.displayName).fontWeight(.medium)
        Text(rule.kind.detailHint)
          .font(.system(size: 11))
          .foregroundStyle(Theme.detail)
          .fixedSize(horizontal: false, vertical: true)
      }
      Spacer(minLength: 8)
      Toggle(
        rule.kind.displayName,
        isOn: Binding(
          get: { rule.enabled },
          set: { next in
            var updated = rule
            updated.enabled = next
            Task { await coordinator.updateScheduledTaskRule(updated) }
          }
        )
      )
      .labelsHidden()
      .toggleStyle(.switch)
      .disabled(coordinator.isMutating)
    }
  }

  /// 渲染单条计划任务规则的执行频率与偏好时段下拉选择器。
  private func ruleScheduleControlsRow(_ rule: ScheduledTaskRule) -> some View {
    HStack(spacing: 10) {
      Text(L10n.tr("settings.scheduledTasks.frequency"))
        .font(.system(size: 11.5))
        .foregroundStyle(rule.enabled ? Theme.ink : Theme.detail)

      Picker(
        L10n.tr("settings.scheduledTasks.frequency"),
        selection: Binding(
          get: { rule.frequency },
          set: { next in
            var updated = rule
            updated.frequency = next
            Task { await coordinator.updateScheduledTaskRule(updated) }
          }
        )
      ) {
        ForEach(ScheduleFrequency.allCases) { option in
          Text(option.displayName).tag(option)
        }
      }
      .labelsHidden()
      .pickerStyle(.menu)
      .frame(width: 110)
      .disabled(!rule.enabled || coordinator.isMutating)

      Spacer(minLength: 6)

      Text(L10n.tr("settings.scheduledTasks.preferredHour"))
        .font(.system(size: 11.5))
        .foregroundStyle(rule.enabled ? Theme.ink : Theme.detail)

      Picker(
        L10n.tr("settings.scheduledTasks.preferredHour"),
        selection: Binding(
          get: { rule.preferredHour },
          set: { next in
            var updated = rule
            updated.preferredHour = next
            Task { await coordinator.updateScheduledTaskRule(updated) }
          }
        )
      ) {
        ForEach(Self.hourOptions, id: \.self) { hour in
          Text(String(format: "%02d:00", hour)).tag(hour)
        }
      }
      .labelsHidden()
      .pickerStyle(.menu)
      .frame(width: 92)
      .disabled(!rule.enabled || rule.frequency == .off || coordinator.isMutating)
    }
  }

  /// 渲染单条计划任务规则的上次/下次巡检时间摘要与手动立即只读巡检按钮。
  private func ruleFooterRow(_ rule: ScheduledTaskRule) -> some View {
    let isRunning = coordinator.runningTaskKind == rule.kind
    return HStack(alignment: .center, spacing: 8) {
      VStack(alignment: .leading, spacing: 2) {
        Text(lastRunLine(for: rule))
          .font(.system(size: 11))
          .foregroundStyle(Theme.detail)
          .lineLimit(1)
        if let nextEpoch = rule.nextRunEpochSecs, rule.enabled, rule.frequency != .off {
          Text(
            L10n.tr("settings.scheduledTasks.nextRun", Self.formatEpoch(nextEpoch, in: timeZone))
          )
          .font(.system(size: 10.5, design: .monospaced))
          .foregroundStyle(Theme.detail)
          .lineLimit(1)
        }
        if let summary = rule.localizedLastRunSummary, !summary.isEmpty {
          Text(summary)
            .font(.system(size: 10.5))
            .foregroundStyle(Theme.detail)
            .lineLimit(2)
            .fixedSize(horizontal: false, vertical: true)
            .help(summary)
        }
      }
      .frame(maxWidth: .infinity, alignment: .leading)

      Button {
        Task { _ = await coordinator.runScheduledTaskNow(kind: rule.kind) }
      } label: {
        HStack(spacing: 5) {
          if isRunning {
            ProgressView().controlSize(.small)
          } else {
            Image(systemName: "play.circle")
          }
          Text(
            isRunning
              ? L10n.tr("settings.scheduledTasks.running")
              : L10n.tr("settings.scheduledTasks.runNow")
          )
        }
      }
      .buttonStyle(MacButtonStyle(.secondary))
      .disabled(coordinator.runningTaskKind != nil)
      .fixedSize()
    }
  }

  /// 生成规则上次执行时间的本地化摘要文本。
  private func lastRunLine(for rule: ScheduledTaskRule) -> String {
    guard let epoch = rule.lastRunEpochSecs, epoch > 0 else {
      return L10n.tr("settings.scheduledTasks.neverRun")
    }
    return L10n.tr("settings.scheduledTasks.lastRun", Self.formatEpoch(epoch, in: timeZone))
  }

  /// 将 Unix 秒级时间戳按指定时区格式化为紧凑的日期时间文本。
  private static func formatEpoch(_ epochSecs: Int64, in timeZone: TimeZone) -> String {
    let formatter = DateFormatter()
    formatter.locale = Locale(identifier: "en_US_POSIX")
    formatter.timeZone = timeZone
    formatter.dateFormat = "yyyy-MM-dd HH:mm"
    return formatter.string(from: Date(timeIntervalSince1970: TimeInterval(epochSecs)))
  }
}
