// 偏好设置页智能养护扫描范围自定义分区，读取并持久化保存五维扫描与深度扫描偏好。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 偏好设置中的智能养护五维扫描范围与深度模式配置视图。
struct SettingsSmartCareSection: View {
  private let engine: any OhMyMacEngineProtocol
  @State private var preferences: SmartCarePreferences
  @State private var errorMessage: String?

  /// 使用指定核心引擎初始化智能养护偏好设置分区。
  init(engine: any OhMyMacEngineProtocol) {
    self.engine = engine
    let initial = (try? engine.smartCarePreferences()) ?? SmartCarePreferences()
    _preferences = State(initialValue: initial)
  }

  private var activeDimensionCount: Int {
    [
      preferences.includeCleanup,
      preferences.includeProtection,
      preferences.includePerformance,
      preferences.includeUpdates,
      preferences.includeClutter,
    ].filter { $0 }.count
  }

  var body: some View {
    VStack(alignment: .leading, spacing: 7) {
      HStack {
        MacSectionTitle(L10n.tr("settings.smartCare.section"))
        Spacer()
        Text(L10n.tr("settings.smartCare.activeCount", activeDimensionCount))
          .font(.system(size: 11, weight: .medium).monospacedDigit())
          .foregroundStyle(Theme.detail)
      }

      MacGroup {
        VStack(spacing: 0) {
          preferenceRow(
            title: L10n.tr("settings.smartCare.cleanup"),
            hint: L10n.tr("settings.smartCare.cleanupHint"),
            binding: makeBinding(\.includeCleanup)
          )
          MacRule()
          preferenceRow(
            title: L10n.tr("settings.smartCare.protection"),
            hint: L10n.tr("settings.smartCare.protectionHint"),
            binding: makeBinding(\.includeProtection)
          )
          MacRule()
          preferenceRow(
            title: L10n.tr("settings.smartCare.performance"),
            hint: L10n.tr("settings.smartCare.performanceHint"),
            binding: makeBinding(\.includePerformance)
          )
          MacRule()
          preferenceRow(
            title: L10n.tr("settings.smartCare.updates"),
            hint: L10n.tr("settings.smartCare.updatesHint"),
            binding: makeBinding(\.includeUpdates)
          )
          MacRule()
          preferenceRow(
            title: L10n.tr("settings.smartCare.clutter"),
            hint: L10n.tr("settings.smartCare.clutterHint"),
            binding: makeBinding(\.includeClutter)
          )
          MacRule()
          preferenceRow(
            title: L10n.tr("settings.smartCare.deepScan"),
            hint: L10n.tr("settings.smartCare.deepScanHint"),
            binding: makeBinding(\.deepScanEnabled)
          )

          if let errorMessage {
            MacRule()
            Text(errorMessage)
              .font(.system(size: 11.5))
              .foregroundStyle(Theme.dangerCoral)
              .frame(maxWidth: .infinity, alignment: .leading)
              .padding(.vertical, 8)
          }
        }
      }
    }
    .onAppear { reloadPreferences() }
  }

  /// 渲染单行带说明文案与开关控件的扫描维度偏好项。
  private func preferenceRow(
    title: String,
    hint: String,
    binding: Binding<Bool>
  ) -> some View {
    HStack(spacing: 12) {
      VStack(alignment: .leading, spacing: 2) {
        Text(title).fontWeight(.medium)
        Text(hint)
          .font(.system(size: 11))
          .foregroundStyle(Theme.detail)
          .fixedSize(horizontal: false, vertical: true)
      }
      Spacer(minLength: 8)
      Toggle(title, isOn: binding)
        .labelsHidden()
        .toggleStyle(.switch)
    }
    .padding(.vertical, 9)
  }

  /// 为指定偏好布尔字段创建即时持久化落盘的双向绑定。
  private func makeBinding(_ keyPath: WritableKeyPath<SmartCarePreferences, Bool>) -> Binding<Bool>
  {
    Binding(
      get: { preferences[keyPath: keyPath] },
      set: { nextValue in
        var updated = preferences
        updated[keyPath: keyPath] = nextValue
        persistPreferences(updated)
      }
    )
  }

  /// 从底层持久化存储重新加载最新智能养护扫描偏好。
  private func reloadPreferences() {
    if let loaded = try? engine.smartCarePreferences() {
      preferences = loaded
    }
  }

  /// 将更新后的智能养护偏好配置保存至 SQLite 持久化存储。
  private func persistPreferences(_ updated: SmartCarePreferences) {
    do {
      preferences = try engine.saveSmartCarePreferences(updated)
      errorMessage = nil
    } catch {
      errorMessage = L10n.tr("settings.smartCare.saveFailed", error.localizedDescription)
    }
  }
}
