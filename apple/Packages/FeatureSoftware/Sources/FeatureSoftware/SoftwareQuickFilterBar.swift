// 应用总览顶部快捷筛选芯片条，提供长期未用天数阈值、遗留架构与客观签名公证风险筛选。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 封装单个快捷风险筛选芯片的展示文案、视觉样式与点击动作配置。
private struct QuickFilterChipSpec {
  let title: String
  let symbol: String
  let count: Int
  let tint: Color
  let isSelected: Bool
  let isBusy: Bool
  let help: String
}

/// 面向全部应用视图的长期未用、遗留架构与签名公证风险快捷筛选条。
struct SoftwareQuickFilterBar: View {
  @Bindable var store: SoftwareStore

  var body: some View {
    ScrollView(.horizontal, showsIndicators: false) {
      HStack(spacing: 8) {
        unusedChipWithThresholdPicker
        quickChip(
          QuickFilterChipSpec(
            title: L10n.tr("software.filter.legacy"),
            symbol: "cpu",
            count: store.legacyCount,
            tint: Theme.brewAmber,
            isSelected: store.quickInsight == .legacy,
            isBusy: false,
            help: L10n.tr("software.filter.legacyTooltip")
          )
        ) {
          toggle(.legacy)
        }
        quickChip(
          QuickFilterChipSpec(
            title: L10n.tr("software.filter.signatureRisk"),
            symbol: "exclamationmark.shield",
            count: store.signatureRiskCount,
            tint: Theme.dangerCoral,
            isSelected: store.quickInsight == .signatureRisk,
            isBusy: store.isEnrichingSecurityMetadata,
            help: L10n.tr("software.filter.signatureRiskTooltip")
          )
        ) {
          toggle(.signatureRisk)
        }
        if store.quickInsight != .none {
          Button {
            withAnimation(.snappy(duration: 0.18)) {
              store.quickInsight = .none
            }
          } label: {
            HStack(spacing: 3) {
              Image(systemName: "xmark.circle.fill")
                .font(.system(size: 11))
              Text(L10n.tr("common.clearFilters"))
                .font(.system(size: 11.5, weight: .medium))
            }
            .foregroundStyle(Theme.detail)
            .padding(.horizontal, 9)
            .frame(height: 26)
            .background(Theme.field.opacity(0.8), in: Capsule())
          }
          .buttonStyle(.plain)
        }
      }
      .padding(.vertical, 1)
    }
    .fixedSize(horizontal: false, vertical: true)
  }

  private var unusedChipWithThresholdPicker: some View {
    let selected = store.quickInsight == .unused
    let tint = Theme.brewAmber
    return HStack(spacing: 0) {
      Button {
        toggle(.unused)
      } label: {
        HStack(spacing: 5) {
          Image(systemName: "clock.badge.exclamationmark")
            .font(.system(size: 11, weight: .semibold))
          Text(L10n.tr("software.filter.unused"))
            .font(.system(size: 11.5, weight: selected ? .semibold : .medium))
          Text("\(store.unusedCount)")
            .font(.system(size: 10.5, weight: .semibold).monospacedDigit())
            .padding(.horizontal, 5)
            .padding(.vertical, 1)
            .background(
              selected ? Color.white.opacity(0.24) : Theme.field,
              in: Capsule()
            )
        }
        .foregroundStyle(selected ? Color.white : Theme.ink)
        .padding(.leading, 10)
        .padding(.trailing, 6)
        .frame(height: 26)
        .contentShape(Rectangle())
      }
      .buttonStyle(.plain)
      .help(L10n.tr("software.filter.unusedTooltip", store.unusedDaysThreshold.rawValue))

      Rectangle()
        .fill(selected ? Color.white.opacity(0.28) : Theme.edge)
        .frame(width: 1, height: 13)

      Menu {
        Picker(
          L10n.tr("software.filter.unusedThresholdMenu"),
          selection: $store.unusedDaysThreshold
        ) {
          ForEach(UnusedDaysThreshold.allCases) { threshold in
            Text(threshold.displayName).tag(threshold)
          }
        }
        .pickerStyle(.inline)
      } label: {
        HStack(spacing: 3) {
          Text(store.unusedDaysThreshold.displayName)
            .font(.system(size: 11, weight: .medium).monospacedDigit())
          Image(systemName: "chevron.down")
            .font(.system(size: 8.5, weight: .semibold))
        }
        .foregroundStyle(selected ? Color.white.opacity(0.92) : Theme.detail)
        .padding(.leading, 6)
        .padding(.trailing, 9)
        .frame(height: 26)
        .contentShape(Rectangle())
      }
      .menuStyle(.borderlessButton)
      .menuIndicator(.hidden)
      .fixedSize()
      .help(L10n.tr("software.filter.unusedThresholdMenu"))
      .onChange(of: store.unusedDaysThreshold) {
        if store.quickInsight != .unused {
          store.quickInsight = .unused
        }
      }
    }
    .background(selected ? tint : Theme.paper.opacity(0.82), in: Capsule())
    .overlay(
      Capsule().strokeBorder(selected ? Color.clear : Theme.edge, lineWidth: 0.75)
    )
  }

  /// 渲染带计数徽标与可选加载态的快捷筛选胶囊按钮。
  private func quickChip(
    _ spec: QuickFilterChipSpec,
    action: @escaping () -> Void
  ) -> some View {
    Button(action: action) {
      HStack(spacing: 5) {
        Image(systemName: spec.symbol)
          .font(.system(size: 11, weight: .semibold))
          .foregroundStyle(
            spec.isSelected ? Color.white : (spec.count > 0 ? spec.tint : Theme.detail))
        Text(spec.title)
          .font(.system(size: 11.5, weight: spec.isSelected ? .semibold : .medium))
        if spec.isBusy {
          ProgressView().controlSize(.mini)
        } else {
          Text("\(spec.count)")
            .font(.system(size: 10.5, weight: .semibold).monospacedDigit())
            .padding(.horizontal, 5)
            .padding(.vertical, 1)
            .background(
              spec.isSelected
                ? Color.white.opacity(0.24)
                : (spec.count > 0 ? spec.tint.opacity(0.14) : Theme.field),
              in: Capsule()
            )
            .foregroundStyle(
              spec.isSelected ? Color.white : (spec.count > 0 ? spec.tint : Theme.detail))
        }
      }
      .foregroundStyle(spec.isSelected ? Color.white : Theme.ink)
      .padding(.horizontal, 10)
      .frame(height: 26)
      .background(spec.isSelected ? spec.tint : Theme.paper.opacity(0.82), in: Capsule())
      .overlay(
        Capsule().strokeBorder(spec.isSelected ? Color.clear : Theme.edge, lineWidth: 0.75)
      )
      .contentShape(Capsule())
    }
    .buttonStyle(.plain)
    .help(spec.help)
    .accessibilityAddTraits(spec.isSelected ? .isSelected : [])
  }

  /// 切换指定快捷筛选维度的选中状态。
  private func toggle(_ target: QuickInsightFilter) {
    withAnimation(.snappy(duration: 0.18)) {
      store.quickInsight = store.quickInsight == target ? .none : target
    }
  }
}
