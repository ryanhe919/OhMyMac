// 扩展与插件统一管理主工作区视图，展示概览指标、分类筛选条、受限告警与扩展明细列表。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 面向系统扩展、传统插件、音频插件与浏览器扩展的统一管理视图。
struct ExtensionsManagerView: View {
  @Bindable var store: SoftwareStore
  @State private var showExtensionAIUnconfigured = false
  @State private var pendingExtensionAIReviewCount = 0
  @Environment(\.macLayout) private var layout
  @Environment(\.fullDiskAccessActions) private var fdaActions
  @Environment(\.aiReviewCoordinator) private var aiCoordinator
  @Environment(\.aiConfigActions) private var aiConfigActions

  var body: some View {
    VStack(alignment: .leading, spacing: 0) {
      if store.isScanningExtensions && store.extensionInventory == nil {
        loadingState
      } else if let inventory = store.extensionInventory {
        populatedWorkspace(inventory)
      } else {
        unscannedEmptyState
      }
    }
    .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
    .sheet(item: $store.pendingExtensionRemoval) { request in
      ExtensionRemovalConfirmationSheet(
        request: request,
        isRemoving: store.isRemovingExtension,
        onConfirm: {
          Task { await store.confirmRemovePendingExtension() }
        },
        onCancel: {
          store.cancelRemovePendingExtension()
        }
      )
    }
  }

  private var loadingState: some View {
    VStack(spacing: 12) {
      ProgressView()
      Text(L10n.tr("ext.scanning"))
        .font(.system(size: 13.5))
        .foregroundStyle(Theme.detail)
    }
    .frame(maxWidth: .infinity, maxHeight: .infinity)
  }

  private var unscannedEmptyState: some View {
    VStack(spacing: 12) {
      Image(systemName: "puzzlepiece.extension")
        .font(.system(size: 34))
        .foregroundStyle(Theme.accentBlue)
      Text(L10n.tr("ext.hero.title"))
        .font(.system(size: 17, weight: .semibold))
      Text(L10n.tr("ext.hero.subtitle"))
        .font(.system(size: 12.5))
        .foregroundStyle(Theme.detail)
        .multilineTextAlignment(.center)
        .frame(maxWidth: 440)
      Button(L10n.tr("ext.empty.scanNow")) {
        Task { await store.loadExtensions(force: true) }
      }
      .buttonStyle(MacButtonStyle(.primary))
      .padding(.top, 4)
    }
    .frame(maxWidth: .infinity, maxHeight: .infinity)
    .padding(24)
  }

  /// 渲染已盘点完成后的扩展管理主工作区。
  private func populatedWorkspace(_ inventory: ExtensionInventory) -> some View {
    let visible = store.filteredExtensions
    return VStack(alignment: .leading, spacing: 12) {
      summaryHeader(inventory)

      if let status = store.extensionStatusMessage {
        statusBanner(status)
      }

      if !inventory.warnings.isEmpty {
        warningsBanner(inventory.warnings)
      }

      filterBar

      if let aiCoordinator {
        SoftwareAIBatchBannerView(
          domain: .softwareExtensions,
          itemIDs: visible.map(\.id),
          coordinator: aiCoordinator,
          configActions: aiConfigActions,
          pendingReviewCount: pendingExtensionAIReviewCount,
          showUnconfiguredNotice: $showExtensionAIUnconfigured,
          onApplySafe: nil
        )
      }

      if visible.isEmpty {
        filteredEmptyState
      } else {
        OhMyMacScrollView(trailingInset: 2) {
          LazyVStack(spacing: 8) {
            ForEach(visible) { item in
              ExtensionItemRow(
                item: item,
                isToggling: store.togglingExtensionIDs.contains(item.id),
                onToggle: { enabled in
                  Task { await store.toggleExtension(item, enabled: enabled) }
                },
                onReveal: {
                  MacOSHostServices.revealInFinder(path: item.path)
                },
                onRequestRemove: {
                  store.requestRemoveExtension(item)
                }
              )
            }
          }
          .padding(.bottom, 16)
        }
      }
    }
  }

  /// 渲染扩展与插件总览指标卡条与功能说明。
  private func summaryHeader(_ inventory: ExtensionInventory) -> some View {
    let columns = Array(repeating: GridItem(.flexible(), spacing: 10), count: 4)
    return VStack(alignment: .leading, spacing: 10) {
      VStack(alignment: .leading, spacing: 2) {
        Text(L10n.tr("ext.hero.title"))
          .font(.system(size: 14.5, weight: .semibold))
          .foregroundStyle(Theme.ink)
        Text(L10n.tr("ext.hero.subtitle"))
          .font(.system(size: 12))
          .foregroundStyle(Theme.detail)
          .lineLimit(2)
      }

      LazyVGrid(columns: columns, spacing: 10) {
        metricTile(
          title: L10n.tr("ext.metric.total"),
          value: inventory.items.count.formatted(),
          symbol: "puzzlepiece.extension",
          tint: Theme.accentBlue
        )
        metricTile(
          title: L10n.tr("ext.metric.enabled"),
          value: inventory.enabledCount.formatted(),
          symbol: "checkmark.circle",
          tint: Theme.safeEmerald
        )
        metricTile(
          title: L10n.tr("ext.metric.removable"),
          value: inventory.removableCount.formatted(),
          symbol: "trash",
          tint: Theme.brewAmber
        )
        metricTile(
          title: L10n.tr("ext.metric.totalSize"),
          value: formatExtensionBytes(inventory.totalSizeBytes),
          symbol: "internaldrive",
          tint: Theme.caskViolet
        )
      }
    }
  }

  /// 渲染单个紧凑扩展统计指标卡片。
  private func metricTile(
    title: String,
    value: String,
    symbol: String,
    tint: Color
  ) -> some View {
    GlassSurfaceCard(padding: 10, cornerRadius: 13) {
      HStack(spacing: 10) {
        Image(systemName: symbol)
          .font(.system(size: 13, weight: .semibold))
          .foregroundStyle(tint)
          .frame(width: 28, height: 28)
          .background(tint.opacity(0.13), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        VStack(alignment: .leading, spacing: 2) {
          Text(title)
            .font(.system(size: 11.5, weight: .medium))
            .foregroundStyle(Theme.detail)
            .lineLimit(1)
          Text(value)
            .font(.system(size: 15, weight: .semibold, design: .rounded))
            .monospacedDigit()
            .foregroundStyle(Theme.ink)
            .lineLimit(1)
            .minimumScaleFactor(0.8)
        }
        Spacer(minLength: 0)
      }
    }
  }

  private var filterBar: some View {
    HStack(spacing: 10) {
      ScrollView(.horizontal, showsIndicators: false) {
        MacFloatingGlassBar(
          selection: $store.selectedExtensionFilter,
          options: ExtensionFilterGroup.allCases,
          title: { $0.displayName },
          badge: { store.extensionCount(for: $0).formatted() },
          help: { $0.displayName }
        )
      }
      .fixedSize(horizontal: false, vertical: true)

      Toggle(isOn: $store.hideAppleBuiltInExtensions) {
        Text(L10n.tr("ext.toggle.hideApple"))
          .font(.system(size: 11.5, weight: .medium))
          .foregroundStyle(Theme.detail)
      }
      .toggleStyle(.checkbox)
      .fixedSize()

      if let aiCoordinator {
        let targets = store.filteredExtensions
        AIReviewActionButton(
          AIReviewLabels.reviewButton,
          loadingTitle: AIReviewLabels.reviewingButton,
          tooltip: AIReviewLabels.privacyMetadataOnlyNotice,
          isLoading: aiCoordinator.isReviewing(domain: .softwareExtensions),
          isCompact: true,
          isDisabled: targets.isEmpty || store.isScanningExtensions
        ) {
          triggerExtensionsAIReview(items: targets, coordinator: aiCoordinator)
        }
      }
    }
    .padding(.top, layout.short ? 0 : 2)
  }

  /// 对当前筛选结果中的扩展与插件批量发起 AI 审核并在未配置时打开快捷配置。
  private func triggerExtensionsAIReview(
    items: [ExtensionItem],
    coordinator: AIReviewCoordinator
  ) {
    guard !items.isEmpty else { return }
    guard coordinator.isActiveProviderConfigured else {
      if let aiConfigActions {
        aiConfigActions.openQuickSetup()
      } else {
        showExtensionAIUnconfigured = true
      }
      return
    }
    showExtensionAIUnconfigured = false
    pendingExtensionAIReviewCount = items.count
    let inputs = items.map(SoftwareAIReviewSupport.makeExtensionInput(from:))
    Task {
      await coordinator.review(domain: .softwareExtensions, items: inputs)
      pendingExtensionAIReviewCount = 0
    }
  }

  /// 渲染最近一次扩展启停或移除操作的状态反馈横幅。
  private func statusBanner(_ message: String) -> some View {
    HStack(spacing: 8) {
      Image(systemName: "checkmark.circle.fill")
        .foregroundStyle(Theme.safeEmerald)
      Text(message)
        .font(.system(size: 12.5, weight: .medium))
        .foregroundStyle(Theme.ink)
        .lineLimit(2)
      Spacer(minLength: 8)
      MacIconButton(L10n.tr("common.close"), symbol: "xmark", style: .close) {
        store.dismissExtensionStatusMessage()
      }
    }
    .padding(.horizontal, 12)
    .padding(.vertical, 8)
    .macGlassPanel(cornerRadius: 12)
  }

  /// 渲染扫描受限目录告警条并提供完全磁盘访问权限引导入口。
  private func warningsBanner(_ warnings: [String]) -> some View {
    let joined = warnings.joined(separator: "\n")
    return HStack(spacing: 10) {
      Image(systemName: "exclamationmark.shield")
        .foregroundStyle(Theme.brewAmber)
      Text(L10n.tr("ext.warnings.title", warnings.count))
        .font(.system(size: 12, weight: .medium))
        .foregroundStyle(Theme.ink)
        .help(joined)
      Spacer(minLength: 8)
      if let fdaActions {
        Button(L10n.tr("ext.warnings.openFda")) {
          fdaActions.openGuide()
        }
        .buttonStyle(MacButtonStyle(.link))
      }
    }
    .padding(.horizontal, 12)
    .padding(.vertical, 8)
    .macGlassPanel(cornerRadius: 12)
  }

  private var filteredEmptyState: some View {
    VStack(spacing: 10) {
      Image(systemName: "line.3.horizontal.decrease.circle")
        .font(.system(size: 30))
        .foregroundStyle(Theme.detail)
      Text(L10n.tr("ext.empty.title"))
        .font(.system(size: 15.5, weight: .semibold))
      Text(L10n.tr("ext.empty.subtitle"))
        .font(.system(size: 12.5))
        .foregroundStyle(Theme.detail)
        .multilineTextAlignment(.center)
        .frame(maxWidth: 380)
      Button(L10n.tr("common.resetFilters")) {
        store.selectedExtensionFilter = .all
        store.hideAppleBuiltInExtensions = false
        store.searchText = ""
      }
      .buttonStyle(MacButtonStyle(.secondary))
      .padding(.top, 4)
    }
    .frame(maxWidth: .infinity, maxHeight: .infinity)
    .padding(24)
  }
}

/// 将扩展占用字节数格式化为可读的文件大小字符串。
func formatExtensionBytes(_ bytes: UInt64) -> String {
  ByteCountFormatter.string(fromByteCount: Int64(clamping: bytes), countStyle: .file)
}
