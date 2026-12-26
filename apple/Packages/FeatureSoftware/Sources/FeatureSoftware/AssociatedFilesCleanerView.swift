// 单应用深层关联文件与缓存清理主视图，支持应用切换与清理预设选择。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 双栏布局的应用关联文件、缓存清理、重置与卸载视图。
struct AssociatedFilesCleanerView: View {
  /// 关联文件清理界面的快捷勾选预设模式。
  enum CleanPreset: String, CaseIterable, Identifiable {
    case cachesOnly
    case resetApp
    case fullUninstall

    var id: String { rawValue }
  }

  @Bindable var store: SoftwareStore
  let target: SoftwareItem

  @State var selectedArtifactIDs: Set<String> = []
  @State var activePreset: CleanPreset? = .cachesOnly
  @State var showHeuristicAIUnconfigured = false
  @State var pendingHeuristicAIReviewCount = 0
  @State private var compactSourceFilter: SoftwareFilter = .all
  @Environment(\.colorScheme) var scheme
  @Environment(\.fullDiskAccessActions) var fdaActions
  @Environment(\.aiReviewCoordinator) var aiCoordinator
  @Environment(\.aiConfigActions) var aiConfigActions

  var breakdown: AppStorageBreakdown? {
    store.breakdowns[target.id]
  }

  var isLoading: Bool {
    store.loadingBreakdownIDs.contains(target.id)
  }

  var artifacts: [AssociatedArtifact] {
    breakdown?.artifacts ?? []
  }

  var selectedArtifacts: [AssociatedArtifact] {
    artifacts.filter { selectedArtifactIDs.contains($0.id) && $0.isSelectableForRemoval }
  }

  var selectedBytes: UInt64 {
    selectedArtifacts.reduce(0) { $0 &+ ($1.sizeBytes ?? 0) }
  }

  var includesBinary: Bool {
    selectedArtifacts.contains { $0.category == .appBinary }
  }

  var canResetTarget: Bool {
    !target.isProtected && target.source != .system && target.source != .homebrewFormula
  }

  var isDestructiveResetSelection: Bool {
    canResetTarget
      && !includesBinary
      && (activePreset == .resetApp
        || selectedArtifacts.contains {
          [.userData, .preferences, .container, .groupContainer].contains($0.category)
        })
  }

  private var compactApps: [SoftwareItem] {
    let q = store.searchText.trimmingCharacters(in: .whitespacesAndNewlines)
    return store.visibleUniverse.filter { item in
      let matchFilter: Bool =
        switch compactSourceFilter {
        case .all: true
        case .appStore: item.source == .appStore
        case .brewCask: item.source == .homebrewCask || item.source == .homebrewFormula
        case .independent: item.source == .appBundle
        case .system: item.source == .system
        default: true
        }
      guard matchFilter else { return false }
      if q.isEmpty { return true }
      return item.name.localizedCaseInsensitiveContains(q)
        || item.installPath.localizedCaseInsensitiveContains(q)
    }
    .sorted { (store.totalBytes(for: $0) ?? 0) > (store.totalBytes(for: $1) ?? 0) }
  }

  var body: some View {
    HStack(alignment: .top, spacing: 18) {
      leftCompactSwitcher
        .frame(width: 268)

      rightFileCleanerPanel
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
    .task(id: target.id) {
      await store.loadBreakdown(for: target)
      let initial: CleanPreset =
        switch store.pendingInitialCleanerPreset {
        case .cachesOnly: .cachesOnly
        case .resetApp: canResetTarget ? .resetApp : .cachesOnly
        case .fullUninstall: target.isProtected ? .cachesOnly : .fullUninstall
        }
      applyPreset(initial)
    }
  }

  private var leftCompactSwitcher: some View {
    VStack(alignment: .leading, spacing: 10) {
      HStack(spacing: 4) {
        ForEach([SoftwareFilter.all, .appStore, .brewCask, .independent, .system]) { filter in
          let isSelected = compactSourceFilter == filter
          Button {
            compactSourceFilter = filter
          } label: {
            Text(compactLabel(for: filter))
              .font(.system(size: 11.5, weight: isSelected ? .semibold : .medium))
              .foregroundStyle(isSelected ? Color.white : Theme.detail)
              .padding(.horizontal, 9)
              .frame(height: 24)
              .background(isSelected ? Theme.primaryButton : Theme.field, in: Capsule())
          }
          .buttonStyle(.plain)
        }
      }

      OhMyMacScrollView(trailingInset: 0) {
        LazyVStack(spacing: 4) {
          ForEach(compactApps) { item in
            let isCurrent = item.id == target.id
            let cacheSize = store.cacheBytesForApp(item.id)
            Button {
              store.openDeepFileCleaner(for: item)
            } label: {
              HStack(spacing: 9) {
                SoftwareIcon(item: item, size: 34)
                VStack(alignment: .leading, spacing: 2) {
                  TruncatedTooltipText(
                    item.name, font: .system(size: 13, weight: .medium), color: Theme.ink)
                  HStack(spacing: 4) {
                    Text(item.sourceTitle)
                    if item.isProtected {
                      Image(systemName: "lock").font(.system(size: 9.5))
                    }
                  }
                  .font(.system(size: 11))
                  .foregroundStyle(Theme.detail)
                }
                Spacer(minLength: 4)
                VStack(alignment: .trailing, spacing: 2) {
                  Text(formatBytes(store.totalBytes(for: item) ?? 0))
                    .font(.system(size: 12, weight: .semibold).monospacedDigit())
                  if let cacheSize, cacheSize >= 1_000_000 {
                    Text(L10n.tr("cleaner.cacheBadge", formatBytes(cacheSize)))
                      .font(.system(size: 10.5).monospacedDigit())
                      .foregroundStyle(Theme.accentBlue)
                  }
                }
              }
              .padding(.horizontal, 10)
              .padding(.vertical, 8)
              .background(
                isCurrent ? Theme.selection : Color.clear,
                in: RoundedRectangle(cornerRadius: 12, style: .continuous)
              )
              .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
          }
        }
      }
    }
  }

  /// 返回紧凑筛选栏显示的来源简称文案。
  private func compactLabel(for filter: SoftwareFilter) -> String {
    switch filter {
    case .all: L10n.tr("software.filter.all")
    case .appStore: L10n.tr("software.filter.compact.appStore")
    case .brewCask: L10n.tr("software.filter.compact.brew")
    case .independent: L10n.tr("software.filter.compact.independent")
    case .system: L10n.tr("software.filter.compact.system")
    default: filter.displayName
    }
  }

  private var rightFileCleanerPanel: some View {
    let shape = RoundedRectangle(cornerRadius: 24, style: .continuous)
    return VStack(spacing: 0) {
      panelHeader
        .padding(.horizontal, 20)
        .padding(.top, 16)
        .padding(.bottom, 12)

      StorageCompositionBar(
        segments: [
          .init(
            id: "bin", label: L10n.tr("inspector.segment.binary"),
            bytes: breakdown?.binaryBytes ?? (target.diskBytes ?? 0),
            color: Theme.primaryButton),
          .init(
            id: "data", label: L10n.tr("cleaner.segment.userData"),
            bytes: breakdown?.userDataBytes ?? 0,
            color: Theme.storeIndigo),
          .init(
            id: "cache", label: L10n.tr("cleaner.segment.cacheLogs"),
            bytes: breakdown?.cacheBytes ?? 0, color: Theme.safeEmerald
          ),
        ],
        showLegend: true
      )
      .padding(.horizontal, 20)
      .padding(.bottom, 12)

      presetToolbar
        .padding(.horizontal, 20)
        .padding(.bottom, 12)

      MacRule()

      if isLoading && artifacts.isEmpty {
        VStack(spacing: 10) {
          ProgressView()
          Text(L10n.tr("cleaner.scanning", target.name))
            .font(.system(size: 13))
            .foregroundStyle(Theme.detail)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
      } else {
        OhMyMacScrollView(trailingInset: 2) {
          artifactGroupsContent
            .padding(18)
        }
      }

      MacRule()
      stickyFooter
        .padding(.horizontal, 20)
        .padding(.vertical, 12)
    }
    .background {
      ZStack {
        shape.fill(.thinMaterial)
        shape.fill(Theme.soft.opacity(scheme == .dark ? 0.72 : 0.78))
      }
    }
    .clipShape(shape)
    .overlay(shape.strokeBorder(Theme.edge, lineWidth: 0.8))
  }

  private var panelHeader: some View {
    HStack(spacing: 12) {
      SoftwareIcon(item: target, size: 44)
      VStack(alignment: .leading, spacing: 2) {
        HStack(spacing: 8) {
          Text(target.name)
            .font(.system(size: 17, weight: .semibold))
            .lineLimit(1)

          HStack(spacing: 3) {
            Button(L10n.tr("inspector.tab.overview")) { store.closeDeepFileCleaner() }
              .buttonStyle(.plain)
              .font(.system(size: 11.5, weight: .medium))
              .foregroundStyle(Theme.detail)
              .padding(.horizontal, 8)
              .frame(height: 22)

            Text(L10n.tr("cleaner.header.filesTab", artifacts.count))
              .font(.system(size: 11.5, weight: .semibold).monospacedDigit())
              .foregroundStyle(Theme.accentBlue)
              .padding(.horizontal, 9)
              .frame(height: 22)
              .background(Theme.selection, in: Capsule())
          }
          .padding(2)
          .background(Theme.field, in: Capsule())
        }

        Text(
          "v\(target.version ?? L10n.tr("common.unknown")) · \(target.sourceTitle)"
            + (target.bundleID.map { " · \($0)" } ?? "")
        )
        .font(.system(size: 11.5))
        .foregroundStyle(Theme.detail)
        .lineLimit(1)
        .truncationMode(.middle)
      }
      Spacer(minLength: 8)
      Text(formatBytes(breakdown?.totalBytes ?? (target.diskBytes ?? 0)))
        .font(.system(size: 16, weight: .semibold, design: .rounded).monospacedDigit())

      MacIconButton(L10n.tr("cleaner.header.backTooltip"), symbol: "xmark", style: .close) {
        store.closeDeepFileCleaner()
      }
    }
  }

  private var presetToolbar: some View {
    let cacheSum = artifacts.filter { $0.safeToClean && $0.confidence == .exact }
      .reduce(0 as UInt64) { $0 &+ ($1.sizeBytes ?? 0) }
    let resetSum = SoftwareStore.filterResettableArtifacts(for: target, from: artifacts)
      .reduce(0 as UInt64) { $0 &+ ($1.sizeBytes ?? 0) }
    let fullSum = artifacts.filter { $0.confidence == .exact && $0.isSelectableForRemoval }
      .reduce(0 as UInt64) { $0 &+ ($1.sizeBytes ?? 0) }

    return HStack(spacing: 8) {
      presetButton(
        .cachesOnly, title: L10n.tr("cleaner.preset.cachesWithSize", formatBytes(cacheSum)),
        tint: Theme.primaryButton,
        enabled: cacheSum > 0)
      if canResetTarget {
        presetButton(
          .resetApp, title: L10n.tr("cleaner.preset.resetWithSize", formatBytes(resetSum)),
          tint: Theme.accentBlue,
          enabled: resetSum > 0)
      }
      if !target.isProtected {
        presetButton(
          .fullUninstall, title: L10n.tr("cleaner.preset.uninstallWithSize", formatBytes(fullSum)),
          tint: Theme.dangerCoral,
          enabled: fullSum > 0)
      }
      Spacer()
      Button(
        selectedArtifactIDs.isEmpty
          ? L10n.tr("cleaner.selectAllExact") : L10n.tr("common.deselectAll")
      ) {
        if selectedArtifactIDs.isEmpty {
          applyPreset(target.isProtected ? .cachesOnly : .fullUninstall)
        } else {
          selectedArtifactIDs.removeAll()
          activePreset = nil
        }
      }
      .buttonStyle(MacButtonStyle(.link))
      .font(.system(size: 12))
    }
  }

  /// 渲染清理预设快速切换胶囊按钮。
  private func presetButton(_ preset: CleanPreset, title: String, tint: Color, enabled: Bool)
    -> some View
  {
    let active = activePreset == preset
    return Button {
      applyPreset(preset)
    } label: {
      Text(title)
        .font(.system(size: 12, weight: .semibold).monospacedDigit())
        .foregroundStyle(
          active ? Color.white : (preset == .fullUninstall ? Theme.dangerCoral : Theme.ink)
        )
        .padding(.horizontal, 12)
        .frame(height: 29)
        .background(
          active
            ? tint
            : (preset == .fullUninstall
              ? Theme.dangerCoral.opacity(0.08) : Theme.paper.opacity(0.85)),
          in: Capsule()
        )
        .overlay(
          Capsule().strokeBorder(
            active
              ? Color.clear
              : (preset == .fullUninstall ? Theme.dangerCoral.opacity(0.30) : Theme.edge),
            lineWidth: 0.75
          )
        )
    }
    .buttonStyle(.plain)
    .disabled(!enabled)
    .opacity(enabled ? 1 : 0.45)
  }
}
