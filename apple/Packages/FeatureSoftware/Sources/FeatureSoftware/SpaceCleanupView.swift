// 全局空间清理主视图，汇总孤立残留、快捷缓存与高占用应用缓存。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 全局空间回收与缓存清理主工作区视图。
struct SpaceCleanupView: View {
  @Bindable var store: SoftwareStore
  @State var showOrphanAIUnconfigured = false
  @State var pendingOrphanAIReviewCount = 0
  @Environment(\.colorScheme) var scheme
  @Environment(\.fullDiskAccessActions) var fdaActions
  @Environment(\.aiReviewCoordinator) var aiCoordinator
  @Environment(\.aiConfigActions) var aiConfigActions

  private var report: GlobalSpaceReport? { store.spaceReport }

  private var query: String {
    store.searchText.trimmingCharacters(in: .whitespacesAndNewlines)
  }

  private var filteredOrphans: [OrphanLeftoverGroup] {
    store.filteredSpaceOrphans(query: query)
  }

  private var filteredQuickItems: [AssociatedArtifact] {
    store.filteredSpaceQuickItems(query: query)
  }

  private var filteredAppCaches: [AppCacheSummary] {
    store.filteredSpaceAppCaches(query: query)
  }

  private var selectedArtifacts: [AssociatedArtifact] {
    store.selectedSpaceArtifacts(matching: query)
  }

  private var selectedBytes: UInt64 {
    selectedArtifacts.reduce(0) { $0 &+ ($1.sizeBytes ?? 0) }
  }

  var body: some View {
    VStack(spacing: 0) {
      if store.isScanningSpace && report == nil {
        VStack(spacing: 12) {
          ProgressView()
          Text(L10n.tr("space.scanning"))
            .font(.system(size: 13.5))
            .foregroundStyle(Theme.detail)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
      } else if let report {
        OhMyMacScrollView(trailingInset: 2) {
          VStack(alignment: .leading, spacing: 18) {
            heroBanner(report)

            if !filteredOrphans.isEmpty {
              let orphanBytes = filteredOrphans.reduce(0 as UInt64) { $0 &+ $1.totalBytes }
              orphanSection(filteredOrphans, totalBytes: orphanBytes)
            }

            if !filteredQuickItems.isEmpty {
              let quickBytes = filteredQuickItems.reduce(0 as UInt64) { $0 &+ ($1.sizeBytes ?? 0) }
              quickCleanSection(filteredQuickItems, totalBytes: quickBytes)
            }

            let cacheBytes = filteredAppCaches.reduce(0 as UInt64) { $0 &+ $1.cacheBytes }
            appCachesSection(filteredAppCaches, totalBytes: cacheBytes)
          }
          .padding(.bottom, 16)
        }

        MacRule()
        bottomTrustStrip(report)
      } else {
        VStack(spacing: 12) {
          Image(systemName: "sparkles")
            .font(.system(size: 32))
            .foregroundStyle(Theme.accentBlue)
          Text(L10n.tr("space.empty.title"))
            .font(.system(size: 16, weight: .semibold))
          Button(L10n.tr("space.empty.action")) {
            Task { await store.loadGlobalSpace(force: true) }
          }
          .buttonStyle(MacButtonStyle(.primary))
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
      }
    }
  }

  /// 渲染顶部可回收空间总览与一键清理横幅。
  private func heroBanner(_ report: GlobalSpaceReport) -> some View {
    let shape = RoundedRectangle(cornerRadius: 22, style: .continuous)
    return HStack(spacing: 20) {
      VStack(alignment: .leading, spacing: 8) {
        Text(L10n.tr("space.hero.label"))
          .font(.system(size: 12, weight: .medium))
          .foregroundStyle(Theme.detail)

        HStack(alignment: .center, spacing: 10) {
          Text(formatBytes(report.totalReclaimableBytes))
            .font(.system(size: 28, weight: .bold, design: .rounded).monospacedDigit())

          Label(L10n.tr("space.hero.safeBadge"), systemImage: "checkmark.shield")
            .font(.system(size: 11, weight: .semibold))
            .foregroundStyle(Theme.safeEmerald)
            .padding(.horizontal, 9)
            .padding(.vertical, 4)
            .background(Theme.safeEmerald.opacity(0.12), in: Capsule())
        }

        StorageCompositionBar(
          segments: [
            .init(
              id: "cache", label: L10n.tr("space.hero.segmentCache"), bytes: report.totalCacheBytes,
              color: Theme.safeEmerald),
            .init(
              id: "quick", label: L10n.tr("space.hero.segmentQuick"),
              bytes: report.totalQuickCleanBytes,
              color: Theme.accentBlue),
            .init(
              id: "orphan", label: L10n.tr("space.hero.segmentOrphan"),
              bytes: report.totalOrphanBytes,
              color: Theme.storeIndigo),
          ],
          showLegend: true
        )
      }
      .frame(maxWidth: .infinity, alignment: .leading)

      HStack(spacing: 10) {
        Button(L10n.tr("space.hero.selectSafe")) {
          store.selectAllSafeSpaceItems()
        }
        .buttonStyle(MacButtonStyle(.secondary))

        Button {
          triggerCleanSelected()
        } label: {
          HStack(spacing: 6) {
            Image(systemName: "sparkles")
            Text(L10n.tr("space.hero.cleanSelected", formatBytes(selectedBytes)))
          }
        }
        .buttonStyle(MacButtonStyle(.primary))
        .disabled(selectedArtifacts.isEmpty)
      }
    }
    .padding(20)
    .background {
      ZStack {
        shape.fill(.thinMaterial)
        LinearGradient(
          colors: [
            Theme.accentBlue.opacity(scheme == .dark ? 0.14 : 0.08),
            Theme.safeEmerald.opacity(scheme == .dark ? 0.10 : 0.06),
          ],
          startPoint: .topLeading,
          endPoint: .bottomTrailing
        )
        .clipShape(shape)
      }
    }
    .overlay(shape.strokeBorder(Theme.edge, lineWidth: 0.85))
  }

  /// 渲染底部权限提示、安全说明与已选统计栏。
  private func bottomTrustStrip(_ report: GlobalSpaceReport) -> some View {
    HStack(spacing: 8) {
      Image(systemName: "checkmark.shield")
        .foregroundStyle(Theme.safeEmerald)
      Text(
        report.restrictedDirCount > 0
          ? L10n.tr("space.footer.trustSkipped", Int(report.restrictedDirCount))
          : L10n.tr("space.footer.trust")
      )
      .font(.system(size: 11.5))
      .foregroundStyle(Theme.detail)
      if report.restrictedDirCount > 0 {
        Button(L10n.tr("fda.openPermissionGuide")) {
          if let fdaActions {
            fdaActions.startCoach()
          } else {
            MacOSHostServices.openFullDiskAccessSettings()
          }
        }
        .buttonStyle(.plain)
        .font(.system(size: 11.5, weight: .medium))
        .foregroundStyle(Theme.accentBlue)
        .help(L10n.tr("fda.openPermissionGuideTooltip"))
      }
      Spacer()
      Text(L10n.tr("space.footer.selected", selectedArtifacts.count, formatBytes(selectedBytes)))
        .font(.system(size: 12, weight: .medium).monospacedDigit())
        .foregroundStyle(Theme.ink)
    }
    .padding(.top, 10)
  }

  /// 整理当前已选清理目标并发起废纸篓确认流程。
  private func triggerCleanSelected() {
    let targets = selectedArtifacts
    guard !targets.isEmpty else { return }

    let targetIDs = Set(targets.map(\.id))
    var relatedAppIDs = Set(
      (report?.appCacheSummaries ?? [])
        .filter { summary in summary.artifacts.contains { targetIDs.contains($0.id) } }
        .map(\.appID)
    )
    for art in targets where art.category == .shipItUpdater {
      for app in store.items {
        if let bid = app.bundleID, art.path.localizedCaseInsensitiveContains(bid) {
          relatedAppIDs.insert(app.id)
        } else if art.path.localizedCaseInsensitiveContains(app.name) {
          relatedAppIDs.insert(app.id)
        }
      }
    }
    let relatedApps = store.items.filter { relatedAppIDs.contains($0.id) }
    let includesUserData = targets.contains { !$0.category.isSafeCache }

    store.requestTrash(
      artifacts: targets,
      title: query.isEmpty
        ? L10n.tr("space.confirm.titleAll") : L10n.tr("space.confirm.titleFiltered"),
      subtitle: includesUserData
        ? L10n.tr("space.confirm.subtitleWithData") : L10n.tr("space.confirm.subtitleCacheOnly"),
      isDestructiveUninstall: false,
      isDestructiveReset: false,
      relatedApps: relatedApps
    )
  }

  /// 将字节数格式化为可读的文件体积文本。
  func formatBytes(_ bytes: UInt64) -> String {
    ByteCountFormatter.string(fromByteCount: Int64(clamping: bytes), countStyle: .file)
  }
}
