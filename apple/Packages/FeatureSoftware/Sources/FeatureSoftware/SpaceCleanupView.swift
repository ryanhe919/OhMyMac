import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// Stitch Screen 15: Global Space Reclaim hub combining Orphan Leftovers,
/// ShipIt / Homebrew Quick-Clean caches, and the Top App Caches leaderboard.
struct SpaceCleanupView: View {
  @Bindable var store: SoftwareStore
  @Environment(\.colorScheme) private var scheme
  @Environment(\.fullDiskAccessActions) private var fdaActions

  private var report: GlobalSpaceReport? { store.spaceReport }

  private var query: String {
    store.searchText.trimmingCharacters(in: .whitespacesAndNewlines)
  }

  private var filteredOrphans: [OrphanLeftoverGroup] {
    guard let report else { return [] }
    if query.isEmpty { return report.orphanGroups }
    return report.orphanGroups.filter {
      $0.inferredName.localizedCaseInsensitiveContains(query)
        || ($0.bundleID?.localizedCaseInsensitiveContains(query) ?? false)
        || $0.artifacts.contains { $0.path.localizedCaseInsensitiveContains(query) }
    }
  }

  private var filteredQuickItems: [AssociatedArtifact] {
    guard let report else { return [] }
    if query.isEmpty { return report.quickCleanItems }
    return report.quickCleanItems.filter {
      $0.displayName.localizedCaseInsensitiveContains(query)
        || $0.path.localizedCaseInsensitiveContains(query)
    }
  }

  private var filteredAppCaches: [AppCacheSummary] {
    guard let report else { return [] }
    return report.appCacheSummaries.filter { summary in
      if !store.includeSystemAppCaches && summary.isProtected { return false }
      if query.isEmpty { return true }
      return summary.appName.localizedCaseInsensitiveContains(query)
        || summary.categoriesSummary.localizedCaseInsensitiveContains(query)
    }
  }

  /// Audit P0 fix: when a search query is active, scope cleaning & selected totals strictly to currently visible filtered items!
  private var visibleArtifacts: [AssociatedArtifact] {
    var map: [String: AssociatedArtifact] = [:]
    for summary in filteredAppCaches {
      for art in summary.artifacts { map[art.id] = art }
    }
    for q in filteredQuickItems { map[q.id] = q }
    for g in filteredOrphans {
      for art in g.artifacts { map[art.id] = art }
    }
    return Array(map.values)
  }

  private var selectedArtifacts: [AssociatedArtifact] {
    let pool = query.isEmpty ? store.allSelectableSpaceArtifacts() : visibleArtifacts
    return pool.filter { art in
      if store.isHomebrewCacheProtected && art.category == .homebrewCache {
        return false
      }
      return store.selectedSpaceArtifactIDs.contains(art.id)
    }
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

  // MARK: - Hero Reclaimable Space Banner (Stitch Screen 15)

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

  // MARK: - Section A: Orphan Leftovers

  private func orphanSection(_ groups: [OrphanLeftoverGroup], totalBytes: UInt64) -> some View {
    VStack(alignment: .leading, spacing: 8) {
      HStack(spacing: 8) {
        MacSectionTitle(L10n.tr("space.orphan.title"))
        Text("\(L10n.tr("common.itemsCount", groups.count)) · \(formatBytes(totalBytes))")
          .font(.system(size: 11.5, weight: .medium).monospacedDigit())
          .foregroundStyle(Theme.detail)
          .padding(.horizontal, 8)
          .padding(.vertical, 2)
          .background(Theme.field, in: Capsule())
        Spacer()
        Text(L10n.tr("space.orphan.subtitle"))
          .font(.system(size: 11.5))
          .foregroundStyle(Theme.detail)
      }

      MacGroup(cornerRadius: 16, horizontalPadding: 14) {
        ForEach(Array(groups.enumerated()), id: \.element.id) { index, group in
          if index > 0 { MacRule() }
          orphanGroupRow(group)
        }
      }
    }
  }

  private func orphanGroupRow(_ group: OrphanLeftoverGroup) -> some View {
    let groupIDs = Set(group.artifacts.map(\.id))
    let allSelected = !groupIDs.isEmpty && groupIDs.isSubset(of: store.selectedSpaceArtifactIDs)

    return HStack(spacing: 11) {
      Button {
        if allSelected {
          store.selectedSpaceArtifactIDs.subtract(groupIDs)
        } else {
          store.selectedSpaceArtifactIDs.formUnion(groupIDs)
        }
      } label: {
        Image(systemName: allSelected ? "checkmark.square.fill" : "square")
          .font(.system(size: 15))
          .foregroundStyle(allSelected ? Theme.primaryButton : Theme.detail)
      }
      .buttonStyle(.plain)

      Image(systemName: "folder.badge.questionmark")
        .font(.system(size: 16))
        .foregroundStyle(Theme.detail)
        .frame(width: 28, height: 28)
        .background(Theme.field, in: RoundedRectangle(cornerRadius: 8, style: .continuous))

      VStack(alignment: .leading, spacing: 2) {
        HStack(spacing: 6) {
          Text(group.inferredName)
            .font(.system(size: 13.5, weight: .medium))
          Text(
            group.confidence == .exact
              ? L10n.tr("space.orphan.badgeRemoved") : L10n.tr("space.orphan.badgeSuspected")
          )
          .font(.system(size: 10.5))
          .foregroundStyle(Theme.detail)
          .padding(.horizontal, 6)
          .padding(.vertical, 1.5)
          .background(Theme.field, in: Capsule())
        }
        if let first = group.artifacts.first {
          Text(
            group.artifacts.count > 1
              ? L10n.tr("space.orphan.moreDirs", first.shortDisplayPath, group.artifacts.count)
              : first.shortDisplayPath
          )
          .font(.system(size: 11, design: .monospaced))
          .foregroundStyle(Theme.detail)
          .lineLimit(1)
          .truncationMode(.middle)
          .help(first.path)
        }
      }
      .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

      Text(
        group.confidence == .exact
          ? L10n.tr("confidence.exact") : L10n.tr("space.orphan.heuristicTag")
      )
      .font(.system(size: 10.5, weight: .semibold))
      .foregroundStyle(group.confidence == .exact ? Theme.safeEmerald : Theme.brewAmber)
      .padding(.horizontal, 8)
      .padding(.vertical, 3)
      .background(
        (group.confidence == .exact ? Theme.safeEmerald : Theme.brewAmber).opacity(0.12),
        in: Capsule()
      )

      Text(formatBytes(group.totalBytes))
        .font(.system(size: 12.5, weight: .semibold).monospacedDigit())
        .frame(width: 76, alignment: .trailing)

      if let first = group.artifacts.first {
        MacIconButton(L10n.tr("common.showInFinder"), symbol: "folder", style: .quiet) {
          MacOSHostServices.revealInFinder(path: first.path)
        }
      }
    }
    .padding(.vertical, 10)
  }

  // MARK: - Section B: Quick Clean (Electron ShipIt & Homebrew Download Cache)

  private func quickCleanSection(_ items: [AssociatedArtifact], totalBytes: UInt64) -> some View {
    VStack(alignment: .leading, spacing: 8) {
      HStack(spacing: 8) {
        MacSectionTitle(L10n.tr("space.quick.title"))
        Text("\(L10n.tr("common.itemsCount", items.count)) · \(formatBytes(totalBytes))")
          .font(.system(size: 11.5, weight: .medium).monospacedDigit())
          .foregroundStyle(Theme.detail)
          .padding(.horizontal, 8)
          .padding(.vertical, 2)
          .background(Theme.field, in: Capsule())
        Spacer()
        Text(L10n.tr("space.quick.subtitle"))
          .font(.system(size: 11.5))
          .foregroundStyle(Theme.detail)
      }

      MacGroup(cornerRadius: 16, horizontalPadding: 14) {
        ForEach(Array(items.enumerated()), id: \.element.id) { index, item in
          if index > 0 { MacRule() }
          let lockedByUpgrade = store.isHomebrewCacheProtected && item.category == .homebrewCache
          let checked = !lockedByUpgrade && store.selectedSpaceArtifactIDs.contains(item.id)
          HStack(spacing: 11) {
            Button {
              guard !lockedByUpgrade else { return }
              if checked {
                store.selectedSpaceArtifactIDs.remove(item.id)
              } else {
                store.selectedSpaceArtifactIDs.insert(item.id)
              }
            } label: {
              Image(
                systemName: lockedByUpgrade
                  ? "lock.fill" : (checked ? "checkmark.square.fill" : "square")
              )
              .font(.system(size: lockedByUpgrade ? 13.5 : 15))
              .foregroundStyle(
                lockedByUpgrade ? Theme.brewAmber : (checked ? Theme.primaryButton : Theme.detail))
            }
            .buttonStyle(.plain)
            .disabled(lockedByUpgrade)

            Image(systemName: item.category == .homebrewCache ? "shippingbox" : "arrow.down.doc")
              .font(.system(size: 15))
              .foregroundStyle(Theme.accentBlue)
              .frame(width: 28, height: 28)
              .background(
                Theme.accentBlue.opacity(0.11),
                in: RoundedRectangle(cornerRadius: 8, style: .continuous))

            VStack(alignment: .leading, spacing: 2) {
              HStack(spacing: 6) {
                Text(item.displayName)
                  .font(.system(size: 13, weight: .medium))
                if lockedByUpgrade {
                  Text(L10n.tr("space.quick.lockedBadge"))
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundStyle(Theme.brewAmber)
                    .padding(.horizontal, 6.5)
                    .padding(.vertical, 1.5)
                    .background(Theme.brewAmber.opacity(0.14), in: Capsule())
                }
              }
              Text(lockedByUpgrade ? L10n.tr("space.quick.lockedHint") : item.shortDisplayPath)
                .font(.system(size: 11, design: lockedByUpgrade ? .default : .monospaced))
                .foregroundStyle(lockedByUpgrade ? Theme.brewAmber : Theme.detail)
                .lineLimit(1)
                .truncationMode(.middle)
            }
            .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

            Text(formatBytes(item.sizeBytes ?? 0))
              .font(.system(size: 12.5, weight: .semibold).monospacedDigit())

            MacIconButton(L10n.tr("common.showInFinder"), symbol: "folder", style: .quiet) {
              MacOSHostServices.revealInFinder(path: item.path)
            }
          }
          .padding(.vertical, 9)
        }
      }
    }
  }

  // MARK: - Section C: Top App Caches Leaderboard

  private func appCachesSection(_ summaries: [AppCacheSummary], totalBytes: UInt64) -> some View {
    VStack(alignment: .leading, spacing: 8) {
      HStack(spacing: 8) {
        MacSectionTitle(L10n.tr("space.caches.title"))
        Text(L10n.tr("space.caches.countAndSize", summaries.count, formatBytes(totalBytes)))
          .font(.system(size: 11.5, weight: .medium).monospacedDigit())
          .foregroundStyle(Theme.detail)
          .padding(.horizontal, 8)
          .padding(.vertical, 2)
          .background(Theme.field, in: Capsule())
        Spacer()
        Toggle(L10n.tr("space.caches.includeSystem"), isOn: $store.includeSystemAppCaches)
          .toggleStyle(.checkbox)
          .font(.system(size: 12))
          .foregroundStyle(Theme.accentBlue)
      }

      if summaries.isEmpty {
        MacGroup(cornerRadius: 16, horizontalPadding: 16) {
          Text(L10n.tr("space.caches.empty"))
            .font(.system(size: 12.5))
            .foregroundStyle(Theme.detail)
            .padding(.vertical, 18)
        }
      } else {
        MacGroup(cornerRadius: 16, horizontalPadding: 14) {
          ForEach(Array(summaries.enumerated()), id: \.element.id) { index, summary in
            if index > 0 { MacRule() }
            appCacheRow(summary)
          }
        }
      }
    }
  }

  private func appCacheRow(_ summary: AppCacheSummary) -> some View {
    let ids = Set(summary.artifacts.map(\.id))
    let allSelected = !ids.isEmpty && ids.isSubset(of: store.selectedSpaceArtifactIDs)
    let matchingApp = store.items.first(where: { $0.id == summary.appID })

    return HStack(spacing: 11) {
      Button {
        if allSelected {
          store.selectedSpaceArtifactIDs.subtract(ids)
        } else {
          store.selectedSpaceArtifactIDs.formUnion(ids)
        }
      } label: {
        Image(systemName: allSelected ? "checkmark.square.fill" : "square")
          .font(.system(size: 15))
          .foregroundStyle(allSelected ? Theme.primaryButton : Theme.detail)
      }
      .buttonStyle(.plain)

      Image(nsImage: AppIconCache.shared.icon(forPath: summary.installPath))
        .resizable()
        .interpolation(.high)
        .frame(width: 34, height: 34)

      VStack(alignment: .leading, spacing: 2) {
        HStack(spacing: 6) {
          Text(summary.appName)
            .font(.system(size: 13.5, weight: .semibold))
            .lineLimit(1)
          HStack(spacing: 3) {
            Text(summary.source.displayName)
            if summary.isProtected {
              Image(systemName: "lock").font(.system(size: 9.5))
            }
          }
          .font(.system(size: 10.5, weight: .medium))
          .foregroundStyle(Theme.detail)
          .padding(.horizontal, 6.5)
          .padding(.vertical, 1.5)
          .background(Theme.field, in: Capsule())
        }
        Text(
          summary.isProtected
            ? L10n.tr("space.caches.systemDetail", Int(summary.artifactCount))
            : L10n.tr(
              "space.caches.appDetail", summary.categoriesSummary, Int(summary.artifactCount))
        )
        .font(.system(size: 11.5))
        .foregroundStyle(Theme.detail)
        .lineLimit(1)
      }
      .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

      Text(formatBytes(summary.cacheBytes))
        .font(.system(size: 12.5, weight: .semibold).monospacedDigit())

      if let matchingApp {
        Button {
          store.openDeepFileCleaner(for: matchingApp)
        } label: {
          HStack(spacing: 2) {
            Text(L10n.tr("space.caches.details"))
            Image(systemName: "chevron.right").font(.system(size: 9.5, weight: .semibold))
          }
          .font(.system(size: 12, weight: .medium))
          .foregroundStyle(Theme.accentBlue)
        }
        .buttonStyle(.plain)
      }
    }
    .padding(.vertical, 10)
  }

  // MARK: - Bottom Trust Strip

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
      isDestructiveReset: includesUserData,
      relatedApps: relatedApps
    )
  }

  private func formatBytes(_ bytes: UInt64) -> String {
    ByteCountFormatter.string(fromByteCount: Int64(clamping: bytes), countStyle: .file)
  }
}
