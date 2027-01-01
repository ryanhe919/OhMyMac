// 全局空间清理的孤立残留、快捷缓存与应用缓存分区视图。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

extension SpaceCleanupView {
  /// 渲染已卸载应用的孤立残留目录分组区块。
  func orphanSection(_ groups: [OrphanLeftoverGroup], totalBytes: UInt64) -> some View {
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
        if let aiCoordinator {
          AIReviewActionButton(
            AIReviewLabels.reviewButton,
            loadingTitle: AIReviewLabels.reviewingButton,
            tooltip: AIReviewLabels.privacyMetadataOnlyNotice,
            isLoading: aiCoordinator.isReviewing(domain: .softwareLeftovers),
            isCompact: true
          ) {
            triggerOrphanAIReview(groups: groups, coordinator: aiCoordinator)
          }
        }
        Text(L10n.tr("space.orphan.subtitle"))
          .font(.system(size: 11.5))
          .foregroundStyle(Theme.detail)
      }

      if let aiCoordinator {
        SoftwareAIBatchBannerView(
          domain: .softwareLeftovers,
          itemIDs: groups.map(\.id),
          coordinator: aiCoordinator,
          configActions: aiConfigActions,
          pendingReviewCount: pendingOrphanAIReviewCount,
          showUnconfiguredNotice: $showOrphanAIUnconfigured
        ) { safeGroupIDs in
          store.applyAISafeOrphanSelection(groups: groups, safeGroupIDs: safeGroupIDs)
        }
      }

      MacGroup(cornerRadius: 16, horizontalPadding: 14) {
        ForEach(Array(groups.enumerated()), id: \.element.id) { index, group in
          if index > 0 { MacRule() }
          orphanGroupRow(group)
        }
      }
    }
  }

  /// 渲染单个孤立残留目录分组的勾选与定位行。
  func orphanGroupRow(_ group: OrphanLeftoverGroup) -> some View {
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

      if let verdict = aiCoordinator?.verdict(for: group.id, in: .softwareLeftovers) {
        SoftwareVerdictPopoverBadgeView(verdict: verdict, compact: true)
      }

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

  /// 对可见的孤立残留分组列表发起 AI 审核并在未配置时打开快捷设置。
  private func triggerOrphanAIReview(
    groups: [OrphanLeftoverGroup],
    coordinator: AIReviewCoordinator
  ) {
    guard !groups.isEmpty else { return }
    guard coordinator.isActiveProviderConfigured else {
      if let aiConfigActions {
        aiConfigActions.openQuickSetup()
      } else {
        showOrphanAIUnconfigured = true
      }
      return
    }
    showOrphanAIUnconfigured = false
    pendingOrphanAIReviewCount = groups.count
    let inputs = groups.map(SoftwareAIReviewSupport.makeOrphanGroupInput(from:))
    Task {
      await coordinator.review(domain: .softwareLeftovers, items: inputs)
      pendingOrphanAIReviewCount = 0
    }
  }

  /// 渲染系统快捷清理缓存列表区块。
  func quickCleanSection(_ items: [AssociatedArtifact], totalBytes: UInt64) -> some View {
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
          quickCleanRow(item)
        }
      }
    }
  }

  /// 渲染单个快捷清理缓存项的勾选与锁定状态行。
  private func quickCleanRow(_ item: AssociatedArtifact) -> some View {
    let lockedByUpgrade = store.isHomebrewCacheProtected && item.category == .homebrewCache
    let checked = !lockedByUpgrade && store.selectedSpaceArtifactIDs.contains(item.id)
    return HStack(spacing: 11) {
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

  /// 渲染应用缓存体积排行列表区块。
  func appCachesSection(_ summaries: [AppCacheSummary], totalBytes: UInt64) -> some View {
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

  /// 渲染单个应用缓存汇总项与深层文件入口行。
  func appCacheRow(_ summary: AppCacheSummary) -> some View {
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
        Text(Self.appCacheDetailText(for: summary))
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

  /// 根据应用来源与受保护状态生成应用缓存行的副标题说明文案。
  static func appCacheDetailText(for summary: AppCacheSummary) -> String {
    if summary.source == .system {
      return L10n.tr("space.caches.systemDetail", Int(summary.artifactCount))
    }
    if summary.isProtected {
      return L10n.tr("space.caches.protectedAppDetail", Int(summary.artifactCount))
    }
    return L10n.tr(
      "space.caches.appDetail", summary.categoriesSummary, Int(summary.artifactCount)
    )
  }
}
