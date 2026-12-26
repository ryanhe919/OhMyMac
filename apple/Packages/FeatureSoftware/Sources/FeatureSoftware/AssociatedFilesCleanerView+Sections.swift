// 关联文件清理界面的分组清单、受限权限提示与底部操作栏视图。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

extension AssociatedFilesCleanerView {
  var artifactGroupsContent: some View {
    VStack(alignment: .leading, spacing: 12) {
      if let restricted = breakdown?.restrictedDirCount, restricted > 0 {
        restrictedAccessNotice(restricted)
      }

      artifactGroupSection(
        title: L10n.tr("artifact.group.cache"),
        badge: L10n.tr("cleaner.group.cachesBadge"),
        badgeTint: Theme.safeEmerald,
        subtitle: nil,
        items: artifacts.filter { $0.category.isSafeCache && $0.confidence == .exact }
      )

      artifactGroupSection(
        title: L10n.tr("artifact.group.userData"),
        badge: nil,
        badgeTint: Theme.detail,
        subtitle: L10n.tr("cleaner.group.userDataSubtitle"),
        items: artifacts.filter {
          [.userData, .preferences, .container, .groupContainer].contains($0.category)
            && $0.confidence == .exact
        }
      )

      artifactGroupSection(
        title: L10n.tr("artifact.group.background"),
        badge: nil,
        badgeTint: Theme.detail,
        subtitle: nil,
        items: artifacts.filter {
          [.launchAgent, .privilegedHelper].contains($0.category)
            && $0.confidence == .exact
        }
      )

      heuristicArtifactSection(artifacts.filter { $0.confidence == .heuristic })

      artifactGroupSection(
        title: L10n.tr("artifact.group.binary"),
        badge: target.isProtected ? L10n.tr("cleaner.group.protectedBadge") : nil,
        badgeTint: Theme.detail,
        subtitle: nil,
        items: artifacts.filter { $0.category == .appBinary }
      )
    }
  }

  /// 渲染受限目录授权引导横幅。
  private func restrictedAccessNotice(_ restrictedCount: UInt32) -> some View {
    HStack(spacing: 10) {
      Image(systemName: "exclamationmark.shield")
        .foregroundStyle(Theme.brewAmber)
      Text(L10n.tr("cleaner.restrictedNotice", Int(restrictedCount)))
        .font(.system(size: 11.5))
        .foregroundStyle(Theme.detail)
        .fixedSize(horizontal: false, vertical: true)
      Spacer(minLength: 8)
      if let fdaActions {
        HStack(spacing: 6) {
          Button(L10n.tr("fda.illustratedGuide")) { fdaActions.openGuide() }
            .buttonStyle(.plain)
            .font(.system(size: 11.5, weight: .medium))
            .foregroundStyle(Theme.accentBlue)
            .padding(.horizontal, 8)
            .padding(.vertical, 4)
            .contentShape(Capsule())
            .help(L10n.tr("fda.illustratedGuideTooltip"))
          Button(L10n.tr("fda.coachButton")) { fdaActions.startCoach() }
            .buttonStyle(.plain)
            .font(.system(size: 11.5, weight: .semibold))
            .foregroundStyle(Color.white)
            .padding(.horizontal, 10)
            .padding(.vertical, 4)
            .background(Theme.primaryButton, in: Capsule())
            .help(L10n.tr("fda.coachTooltip"))
        }
        .fixedSize()
      } else {
        Button(L10n.tr("fda.openSettings")) {
          MacOSHostServices.openFullDiskAccessSettings()
        }
        .buttonStyle(.plain)
        .font(.system(size: 11.5, weight: .semibold))
        .foregroundStyle(Theme.accentBlue)
        .fixedSize()
      }
    }
    .padding(.horizontal, 12)
    .padding(.vertical, 8)
    .frame(maxWidth: .infinity, alignment: .leading)
    .background(
      Theme.brewAmber.opacity(0.09),
      in: RoundedRectangle(cornerRadius: 11, style: .continuous))
  }

  /// 渲染带 AI 审核按钮与批量安全勾选横幅的启发式关联文件分类卡片。
  @ViewBuilder
  func heuristicArtifactSection(_ items: [AssociatedArtifact]) -> some View {
    if !items.isEmpty {
      let checkedCount = items.filter { selectedArtifactIDs.contains($0.id) }.count
      let groupBytes = items.reduce(0 as UInt64) { $0 &+ ($1.sizeBytes ?? 0) }

      VStack(alignment: .leading, spacing: 8) {
        MacGroup(cornerRadius: 15, horizontalPadding: 14) {
          HStack(spacing: 8) {
            Text(L10n.tr("cleaner.group.heuristicTitle"))
              .font(.system(size: 13, weight: .semibold))
            Text(L10n.tr("cleaner.group.heuristicBadge"))
              .font(.system(size: 10.5, weight: .semibold))
              .foregroundStyle(Theme.brewAmber)
              .padding(.horizontal, 7)
              .padding(.vertical, 2)
              .background(Theme.brewAmber.opacity(0.12), in: Capsule())
            Text(L10n.tr("cleaner.group.heuristicSubtitle"))
              .font(.system(size: 11))
              .foregroundStyle(Theme.detail)
              .lineLimit(1)
            Spacer()
            if let aiCoordinator {
              AIReviewActionButton(
                AIReviewLabels.reviewButton,
                loadingTitle: AIReviewLabels.reviewingButton,
                tooltip: AIReviewLabels.privacyMetadataOnlyNotice,
                isLoading: aiCoordinator.isReviewing(domain: .softwareLeftovers),
                isCompact: true
              ) {
                triggerHeuristicAIReview(items: items, coordinator: aiCoordinator)
              }
            }
            Text(
              L10n.tr(
                "cleaner.group.selectedSummary", checkedCount, items.count, formatBytes(groupBytes))
            )
            .font(.system(size: 11.5).monospacedDigit())
            .foregroundStyle(Theme.detail)
          }
          .padding(.vertical, 10)

          if let aiCoordinator {
            SoftwareAIBatchBannerView(
              domain: .softwareLeftovers,
              itemIDs: items.map(\.id),
              coordinator: aiCoordinator,
              configActions: aiConfigActions,
              pendingReviewCount: pendingHeuristicAIReviewCount,
              showUnconfiguredNotice: $showHeuristicAIUnconfigured
            ) { safeIDs in
              let safeSelectable = SoftwareAIReviewSupport.safeSelectableHeuristicArtifactIDs(
                from: items,
                aiSafeIDs: safeIDs
              )
              activePreset = nil
              selectedArtifactIDs.formUnion(safeSelectable)
            }
            .padding(.bottom, 8)
          }

          ForEach(items) { artifact in
            MacRule()
            artifactRow(artifact)
          }
        }
      }
    }
  }

  /// 对当前应用的启发式关联文件列表发起 AI 审核或在未配置时打开快捷设置。
  private func triggerHeuristicAIReview(
    items: [AssociatedArtifact],
    coordinator: AIReviewCoordinator
  ) {
    guard !items.isEmpty else { return }
    guard coordinator.isActiveProviderConfigured else {
      if let aiConfigActions {
        aiConfigActions.openQuickSetup()
      } else {
        showHeuristicAIUnconfigured = true
      }
      return
    }
    showHeuristicAIUnconfigured = false
    pendingHeuristicAIReviewCount = items.count
    let inputs = items.map {
      SoftwareAIReviewSupport.makeArtifactInput(from: $0, relatedApp: target)
    }
    Task {
      await coordinator.review(
        domain: .softwareLeftovers,
        items: inputs,
        contextHint: target.name
      )
      pendingHeuristicAIReviewCount = 0
    }
  }

  /// 渲染单个关联文件分类卡片及其子项列表。
  @ViewBuilder
  func artifactGroupSection(
    title: String,
    badge: String?,
    badgeTint: Color,
    subtitle: String?,
    items: [AssociatedArtifact]
  ) -> some View {
    if !items.isEmpty {
      let checkedCount = items.filter { selectedArtifactIDs.contains($0.id) }.count
      let groupBytes = items.reduce(0 as UInt64) { $0 &+ ($1.sizeBytes ?? 0) }

      MacGroup(cornerRadius: 15, horizontalPadding: 14) {
        HStack(spacing: 8) {
          Text(title)
            .font(.system(size: 13, weight: .semibold))
          if let badge {
            Text(badge)
              .font(.system(size: 10.5, weight: .semibold))
              .foregroundStyle(badgeTint)
              .padding(.horizontal, 7)
              .padding(.vertical, 2)
              .background(badgeTint.opacity(0.12), in: Capsule())
          }
          if let subtitle {
            Text(subtitle)
              .font(.system(size: 11))
              .foregroundStyle(Theme.detail)
              .lineLimit(1)
          }
          Spacer()
          Text(
            L10n.tr(
              "cleaner.group.selectedSummary", checkedCount, items.count, formatBytes(groupBytes))
          )
          .font(.system(size: 11.5).monospacedDigit())
          .foregroundStyle(Theme.detail)
        }
        .padding(.vertical, 10)

        ForEach(items) { artifact in
          MacRule()
          artifactRow(artifact)
        }
      }
    }
  }

  /// 渲染单条关联文件的勾选、可信度标签与定位按钮。
  func artifactRow(_ artifact: AssociatedArtifact) -> some View {
    let checked = selectedArtifactIDs.contains(artifact.id)
    return HStack(spacing: 10) {
      Button {
        guard artifact.isSelectableForRemoval else { return }
        activePreset = nil
        if checked {
          selectedArtifactIDs.remove(artifact.id)
        } else {
          selectedArtifactIDs.insert(artifact.id)
        }
      } label: {
        Image(
          systemName: artifact.isSelectableForRemoval
            ? (checked ? "checkmark.square.fill" : "square")
            : "lock.fill"
        )
        .font(.system(size: artifact.isSelectableForRemoval ? 15 : 12))
        .foregroundStyle(
          !artifact.isSelectableForRemoval
            ? Theme.detail.opacity(0.55)
            : (checked ? Theme.primaryButton : Theme.detail)
        )
        .frame(width: 20)
      }
      .buttonStyle(.plain)
      .disabled(!artifact.isSelectableForRemoval)
      .accessibilityLabel(L10n.tr("cleaner.row.selectLabel", artifact.displayName))
      .accessibilityValue(checked ? L10n.tr("common.selected") : L10n.tr("common.unselected"))

      Image(systemName: artifact.category.systemImage)
        .font(.system(size: 13))
        .foregroundStyle(Theme.detail)
        .frame(width: 18)

      VStack(alignment: .leading, spacing: 2) {
        HStack(spacing: 6) {
          Text(artifact.displayName)
            .font(.system(size: 12.5, weight: .medium))
            .lineLimit(1)
          Text(artifact.confidence.displayName)
            .font(.system(size: 10, weight: .medium))
            .foregroundStyle(artifact.confidence == .exact ? Theme.detail : Theme.brewAmber)
            .padding(.horizontal, 5.5)
            .padding(.vertical, 1.5)
            .background(
              (artifact.confidence == .exact ? Theme.field : Theme.brewAmber.opacity(0.14)),
              in: Capsule()
            )
          if artifact.requiresAdmin {
            Label(L10n.tr("cleaner.requiresAdmin"), systemImage: "lock")
              .font(.system(size: 10, weight: .medium))
              .foregroundStyle(Theme.brewAmber)
          }
          if let verdict = aiCoordinator?.verdict(for: artifact.id, in: .softwareLeftovers) {
            SoftwareVerdictPopoverBadgeView(verdict: verdict, compact: true)
          }
        }
        Text(artifact.shortDisplayPath)
          .font(.system(size: 11, design: .monospaced))
          .foregroundStyle(Theme.detail)
          .lineLimit(1)
          .truncationMode(.middle)
          .help(artifact.path)
      }
      .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

      Text(artifact.sizeBytes.map(formatBytes) ?? L10n.tr("cleaner.restrictedSize"))
        .font(.system(size: 12, weight: .medium).monospacedDigit())
        .foregroundStyle(artifact.sizeBytes == nil ? Theme.brewAmber : Theme.ink)
        .fixedSize()

      MacIconButton(L10n.tr("common.showInFinder"), symbol: "folder", style: .quiet) {
        MacOSHostServices.revealInFinder(path: artifact.path)
      }
    }
    .padding(.vertical, 8)
  }

  var stickyFooter: some View {
    HStack(spacing: 12) {
      VStack(alignment: .leading, spacing: 2) {
        Text(
          L10n.tr("cleaner.footer.selected", selectedArtifacts.count, formatBytes(selectedBytes))
        )
        .font(.system(size: 13, weight: .semibold).monospacedDigit())
        Text(
          includesBinary
            ? L10n.tr("cleaner.footer.uninstallHint")
            : L10n.tr("cleaner.footer.keepAppHint")
        )
        .font(.system(size: 11.5))
        .foregroundStyle(Theme.detail)
        .lineLimit(1)
      }

      Spacer(minLength: 8)

      Button(L10n.tr("cleaner.footer.resetSelection")) {
        selectedArtifactIDs.removeAll()
        activePreset = nil
      }
      .buttonStyle(MacButtonStyle(.secondary))
      .disabled(selectedArtifactIDs.isEmpty)

      Button {
        let isReset = isDestructiveResetSelection
        let title =
          includesBinary
          ? L10n.tr("cleaner.confirm.uninstallTitle", target.name)
          : (isReset
            ? L10n.tr("cleaner.confirm.resetTitle", target.name)
            : L10n.tr("cleaner.confirm.cacheTitle", target.name))
        let subtitle =
          includesBinary
          ? L10n.tr("cleaner.confirm.uninstallSubtitle")
          : (isReset
            ? L10n.tr("cleaner.confirm.resetSubtitle")
            : L10n.tr("cleaner.confirm.cacheSubtitle"))
        store.requestTrash(
          artifacts: selectedArtifacts,
          title: title,
          subtitle: subtitle,
          isDestructiveUninstall: includesBinary,
          isDestructiveReset: isReset,
          relatedApps: [target]
        )
      } label: {
        HStack(spacing: 6) {
          Image(
            systemName: includesBinary
              ? "trash" : (isDestructiveResetSelection ? "arrow.counterclockwise" : "sparkles"))
          Text(
            includesBinary
              ? L10n.tr("cleaner.footer.btnUninstall", formatBytes(selectedBytes))
              : (isDestructiveResetSelection
                ? L10n.tr("cleaner.footer.btnReset", formatBytes(selectedBytes))
                : L10n.tr("cleaner.footer.btnClean", formatBytes(selectedBytes))))
        }
      }
      .buttonStyle(
        MacButtonStyle((includesBinary || isDestructiveResetSelection) ? .destructive : .primary)
      )
      .disabled(selectedArtifacts.isEmpty)
    }
  }

  /// 按所选清理预设更新待清理文件的勾选集合。
  func applyPreset(_ preset: CleanPreset) {
    activePreset = preset
    let selectable = artifacts.filter(\.isSelectableForRemoval)
    switch preset {
    case .cachesOnly:
      selectedArtifactIDs = Set(
        selectable
          .filter { $0.safeToClean && $0.confidence == .exact }
          .map(\.id)
      )
    case .resetApp:
      guard canResetTarget else {
        selectedArtifactIDs.removeAll()
        activePreset = nil
        return
      }
      selectedArtifactIDs = Set(
        SoftwareStore.filterResettableArtifacts(for: target, from: artifacts).map(\.id)
      )
    case .fullUninstall:
      selectedArtifactIDs = Set(
        selectable
          .filter { $0.confidence == .exact }
          .map(\.id)
      )
    }
  }

  /// 将字节数格式化为可读的文件体积文本。
  func formatBytes(_ bytes: UInt64) -> String {
    ByteCountFormatter.string(fromByteCount: Int64(clamping: bytes), countStyle: .file)
  }
}
