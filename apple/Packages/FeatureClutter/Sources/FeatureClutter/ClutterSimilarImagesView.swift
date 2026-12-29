// 展示相似图片灵敏度选择器、卡片式相似照片分组网格、并排对比面板与空格键 Quick Look 交互视图。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 承载相似图片混合检测引擎全部展示、对比与安全移入废纸篓勾选交互的主子视图。
struct ClutterSimilarImagesView: View {
  @Bindable var store: ClutterStore
  @State private var showAIUnconfiguredNotice = false
  @State private var pendingAIReviewCount = 0
  @Environment(\.macLayout) private var layout
  @Environment(\.aiReviewCoordinator) private var aiCoordinator
  @Environment(\.aiConfigActions) private var aiConfigActions

  var body: some View {
    VStack(alignment: .leading, spacing: 12) {
      sensitivityCard

      if let report = store.similarState.report {
        if !report.warnings.isEmpty {
          similarWarningsBanner(report.warnings)
        }

        let groups = store.filteredSimilarGroups
        if groups.isEmpty {
          GlassEmptyStateCard(
            title: L10n.tr("clutter.similar.empty.cleanTitle"),
            subtitle: L10n.tr("clutter.similar.empty.cleanSubtitle"),
            systemImage: "photo.on.rectangle.angled",
            tint: Theme.accentBlue
          )
        } else {
          if let aiCoordinator {
            ClutterAIBatchBannerView(
              domain: .clutterSimilarImages,
              scopeKey: nil,
              itemIDs: groups.flatMap { $0.photos.map(\.id) },
              coordinator: aiCoordinator,
              configActions: aiConfigActions,
              pendingReviewCount: pendingAIReviewCount,
              showUnconfiguredNotice: $showAIUnconfiguredNotice
            ) { safeIDs in
              store.applyAISafeSimilarPhotoSelection(safeIDs: safeIDs, in: groups)
            }
          }

          if let activeGroup = store.activeComparisonGroup,
            let primary = activeGroup.primaryPhoto,
            let candidate = store.activeComparisonCandidate
          {
            ClutterSimilarCompareView(
              store: store,
              group: activeGroup,
              primary: primary,
              candidate: candidate,
              showAIUnconfiguredNotice: $showAIUnconfiguredNotice,
              pendingAIReviewCount: $pendingAIReviewCount
            )
          }

          ClutterSelectionBar(
            countText: L10n.tr(
              "clutter.similar.summary.scanned",
              Int64(clamping: report.totalImagesScanned),
              groups.count,
              ClutterFormatting.formatBytes(store.totalSimilarReclaimableBytes)
            ),
            selectTitle: L10n.tr("clutter.similar.action.selectRedundant"),
            isDisabled: store.isAnyTrashing || store.similarState.isScanning,
            onSelectSafe: { store.selectAllRedundantSimilarPhotos() },
            onClearSelection: { store.clearSimilarPhotoSelection() }
          )

          LazyVStack(spacing: 12) {
            ForEach(groups) { group in
              similarGroupCard(group)
            }
          }
        }
      } else if !store.similarState.isScanning {
        GlassEmptyStateCard(
          title: L10n.tr("clutter.similar.empty.prescanTitle"),
          subtitle: L10n.tr("clutter.similar.empty.prescanSubtitle"),
          systemImage: "photo.on.rectangle.angled",
          tint: Theme.accentBlue,
          actionTitle: L10n.tr("clutter.action.scan"),
          actionIcon: "magnifyingglass"
        ) {
          store.startSimilarImagesScan()
        }
      }
    }
    .focusable()
    .focusEffectDisabled()
    .onKeyPress(.space) {
      store.quickLookFocusedSimilarPhoto() ? .handled : .ignored
    }
  }

  private var sensitivityCard: some View {
    GlassSurfaceCard(padding: 12, cornerRadius: 15) {
      VStack(alignment: .leading, spacing: 8) {
        HStack(spacing: 8) {
          Text(L10n.tr("clutter.similar.sensitivity.label"))
            .font(.system(size: 13, weight: .semibold))
          Spacer(minLength: 8)
          TruncatedTooltipText(
            L10n.tr("clutter.similar.primaryGuardNote"),
            font: .system(size: 11.5),
            color: Theme.safeEmerald
          )
        }

        ScrollView(.horizontal, showsIndicators: false) {
          HStack(spacing: 6) {
            ForEach(SimilarImageSensitivity.allCases) { level in
              ClutterFilterChip(
                level.displayName,
                systemImage: level.systemImage,
                isSelected: store.similarState.sensitivity == level,
                isDisabled: store.isAnyTrashing || store.similarState.isScanning,
                tint: Theme.accentBlue
              ) {
                store.selectSimilarSensitivity(level)
              }
            }
          }
        }

        if let aiCoordinator {
          ClutterSimilarPrivacyModeStrip(
            coordinator: aiCoordinator,
            configActions: aiConfigActions
          )
        }
      }
    }
  }

  /// 渲染相似图片扫描期间产生的非致命解码或安全跳过提示卡片。
  private func similarWarningsBanner(_ warnings: [String]) -> some View {
    GlassSurfaceCard(padding: 10, cornerRadius: 14, tint: Theme.brewAmber) {
      VStack(alignment: .leading, spacing: 4) {
        Text(L10n.tr("clutter.warnings.title", warnings.count))
          .font(.system(size: 12, weight: .semibold))
          .foregroundStyle(Theme.brewAmber)
        ForEach(warnings.prefix(4), id: \.self) { warning in
          TruncatedTooltipText(warning, font: .system(size: 11.5), color: Theme.detail)
        }
      }
      .frame(maxWidth: .infinity, alignment: .leading)
    }
  }

  /// 渲染单个相似照片分组卡片及其内嵌照片卡片网格。
  private func similarGroupCard(_ group: SimilarPhotoGroup) -> some View {
    let isComparing = store.similarState.activeComparisonGroupID == group.id
    let columns = Array(
      repeating: GridItem(.flexible(), spacing: 10),
      count: layout.narrow ? 2 : 3
    )

    return GlassSurfaceCard(padding: 0, cornerRadius: 16) {
      VStack(alignment: .leading, spacing: 0) {
        HStack(spacing: 8) {
          Image(systemName: "photo.stack.fill")
            .font(.system(size: 12.5, weight: .semibold))
            .foregroundStyle(Theme.accentBlue)
          Text(L10n.tr("clutter.similar.group.header", group.photos.count))
            .font(.system(size: 13, weight: .semibold))
          StatusBadge(
            L10n.tr("clutter.similar.badge.similarity", group.similarityPercent),
            tint: Theme.accentBlue
          )
          Spacer(minLength: 8)
          StatusBadge(
            ClutterFormatting.formatBytes(group.reclaimableBytes),
            tint: Theme.caskViolet
          )
          if let aiCoordinator {
            AIReviewActionButton(
              AIReviewLabels.reviewButton,
              loadingTitle: AIReviewLabels.reviewingButton,
              tooltip: aiCoordinator.config.allowSimilarImageThumbnails
                ? AIReviewLabels.privacyThumbnailOptInNotice
                : AIReviewLabels.privacyMetadataOnlyNotice,
              isLoading: aiCoordinator.isReviewing(domain: .clutterSimilarImages),
              isCompact: true,
              isDisabled: store.isAnyTrashing || store.similarState.isScanning
            ) {
              triggerGroupAIReview(group: group, coordinator: aiCoordinator)
            }
          }
          Button(
            isComparing
              ? L10n.tr("clutter.similar.action.closeCompare")
              : L10n.tr("clutter.similar.action.compare")
          ) {
            if isComparing {
              store.closeSimilarComparison()
            } else {
              store.openSimilarComparison(groupID: group.id)
            }
          }
          .buttonStyle(MacButtonStyle(isComparing ? .primary : .quiet))
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .background(Theme.soft.opacity(0.6))

        MacRule()

        LazyVGrid(columns: columns, spacing: 10) {
          ForEach(group.photos) { photo in
            photoCard(photo, in: group)
          }
        }
        .padding(12)
      }
    }
  }

  /// 渲染分组内单张相似照片卡片，展示缩略图、推荐主图锁徽章、清晰度、分辨率与快捷操作。
  private func photoCard(_ photo: SimilarPhotoItem, in group: SimilarPhotoGroup) -> some View {
    let isSelected = store.similarState.selectedPhotoIDs.contains(photo.id)
    let isFocused = store.similarState.focusedPhotoPath == photo.path
    return VStack(alignment: .leading, spacing: 7) {
      photoCardThumbnail(photo, in: group, isSelected: isSelected)
      HStack(spacing: 5) {
        TruncatedTooltipText(photo.fileName, font: .system(size: 12.5, weight: .semibold))
        if let verdict = aiCoordinator?.verdict(for: photo.id, in: .clutterSimilarImages) {
          ClutterVerdictPopoverBadgeView(verdict: verdict, compact: true)
        }
      }
      photoCardMetrics(photo)
      photoCardActions(photo, in: group)
    }
    .padding(8)
    .background(
      photo.isGroupPrimary
        ? Theme.safeEmerald.opacity(0.07)
        : (isSelected ? Theme.selection.opacity(0.35) : Theme.soft.opacity(0.42)),
      in: RoundedRectangle(cornerRadius: 12, style: .continuous)
    )
    .overlay {
      RoundedRectangle(cornerRadius: 12, style: .continuous)
        .strokeBorder(
          photo.isGroupPrimary
            ? Theme.safeEmerald.opacity(0.45)
            : (isFocused ? Theme.accentBlue.opacity(0.6) : Theme.edge),
          lineWidth: photo.isGroupPrimary || isFocused ? 1.1 : 0.7
        )
    }
    .contentShape(Rectangle())
    .onTapGesture {
      store.focusSimilarPhoto(photo)
      if !photo.isGroupPrimary {
        store.openSimilarComparison(groupID: group.id, candidateID: photo.id)
      }
    }
  }

  /// 渲染照片卡片顶部的异步缩略图、复选锁按钮、推荐保留徽章与格式分辨率角标。
  private func photoCardThumbnail(
    _ photo: SimilarPhotoItem,
    in group: SimilarPhotoGroup,
    isSelected: Bool
  ) -> some View {
    let selectable = store.canSelectSimilarPhoto(photo, in: group)
    return ZStack(alignment: .topLeading) {
      SimilarPhotoThumbnailView(photo: photo, maxPixelSize: 320, cornerRadius: 10)
        .frame(maxWidth: .infinity)
        .frame(height: 112)

      HStack(spacing: 4) {
        ClutterSelectionCheckbox(
          isSelected: isSelected,
          isEnabled: selectable,
          lockedTooltip: L10n.tr("clutter.similar.guard.primaryBlocked")
        ) {
          store.toggleSimilarPhotoSelection(photo, in: group)
        }
        .background(.ultraThinMaterial, in: Circle())
        .disabled(store.isAnyTrashing || store.similarState.isScanning)

        Spacer(minLength: 4)

        if photo.isGroupPrimary {
          StatusBadge(
            L10n.tr("clutter.similar.badge.bestShot"),
            systemImage: "lock.fill",
            tint: Theme.safeEmerald
          )
          .background(.regularMaterial, in: Capsule())
        } else {
          StatusBadge(
            L10n.tr("clutter.similar.badge.review"),
            tint: isSelected ? Theme.dangerCoral : Theme.brewAmber
          )
          .background(.regularMaterial, in: Capsule())
        }
      }
      .padding(6)

      VStack {
        Spacer()
        HStack(spacing: 4) {
          Text("\(photo.format) · \(photo.resolutionText)")
            .font(.system(size: 10, weight: .semibold).monospacedDigit())
            .foregroundStyle(Color.white)
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(Color.black.opacity(0.58), in: Capsule())
          Spacer()
        }
        .padding(6)
      }
    }
  }

  /// 渲染单张照片卡片的文件体积与拉普拉斯清晰度指标行。
  private func photoCardMetrics(_ photo: SimilarPhotoItem) -> some View {
    HStack(spacing: 6) {
      Text(ClutterFormatting.formatBytes(photo.sizeBytes))
        .font(.system(size: 11, weight: .semibold).monospacedDigit())
        .foregroundStyle(Theme.ink)
      Text("·")
        .foregroundStyle(Theme.detail)
      Text(
        L10n.tr(
          "clutter.similar.badge.sharpness",
          ClutterFormatting.formatSharpness(photo.sharpnessScore)
        )
      )
      .font(.system(size: 11, weight: .medium).monospacedDigit())
      .foregroundStyle(photo.isGroupPrimary ? Theme.safeEmerald : Theme.detail)
    }
  }

  /// 渲染单张照片卡片底部的拍摄时间以及对比、Quick Look 与访达定位快捷操作。
  private func photoCardActions(
    _ photo: SimilarPhotoItem,
    in group: SimilarPhotoGroup
  ) -> some View {
    HStack(spacing: 4) {
      TruncatedTooltipText(
        ClutterFormatting.formatEpochDate(photo.effectiveTimestamp),
        font: .system(size: 10.5),
        color: Theme.detail
      )
      Spacer(minLength: 4)
      if !photo.isGroupPrimary {
        MacIconButton(
          L10n.tr("clutter.similar.action.compare"),
          symbol: "rectangle.split.2x1",
          style: .quiet
        ) {
          store.openSimilarComparison(groupID: group.id, candidateID: photo.id)
        }
      }
      MacIconButton(L10n.tr("clutter.action.quickLook"), symbol: "eye", style: .quiet) {
        store.focusSimilarPhoto(photo)
        store.quickLookFile(at: photo.path)
      }
      MacIconButton(L10n.tr("clutter.action.revealFinder"), symbol: "folder", style: .quiet) {
        store.revealInFinder(path: photo.path)
      }
    }
  }

  /// 对指定相似照片分组按隐私配置发起 AI 审核，未配置提供商时引导快捷接入。
  private func triggerGroupAIReview(
    group: SimilarPhotoGroup,
    coordinator: AIReviewCoordinator
  ) {
    guard !group.photos.isEmpty else { return }
    guard coordinator.isActiveProviderConfigured else {
      if let aiConfigActions {
        aiConfigActions.openQuickSetup()
      } else {
        showAIUnconfiguredNotice = true
      }
      return
    }
    showAIUnconfiguredNotice = false
    pendingAIReviewCount = group.photos.count
    let allowThumbnails = coordinator.config.allowSimilarImageThumbnails
    Task {
      let inputs = await ClutterAIReviewSupport.makeSimilarGroupInputs(
        from: group,
        allowThumbnails: allowThumbnails
      )
      await coordinator.review(domain: .clutterSimilarImages, items: inputs)
      pendingAIReviewCount = 0
    }
  }
}
