// 文件粉碎机主工作区视图，展示 APFS CoW 物理限制警示、文件拖放区、安全标记目标列表与执行控制栏。

import OhMyMacCore
import OhMyMacUI
import SwiftUI
import Synchronization
import UniformTypeIdentifiers

private typealias Theme = OhMyMacTheme

/// 承载敏感文件拖入、锁定与占用状态展示及高危粉碎入口的主工作区视图。
public struct ShredderWorkspaceView: View {
  @Bindable private var store: ShredderStore
  @Environment(\.macLayout) private var layout
  @Environment(\.colorScheme) private var colorScheme
  @Environment(\.aiReviewCoordinator) private var aiCoordinator
  @Environment(\.aiConfigActions) private var aiConfigActions
  @State private var isDropTargeted = false
  @State private var hasTriggeredAIReview = false

  /// 使用文件粉碎机状态容器初始化工作区视图。
  public init(store: ShredderStore) {
    self.store = store
  }

  public var body: some View {
    VStack(alignment: .leading, spacing: layout.short ? 10 : 12) {
      apfsCowDisclaimerCard
      feedbackBanner
      targetArea
        .frame(maxWidth: .infinity, maxHeight: .infinity)
      bottomActionBar
    }
    .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
    .sheet(isPresented: $store.isConfirmSheetPresented) {
      ShredderConfirmSheet(store: store)
    }
  }

  private var apfsCowDisclaimerCard: some View {
    GlassSurfaceCard(
      padding: layout.short ? 10 : 12,
      cornerRadius: 14,
      tint: Theme.brewAmber,
      isHighlighted: true
    ) {
      HStack(alignment: .top, spacing: 10) {
        Image(systemName: "exclamationmark.triangle.fill")
          .font(.system(size: 15, weight: .semibold))
          .foregroundStyle(Theme.brewAmber)
          .frame(width: 28, height: 28)
          .background(
            Theme.brewAmber.opacity(0.16),
            in: RoundedRectangle(cornerRadius: 8, style: .continuous)
          )

        VStack(alignment: .leading, spacing: 3) {
          Text(L10n.tr("shredder.cow.title"))
            .font(.system(size: 12.5, weight: .semibold))
            .foregroundStyle(Theme.ink)
          Text(L10n.tr("shredder.cow.body"))
            .font(.system(size: 11.5))
            .foregroundStyle(Theme.detail)
            .fixedSize(horizontal: false, vertical: true)
        }
        Spacer(minLength: 0)
      }
    }
  }

  @ViewBuilder
  private var feedbackBanner: some View {
    if let err = store.errorMessage {
      bannerRow(
        message: err,
        icon: "exclamationmark.octagon.fill",
        tint: Theme.dangerCoral
      ) {
        store.errorMessage = nil
      }
    } else if let notice = store.noticeMessage {
      let isWarning = store.outcomeBannerSeverity == .warning
      bannerRow(
        message: notice,
        icon: isWarning ? "exclamationmark.triangle.fill" : "checkmark.circle.fill",
        tint: isWarning ? Theme.brewAmber : Theme.safeEmerald
      ) {
        store.noticeMessage = nil
      }
    }
  }

  /// 渲染可手动关闭的顶部操作反馈或错误横幅。
  private func bannerRow(
    message: String,
    icon: String,
    tint: Color,
    onDismiss: @escaping () -> Void
  ) -> some View {
    HStack(spacing: 8) {
      Image(systemName: icon)
        .font(.system(size: 12))
        .foregroundStyle(tint)
      TruncatedTooltipText(
        message,
        font: .system(size: 11.5, weight: .medium),
        color: Theme.ink
      )
      Spacer(minLength: 4)
      Button(action: onDismiss) {
        Image(systemName: "xmark")
          .font(.system(size: 10, weight: .bold))
          .foregroundStyle(Theme.detail)
      }
      .buttonStyle(.plain)
    }
    .padding(.horizontal, 12)
    .padding(.vertical, 6)
    .background(tint.opacity(0.12), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
  }

  @ViewBuilder
  private var targetArea: some View {
    if store.targets.isEmpty {
      emptyDropzoneCard
    } else {
      populatedTargetListCard
    }
  }

  private var emptyDropzoneCard: some View {
    GlassSurfaceCard(
      padding: 28,
      cornerRadius: 18,
      tint: isDropTargeted ? Theme.dangerCoral : nil,
      isHighlighted: isDropTargeted
    ) {
      VStack(spacing: 14) {
        ZStack {
          RoundedRectangle(cornerRadius: 16, style: .continuous)
            .fill(Theme.dangerCoral.opacity(isDropTargeted ? 0.22 : 0.13))
            .frame(width: 58, height: 58)
          Image(systemName: "flame.fill")
            .font(.system(size: 26, weight: .semibold))
            .foregroundStyle(Theme.dangerCoral)
        }

        VStack(spacing: 6) {
          Text(L10n.tr("shredder.dropzone.title"))
            .font(.system(size: 15.5, weight: .semibold))
            .foregroundStyle(Theme.ink)
            .multilineTextAlignment(.center)
          Text(L10n.tr("shredder.dropzone.subtitle"))
            .font(.system(size: 12.5))
            .foregroundStyle(Theme.detail)
            .multilineTextAlignment(.center)
            .frame(maxWidth: 460)
        }

        GlassBubbleButton(
          L10n.tr("shredder.action.addItems"),
          systemImage: "plus.circle.fill",
          tint: Theme.accentBlue,
          isProminent: true,
          isDisabled: store.isMutationLocked
        ) {
          store.pickFilesAndFolders()
        }
        .padding(.top, 2)
      }
      .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
    .overlay {
      RoundedRectangle(cornerRadius: 18, style: .continuous)
        .strokeBorder(
          isDropTargeted ? Theme.dangerCoral : Theme.edge.opacity(0.9),
          style: StrokeStyle(lineWidth: isDropTargeted ? 1.8 : 1.1, dash: [7, 5])
        )
        .padding(8)
        .allowsHitTesting(false)
    }
    .onDrop(of: [.fileURL], isTargeted: $isDropTargeted) { providers in
      handleFileDrop(providers)
    }
  }

  private var populatedTargetListCard: some View {
    GlassSurfaceCard(
      padding: 14,
      cornerRadius: 16,
      tint: isDropTargeted ? Theme.dangerCoral : nil,
      isHighlighted: isDropTargeted
    ) {
      VStack(alignment: .leading, spacing: 10) {
        listHeaderBar
        if let aiCoordinator {
          SpaceLensAIBatchBanner(
            coordinator: aiCoordinator,
            configActions: aiConfigActions,
            itemIDs: store.targets.map(SpaceLensAIReviewSupport.shredTargetItemID(for:)),
            scopeKey: SpaceLensAIReviewSupport.shredderScopeKey,
            hasTriggeredReview: hasTriggeredAIReview,
            onClear: { hasTriggeredAIReview = false }
          )
        }
        MacRule()
        OhMyMacScrollView(trailingInset: 0) {
          LazyVStack(spacing: 0) {
            ForEach(Array(store.targets.enumerated()), id: \.element.id) { index, target in
              if index > 0 {
                MacRule()
              }
              targetRow(target)
            }
          }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
      }
    }
    .onDrop(of: [.fileURL], isTargeted: $isDropTargeted) { providers in
      handleFileDrop(providers)
    }
  }

  private var listHeaderBar: some View {
    HStack(spacing: 10) {
      MacSectionTitle(L10n.tr("shredder.list.header", Int64(store.targets.count)))
      Spacer(minLength: 6)

      if !layout.narrow {
        Text(L10n.tr("shredder.passes.label"))
          .font(.system(size: 11.5, weight: .medium))
          .foregroundStyle(Theme.detail)
      }
      GlassSegmentedBar(
        selection: overwriteModeBinding,
        options: ShredOverwriteMode.allCases,
        compact: layout.narrow,
        title: \.shortLabel
      )
      .disabled(store.isMutationLocked)

      GlassBubbleButton(
        L10n.tr("shredder.action.recheck"),
        systemImage: "arrow.clockwise",
        isSpinning: store.isInspecting,
        isDisabled: store.isMutationLocked || store.isInspecting
      ) {
        Task {
          await store.recheckAllTargets()
        }
      }

      GlassBubbleButton(
        L10n.tr("shredder.action.clear"),
        systemImage: "trash",
        isDisabled: store.isMutationLocked || store.targets.isEmpty
      ) {
        store.clearTargets()
      }
    }
  }

  private var overwriteModeBinding: Binding<ShredOverwriteMode> {
    Binding(
      get: { store.overwriteMode },
      set: { store.setOverwriteMode($0) }
    )
  }

  /// 渲染单条待粉碎目标的名称、路径、大小、锁定与占用徽章以及预览和移出按钮。
  private func targetRow(_ target: ShredTargetInspection) -> some View {
    HStack(spacing: 10) {
      Image(systemName: target.kind.systemImage)
        .font(.system(size: 14, weight: .semibold))
        .foregroundStyle(rowIconTint(for: target))
        .frame(width: 30, height: 30)
        .background(
          rowIconTint(for: target).opacity(0.14),
          in: RoundedRectangle(cornerRadius: 8, style: .continuous)
        )

      VStack(alignment: .leading, spacing: 3) {
        HStack(spacing: 6) {
          TruncatedTooltipText(
            target.name,
            font: .system(size: 13, weight: .semibold),
            color: target.isAllowed ? Theme.ink : Theme.detail
          )
          targetStatusBadges(for: target)
          targetAIVerdictBadge(for: target)
        }

        HStack(spacing: 6) {
          TruncatedTooltipText(
            SpaceLensFormatting.compactParentDisplay(path: target.path),
            font: .system(size: 11.5, design: .monospaced),
            color: Theme.detail,
            truncationMode: .middle
          )
          if let failureReason = rowFailureReason(for: target) {
            TruncatedTooltipText(
              "· \(failureReason)",
              font: .system(size: 11),
              color: Theme.dangerCoral
            )
          }
        }
      }
      .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

      VStack(alignment: .trailing, spacing: 2) {
        Text(target.isAllowed ? SpaceLensFormatting.formatBytes(target.sizeBytes) : "—")
          .font(.system(size: 12.5, weight: .semibold))
          .monospacedDigit()
          .foregroundStyle(target.isAllowed ? Theme.ink : Theme.detail)
        if target.kind == .directory && target.itemCount > 1 {
          Text(L10n.tr("shredder.list.itemCount", Int64(target.itemCount)))
            .font(.system(size: 10.5))
            .foregroundStyle(Theme.detail)
        } else {
          Text(target.kind.displayName)
            .font(.system(size: 10.5))
            .foregroundStyle(Theme.detail)
        }
      }
      .frame(minWidth: 68, alignment: .trailing)

      HStack(spacing: 4) {
        MacIconButton(
          L10n.tr("spaceLens.action.quickLook"),
          symbol: "eye",
          style: .quiet
        ) {
          _ = store.previewInQuickLook(path: target.path)
        }
        .disabled(store.isShredding || !target.isAllowed)

        MacIconButton(
          L10n.tr("spaceLens.action.revealFinder"),
          symbol: "folder",
          style: .quiet
        ) {
          store.revealInFinder(path: target.path)
        }
        .disabled(store.isShredding)

        MacIconButton(
          L10n.tr("shredder.action.removeRow"),
          symbol: "xmark",
          style: .quiet
        ) {
          store.removeTarget(path: target.path)
        }
        .disabled(store.isMutationLocked)
      }
    }
    .padding(.vertical, 9)
    .opacity(target.isAllowed ? 1.0 : (colorScheme == .dark ? 0.72 : 0.78))
  }

  /// 渲染单条待粉碎目标行内的 AI 预复核结论弹窗徽章并支持单条刷新。
  @ViewBuilder
  private func targetAIVerdictBadge(for target: ShredTargetInspection) -> some View {
    if let aiCoordinator,
      let verdict = aiCoordinator.verdict(
        for: SpaceLensAIReviewSupport.shredTargetItemID(for: target),
        in: .spaceLens,
        scopeKey: SpaceLensAIReviewSupport.shredderScopeKey
      )
    {
      SpaceLensAIVerdictBadge(
        verdict: verdict,
        compact: true,
        isRefreshing: aiCoordinator.isReviewing(
          domain: .spaceLens,
          scopeKey: SpaceLensAIReviewSupport.shredderScopeKey
        )
      ) {
        hasTriggeredAIReview = true
        SpaceLensAIReviewSupport.triggerReview(
          coordinator: aiCoordinator,
          configActions: aiConfigActions,
          items: [SpaceLensAIReviewSupport.makeShredTargetInput(target)],
          contextHint: "Single target irreversible shred pre-check",
          scopeKey: SpaceLensAIReviewSupport.shredderScopeKey
        )
      }
    }
  }

  /// 按目标安全判定、锁定标志与进程占用情况组合展示状态胶囊徽章。
  @ViewBuilder
  private func targetStatusBadges(for target: ShredTargetInspection) -> some View {
    if target.isSystemImmutable {
      StatusBadge(
        L10n.tr("shredder.badge.systemLocked"),
        systemImage: "lock.shield.fill",
        tint: Theme.dangerCoral,
        maxWidth: 160
      )
    } else if !target.isAllowed {
      StatusBadge(
        L10n.tr("shredder.badge.blocked"),
        systemImage: "hand.raised.fill",
        tint: Theme.dangerCoral,
        maxWidth: 150
      )
    } else {
      if target.isUserImmutable {
        StatusBadge(
          L10n.tr("shredder.badge.lockedUchg"),
          systemImage: "lock.open.fill",
          tint: Theme.brewAmber,
          maxWidth: 170
        )
      }
      if target.hasOccupyingProcesses {
        StatusBadge(
          L10n.tr("shredder.badge.inUse", target.occupyingProcesses.joined(separator: ", ")),
          systemImage: "exclamationmark.triangle.fill",
          tint: Theme.brewAmber,
          maxWidth: 190
        )
      }
      if !target.isUserImmutable && !target.hasOccupyingProcesses {
        StatusBadge(
          L10n.tr("shredder.badge.allowed"),
          systemImage: "checkmark.shield.fill",
          tint: Theme.safeEmerald,
          maxWidth: 120
        )
      }
    }
  }

  private var bottomActionBar: some View {
    GlassSurfaceCard(padding: 12, cornerRadius: 14) {
      HStack(spacing: 12) {
        VStack(alignment: .leading, spacing: 2) {
          Text(
            L10n.tr(
              "shredder.footer.summary",
              Int64(store.allowedTargets.count),
              SpaceLensFormatting.formatBytes(store.totalAllowedBytes)
            )
          )
          .font(.system(size: 12.5, weight: .semibold))
          .foregroundStyle(Theme.ink)
          .monospacedDigit()

          if !store.blockedTargets.isEmpty {
            Text(L10n.tr("shredder.footer.blockedExcluded", Int64(store.blockedTargets.count)))
              .font(.system(size: 11))
              .foregroundStyle(Theme.dangerCoral)
          }
        }

        Spacer(minLength: 8)

        if store.isShredding {
          HStack(spacing: 10) {
            ProgressView(value: store.shredProgressFraction)
              .progressViewStyle(.linear)
              .tint(Theme.dangerCoral)
              .frame(width: 120)
            GlassBubbleButton(
              L10n.tr("shredder.action.cancelShred"),
              systemImage: "stop.fill",
              tint: Theme.dangerCoral,
              isProminent: true
            ) {
              store.cancelShred()
            }
          }
        } else {
          if let aiCoordinator, !store.targets.isEmpty {
            let isReviewingShredder = aiCoordinator.isReviewing(
              domain: .spaceLens,
              scopeKey: SpaceLensAIReviewSupport.shredderScopeKey
            )
            AIReviewActionButton(
              L10n.tr("ai.w2c.action.preShredCheck"),
              loadingTitle: AIReviewLabels.reviewingButton,
              tooltip: AIReviewLabels.privacyMetadataOnlyNotice,
              isLoading: hasTriggeredAIReview && isReviewingShredder,
              isCompact: layout.narrow,
              isDisabled: store.isMutationLocked || store.isInspecting || isReviewingShredder
            ) {
              hasTriggeredAIReview = true
              triggerShredderAIReview(coordinator: aiCoordinator)
            }
          }

          GlassBubbleButton(
            L10n.tr("shredder.action.shredNow"),
            systemImage: "flame.fill",
            tint: Theme.dangerCoral,
            isProminent: true,
            isDisabled: store.allowedTargets.isEmpty || store.isInspecting
          ) {
            store.requestShredConfirmation()
          }
        }
      }
    }
  }

  /// 返回单行目标应显示的拦截或上次粉碎执行失败原因文本。
  private func rowFailureReason(for target: ShredTargetInspection) -> String? {
    let norm = WorkspacePathMatcher.normalize(target.path)
    if let execError = store.lastItemErrorsByPath[norm.isEmpty ? target.path : norm] {
      return execError
    }
    return target.blockReason
  }

  /// 根据目标安全准入与锁定状态选择行首图标语义配色。
  private func rowIconTint(for target: ShredTargetInspection) -> Color {
    let norm = WorkspacePathMatcher.normalize(target.path)
    if !target.isAllowed || store.lastItemErrorsByPath[norm.isEmpty ? target.path : norm] != nil {
      return Theme.dangerCoral
    }
    if target.isUserImmutable || target.hasOccupyingProcesses {
      return Theme.brewAmber
    }
    return Theme.accentBlue
  }

  /// 解析从 Finder 拖入的本地文件 URL 提供者集合并安全移交至主线程状态容器。
  private func handleFileDrop(_ providers: [NSItemProvider]) -> Bool {
    guard !store.isMutationLocked else { return false }
    let fileProviders = providers.filter {
      $0.hasItemConformingToTypeIdentifier(UTType.fileURL.identifier)
    }
    guard !fileProviders.isEmpty else { return false }

    let collected = Mutex<[String]>([])
    let group = DispatchGroup()
    for provider in fileProviders {
      group.enter()
      provider.loadItem(forTypeIdentifier: UTType.fileURL.identifier, options: nil) { item, _ in
        defer { group.leave() }
        if let path = Self.extractDroppedFilePath(from: item) {
          collected.withLock { $0.append(path) }
        }
      }
    }
    group.notify(queue: .main) {
      let paths = collected.withLock { $0 }
      Task { @MainActor in
        await store.addPaths(paths)
      }
    }
    return true
  }

  /// 将拖放回调返回的数据或 URL 对象安全解析为本地文件绝对路径字符串。
  private nonisolated static func extractDroppedFilePath(from item: NSSecureCoding?) -> String? {
    if let data = item as? Data,
      let url = URL(dataRepresentation: data, relativeTo: nil),
      url.isFileURL
    {
      return url.path
    }
    if let url = item as? URL, url.isFileURL {
      return url.path
    }
    if let nsURL = item as? NSURL, nsURL.isFileURL, let path = nsURL.path {
      return path
    }
    return nil
  }

  /// 对待粉碎目标列表发起不可逆销毁前的纯元数据 AI 安全核验。
  private func triggerShredderAIReview(coordinator: AIReviewCoordinator) {
    let inputs = store.targets
      .prefix(SpaceLensAIReviewSupport.maxBatchItems)
      .map(SpaceLensAIReviewSupport.makeShredTargetInput(_:))
    SpaceLensAIReviewSupport.triggerReview(
      coordinator: coordinator,
      configActions: aiConfigActions,
      items: inputs,
      contextHint:
        "Pre-shred sanity check: warn if any queued path looks critical or irreplaceable",
      scopeKey: SpaceLensAIReviewSupport.shredderScopeKey
    )
  }
}
