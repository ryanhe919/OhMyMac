// 废纸篓 `.app` 卸载残留一键清理二次确认弹窗，展示逐项勾选列表与可逆废纸篓安全保障说明。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 面向菜单栏与独立视觉回归测试的废纸篓应用关联残留确认清理面板视图。
public struct TrashAppLeftoversConfirmSheet: View {
  public static let sheetWidth: CGFloat = 520  // 残留清理确认弹窗标准宽度
  public static let sheetHeight: CGFloat = 460  // 残留清理确认弹窗标准高度

  private let offer: TrashAppLeftoverOffer
  private let isCleaning: Bool
  private let errorMessage: String?
  private let onConfirm: (Set<String>) -> Void
  private let onCancel: () -> Void
  @State private var selectedIDs: Set<String>
  @State private var showAIUnconfiguredNotice = false
  @State private var pendingAIReviewCount = 0
  @Environment(\.aiReviewCoordinator) private var aiCoordinator
  @Environment(\.aiConfigActions) private var aiConfigActions

  /// 使用废纸篓残留提议、执行状态、内联错误消息与确认/取消回调初始化残留清理确认弹窗。
  public init(
    offer: TrashAppLeftoverOffer,
    isCleaning: Bool = false,
    errorMessage: String? = nil,
    initialSelectedIDs: Set<String>? = nil,
    onConfirm: @escaping (Set<String>) -> Void,
    onCancel: @escaping () -> Void
  ) {
    self.offer = offer
    self.isCleaning = isCleaning
    self.errorMessage = errorMessage
    self.onConfirm = onConfirm
    self.onCancel = onCancel
    let defaultSelected =
      initialSelectedIDs
      ?? Set(
        offer.leftoverPaths
          .filter { $0.isSelectableForLeftoverRemoval && $0.confidence == .exact }
          .map(\.id)
      )
    _selectedIDs = State(initialValue: defaultSelected)
  }

  private var selectableArtifacts: [AssociatedArtifact] {
    offer.leftoverPaths.filter(\.isSelectableForLeftoverRemoval)
  }

  private var selectedBytes: UInt64 {
    selectableArtifacts
      .filter { selectedIDs.contains($0.id) }
      .reduce(0) { acc, item in
        let (sum, overflow) = acc.addingReportingOverflow(item.sizeBytes ?? 0)
        return overflow ? UInt64.max : sum
      }
  }

  private var allSelected: Bool {
    !selectableArtifacts.isEmpty && selectableArtifacts.allSatisfy { selectedIDs.contains($0.id) }
  }

  public var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      headerSection
      selectAllRow
      if let aiCoordinator {
        MenuBarLeftoversAIBannerView(
          offer: offer,
          selectableArtifacts: selectableArtifacts,
          coordinator: aiCoordinator,
          configActions: aiConfigActions,
          pendingReviewCount: pendingAIReviewCount,
          showUnconfiguredNotice: $showAIUnconfiguredNotice
        ) { aiSafeIDs in
          selectedIDs = MenuBarAIReviewSupport.mergeAISafeSelection(
            current: selectedIDs,
            offer: offer,
            aiSafeIDs: aiSafeIDs
          )
        }
      }
      artifactsListSection
      if let errorMessage, !errorMessage.isEmpty {
        errorBanner(errorMessage)
      }
      safetyBanner
      MacRule()
      footerSection
    }
    .padding(20)
    .font(.system(size: 13))
    .foregroundStyle(Theme.ink)
    .frame(width: Self.sheetWidth, height: Self.sheetHeight)
    .background(Theme.panel)
    .interactiveDismissDisabled(isCleaning)
    .onChange(of: offer.leftoverPaths) { _, _ in
      selectedIDs.formIntersection(Set(selectableArtifacts.map(\.id)))
    }
  }

  private var headerSection: some View {
    HStack(spacing: 12) {
      Image(systemName: "trash.circle.fill")
        .font(.system(size: 32, weight: .medium))
        .foregroundStyle(Theme.accentBlue)

      VStack(alignment: .leading, spacing: 3) {
        Text(L10n.tr("menubar.daemon.trashSheet.title", offer.appName))
          .font(.system(size: 16, weight: .semibold))
          .lineLimit(1)
        Text(L10n.tr("menubar.daemon.trashSheet.subtitle", "\(offer.appName).app"))
          .font(.system(size: 11.5))
          .foregroundStyle(Theme.detail)
          .fixedSize(horizontal: false, vertical: true)
      }
      Spacer(minLength: 0)
    }
  }

  private var selectAllRow: some View {
    HStack(spacing: 8) {
      Button {
        toggleSelectAll()
      } label: {
        HStack(spacing: 6) {
          Image(systemName: allSelected ? "checkmark.square.fill" : "square")
            .foregroundStyle(allSelected ? Theme.accentBlue : Theme.detail)
          Text(L10n.tr("menubar.daemon.trashSheet.selectAll"))
            .font(.system(size: 12, weight: .medium))
        }
      }
      .buttonStyle(.plain)

      Spacer(minLength: 8)

      if let bundleID = offer.bundleID {
        Text(bundleID)
          .font(.system(size: 11, design: .monospaced))
          .foregroundStyle(Theme.detail)
          .lineLimit(1)
          .truncationMode(.middle)
      }

      if let aiCoordinator {
        AIReviewActionButton(
          AIReviewLabels.reviewButton,
          loadingTitle: AIReviewLabels.reviewingButton,
          tooltip: AIReviewLabels.privacyMetadataOnlyNotice,
          isLoading: aiCoordinator.isReviewing(
            domain: .softwareLeftovers,
            scopeKey: MenuBarAIReviewSupport.leftoversScopeKey
          ),
          isCompact: true,
          isDisabled: selectableArtifacts.isEmpty || isCleaning
        ) {
          triggerAIReview(coordinator: aiCoordinator)
        }
      }
    }
  }

  private var artifactsListSection: some View {
    ScrollView {
      VStack(spacing: 0) {
        ForEach(Array(selectableArtifacts.enumerated()), id: \.element.id) { index, artifact in
          artifactRow(artifact)
          if index + 1 < selectableArtifacts.count {
            MacRule()
          }
        }
      }
      .padding(.horizontal, 12)
      .padding(.vertical, 4)
    }
    .background(Theme.paper, in: RoundedRectangle(cornerRadius: 11, style: .continuous))
    .overlay {
      RoundedRectangle(cornerRadius: 11, style: .continuous)
        .strokeBorder(Theme.line, lineWidth: 0.8)
    }
  }

  /// 渲染单条关联残留候选项行，展示勾选态、置信度标签、省略路径与占用大小。
  private func artifactRow(_ artifact: AssociatedArtifact) -> some View {
    let isChecked = selectedIDs.contains(artifact.id)
    let isExact = artifact.confidence == .exact
    let sizeText = MenuBarFormatters.formatDiskBytes(artifact.sizeBytes ?? 0)

    return HStack(spacing: 10) {
      Button {
        toggleArtifact(artifact.id)
      } label: {
        Image(systemName: isChecked ? "checkmark.square.fill" : "square")
          .font(.system(size: 14))
          .foregroundStyle(isChecked ? Theme.accentBlue : Theme.detail)
      }
      .buttonStyle(.plain)

      Image(systemName: artifact.category.systemImage)
        .font(.system(size: 13))
        .foregroundStyle(Theme.detail)
        .frame(width: 18)

      VStack(alignment: .leading, spacing: 2) {
        HStack(spacing: 6) {
          Text(artifact.displayName)
            .font(.system(size: 12.5, weight: .medium))
            .foregroundStyle(Theme.ink)
            .lineLimit(1)
          StatusBadge(
            isExact
              ? L10n.tr("menubar.daemon.trashSheet.exactBadge")
              : L10n.tr("menubar.daemon.trashSheet.heuristicBadge"),
            tint: isExact ? Theme.safeEmerald : Theme.brewAmber
          )
          if let verdict = aiCoordinator?.verdict(
            for: artifact.id,
            in: .softwareLeftovers,
            scopeKey: MenuBarAIReviewSupport.leftoversScopeKey
          ) {
            MenuBarVerdictPopoverBadgeView(verdict: verdict)
          }
        }
        Text(artifact.shortDisplayPath)
          .font(.system(size: 10.5, design: .monospaced))
          .foregroundStyle(Theme.detail)
          .lineLimit(1)
          .truncationMode(.middle)
          .help(artifact.path)
      }
      .frame(maxWidth: .infinity, alignment: .leading)

      Text(sizeText)
        .font(.system(size: 11.5, weight: .medium, design: .monospaced))
        .foregroundStyle(Theme.ink)
        .fixedSize()
    }
    .padding(.vertical, 8)
    .contentShape(Rectangle())
    .onTapGesture {
      toggleArtifact(artifact.id)
    }
  }

  /// 渲染清理失败时的内联珊瑚红错误横幅，保持弹窗开启以供用户重试或复核。
  private func errorBanner(_ message: String) -> some View {
    HStack(spacing: 8) {
      Image(systemName: "exclamationmark.circle.fill")
        .font(.system(size: 13))
        .foregroundStyle(Theme.dangerCoral)
      Text(message)
        .font(.system(size: 11.5))
        .foregroundStyle(Theme.dangerCoral)
        .fixedSize(horizontal: false, vertical: true)
    }
    .padding(.horizontal, 10)
    .padding(.vertical, 8)
    .frame(maxWidth: .infinity, alignment: .leading)
    .background(
      Theme.dangerCoral.opacity(0.10),
      in: RoundedRectangle(cornerRadius: 9, style: .continuous)
    )
    .overlay {
      RoundedRectangle(cornerRadius: 9, style: .continuous)
        .strokeBorder(Theme.dangerCoral.opacity(0.28), lineWidth: 0.7)
    }
  }

  private var safetyBanner: some View {
    HStack(spacing: 8) {
      Image(systemName: "checkmark.shield.fill")
        .font(.system(size: 13))
        .foregroundStyle(Theme.safeEmerald)
      Text(L10n.tr("menubar.daemon.trashSheet.safetyNote"))
        .font(.system(size: 11.5))
        .foregroundStyle(Theme.detail)
        .fixedSize(horizontal: false, vertical: true)
    }
    .padding(.horizontal, 10)
    .padding(.vertical, 8)
    .frame(maxWidth: .infinity, alignment: .leading)
    .background(
      Theme.safeEmerald.opacity(0.10),
      in: RoundedRectangle(cornerRadius: 9, style: .continuous)
    )
    .overlay {
      RoundedRectangle(cornerRadius: 9, style: .continuous)
        .strokeBorder(Theme.safeEmerald.opacity(0.24), lineWidth: 0.7)
    }
  }

  private var footerSection: some View {
    let sizeText = MenuBarFormatters.formatDiskBytes(selectedBytes)
    return HStack(spacing: 10) {
      Text(
        L10n.tr(
          "menubar.daemon.trashSheet.summary",
          Int64(selectedIDs.count),
          Int64(selectableArtifacts.count),
          sizeText
        )
      )
      .font(.system(size: 11.5, weight: .medium))
      .foregroundStyle(Theme.detail)
      .lineLimit(1)

      Spacer(minLength: 8)

      Button(L10n.tr("menubar.daemon.trashSheet.cancel")) {
        onCancel()
      }
      .buttonStyle(MacButtonStyle(.secondary))
      .disabled(isCleaning)

      Button {
        onConfirm(selectedIDs)
      } label: {
        HStack(spacing: 6) {
          if isCleaning {
            ProgressView().controlSize(.small)
          } else {
            Image(systemName: "trash")
          }
          Text(
            isCleaning
              ? L10n.tr("menubar.daemon.trashSheet.cleaning")
              : L10n.tr("menubar.daemon.trashSheet.confirm")
          )
        }
      }
      .buttonStyle(MacButtonStyle(.primary))
      .disabled(isCleaning || selectedIDs.isEmpty)
    }
  }

  /// 切换单条关联残留候选项的选中状态。
  private func toggleArtifact(_ id: String) {
    if selectedIDs.contains(id) {
      selectedIDs.remove(id)
    } else {
      selectedIDs.insert(id)
    }
  }

  /// 全选或取消全选全部可安全移除的关联残留候选项。
  private func toggleSelectAll() {
    if allSelected {
      selectedIDs.removeAll()
    } else {
      selectedIDs = Set(selectableArtifacts.map(\.id))
    }
  }

  /// 对废纸篓残留弹窗中全部可勾选残留条目发起软件残留域 AI 审核。
  private func triggerAIReview(coordinator: AIReviewCoordinator) {
    let inputs = MenuBarAIReviewSupport.makeInputs(from: offer, selectableOnly: true)
    guard !inputs.isEmpty else { return }
    guard coordinator.isActiveProviderConfigured else {
      if let aiConfigActions {
        aiConfigActions.openQuickSetup()
      } else {
        showAIUnconfiguredNotice = true
      }
      return
    }
    showAIUnconfiguredNotice = false
    pendingAIReviewCount = inputs.count
    Task {
      await coordinator.review(
        domain: .softwareLeftovers,
        items: inputs,
        contextHint: offer.appName,
        scopeKey: MenuBarAIReviewSupport.leftoversScopeKey
      )
      pendingAIReviewCount = 0
    }
  }
}
