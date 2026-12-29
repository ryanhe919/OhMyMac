// 邮箱智能清理主工作区视图，整合零正文隐私横幅、多邮箱账号卡、四维 KPI、五类响应用标签页与发件人分组列表。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 提供邮箱清理模式下的顶部工具栏右侧按钮（新增邮箱账号与全部扫描）。
struct MailCleanupToolbarTrailing: View {
  @Bindable var store: MailCleanupStore
  @Environment(\.macLayout) private var layout

  var body: some View {
    HStack(spacing: 8) {
      GlassBubbleButton(
        layout.narrow ? nil : L10n.tr("mail.action.addAccount"),
        systemImage: "plus.circle.fill",
        tooltip: L10n.tr("mail.action.addAccount"),
        tint: Theme.accentBlue,
        isProminent: store.accounts.isEmpty,
        isDisabled: store.isMutationLocked
      ) {
        store.openAddAccountSheet()
      }
      .fixedSize()

      if !store.accounts.isEmpty {
        GlassBubbleButton(
          layout.narrow ? nil : L10n.tr("mail.action.scanAll"),
          systemImage: "arrow.clockwise",
          tooltip: L10n.tr("mail.action.scanAll"),
          tint: Theme.accentBlue,
          isProminent: !store.hasAnyReport,
          isSpinning: store.isScanning,
          isDisabled: store.isMutationLocked || store.isScanning
        ) {
          Task { await store.scanAllAccounts() }
        }
        .fixedSize()
      }
    }
  }
}

/// 呈现通用 IMAPS 993 + 可选 Gmail BYO OAuth 邮箱智能清理、大附件处置与 RFC 8058 一键退订工作区。
public struct MailCleanupView: View {
  @Bindable var store: MailCleanupStore
  @Environment(\.macLayout) private var layout
  @Environment(\.aiReviewCoordinator) private var aiCoordinator
  @State private var hasTriggeredAIReview = false

  /// 初始化邮箱智能清理主工作区视图。
  public init(store: MailCleanupStore) {
    self.store = store
  }

  /// 计算顶部工具栏状态胶囊的邮箱清理实时展示模式。
  static func statusPillMode(for store: MailCleanupStore) -> FixedStatusPill.Mode {
    if store.isAddingAccount {
      return .busy(message: L10n.tr("mail.status.connecting"), fraction: 0.45)
    }
    if store.isScanning {
      return .busy(message: L10n.tr("mail.status.scanning"), fraction: 0.65)
    }
    if store.isMutating {
      return .busy(message: L10n.tr("mail.status.mutating"), fraction: 0.85)
    }
    if let err = store.lastError {
      return .error(message: err)
    }
    if !store.accounts.isEmpty {
      return .idle(
        text: L10n.tr(
          "mail.status.summary",
          Int64(store.accounts.count),
          CloudFormatting.formatBytes(store.totalReclaimableBytes)
        ),
        tint: Theme.safeEmerald
      )
    }
    return .idle(text: L10n.tr("mail.status.idle"), tint: Theme.accentBlue)
  }

  public var body: some View {
    OhMyMacScrollView {
      VStack(alignment: .leading, spacing: 14) {
        zeroBodyPrivacyBanner

        if let notice = store.lastNotice {
          noticeBanner(notice)
        }

        if let error = store.lastError {
          errorBanner(error)
        }

        if store.accounts.isEmpty {
          onboardingEmptyCard
        } else {
          VStack(alignment: .leading, spacing: 8) {
            MacSectionTitle(L10n.tr("mail.section.accounts"))
            MailAccountCardsView(
              accounts: store.accounts,
              selectedAccountID: store.selectedAccountIDFilter,
              scanningAccountIDs: store.scanningAccountIDs,
              isLocked: store.isMutationLocked,
              onSelectAccount: { id in
                store.selectedAccountIDFilter = store.selectedAccountIDFilter == id ? nil : id
              },
              onScanAccount: { id in
                store.startScan(accountID: id)
              },
              onDisconnectAccount: { account in
                store.requestDisconnect(account: account)
              }
            )
          }

          summaryMetricsGrid
          controlsBar
          MailCleanupAIBatchBanner(store: store, hasTriggeredReview: hasTriggeredAIReview)
          senderGroupsSection
        }
      }
      .padding(.vertical, 6)
      .padding(.bottom, 16)
    }
    .onAppear {
      if store.onAccountWiped == nil, let aiCoordinator {
        store.onAccountWiped = { aiCoordinator.clearVerdicts(in: .cloudAndEmail) }
      }
      store.loadIfNeeded()
    }
    .sheet(isPresented: $store.isSetupSheetPresented) {
      MailAccountSetupSheet(
        initialPreset: store.setupInitialPreset,
        presets: store.presets,
        isConnecting: store.isAddingAccount,
        errorMessage: store.sheetErrorMessage,
        onSubmit: { config, appPassword, oauthClientID in
          Task {
            _ = await store.addAccount(
              config: config,
              appPassword: appPassword,
              oauthClientID: oauthClientID
            )
          }
        },
        onPresetChanged: {
          store.clearSheetError()
        },
        onClose: {
          store.closeAddAccountSheet()
        }
      )
    }
    .sheet(item: $store.pendingCleanupConfirmation) { confirmation in
      MailCleanupActionConfirmSheet(
        confirmation: confirmation,
        isMutating: store.isMutating,
        errorMessage: store.sheetErrorMessage,
        onConfirm: {
          Task { await store.executeConfirmedCleanup() }
        },
        onCancel: {
          store.cancelCleanupConfirmation()
        }
      )
    }
    .sheet(item: $store.pendingUnsubscribeConfirmation) { confirmation in
      MailUnsubscribeConfirmSheet(
        confirmation: confirmation,
        isMutating: store.isMutating,
        errorMessage: store.sheetErrorMessage,
        onConfirm: {
          Task { await store.executeConfirmedUnsubscribe() }
        },
        onCancel: {
          store.cancelUnsubscribeConfirmation()
        }
      )
    }
    .sheet(item: $store.pendingDisconnectAccount) { account in
      MailDisconnectConfirmSheet(
        account: account,
        isMutating: store.isMutating,
        onConfirm: {
          Task {
            await store.confirmDisconnectAndWipe()
            aiCoordinator?.clearVerdicts(in: .cloudAndEmail)
          }
        },
        onCancel: {
          store.cancelDisconnect()
        }
      )
    }
  }

  private var zeroBodyPrivacyBanner: some View {
    GlassSurfaceCard(padding: 12, cornerRadius: 14, tint: Theme.safeEmerald) {
      HStack(alignment: .center, spacing: 11) {
        Image(systemName: "envelope.badge.shield.half.filled")
          .font(.system(size: 16, weight: .semibold))
          .foregroundStyle(Theme.safeEmerald)
          .frame(width: 32, height: 32)
          .background(
            Theme.safeEmerald.opacity(0.14),
            in: RoundedRectangle(cornerRadius: 9, style: .continuous)
          )

        VStack(alignment: .leading, spacing: 2) {
          Text(L10n.tr("mail.privacy.title"))
            .font(.system(size: 12.5, weight: .semibold))
            .foregroundStyle(Theme.ink)
          Text(L10n.tr("mail.privacy.body"))
            .font(.system(size: 11.5))
            .foregroundStyle(Theme.detail)
            .fixedSize(horizontal: false, vertical: true)
        }

        Spacer(minLength: 6)

        if !layout.narrow {
          StatusBadge(
            L10n.tr("mail.privacy.badge"),
            systemImage: "checkmark.shield.fill",
            tint: Theme.safeEmerald,
            maxWidth: 185
          )
        }
      }
    }
  }

  private var summaryMetricsGrid: some View {
    let columns = Array(
      repeating: GridItem(.flexible(), spacing: 10),
      count: layout.narrow ? 2 : 4
    )
    return LazyVGrid(columns: columns, spacing: 10) {
      SceneMetricCard(
        title: L10n.tr("mail.metric.reclaimable"),
        value: CloudFormatting.formatBytes(store.totalReclaimableBytes),
        subtitle: L10n.tr("mail.metric.reclaimableSub", Int64(store.totalScannedMessages)),
        systemImage: "sparkles",
        tint: Theme.accentBlue
      ) {
        store.selectedAccountIDFilter = nil
      }

      SceneMetricCard(
        title: L10n.tr("mail.metric.oldPromotions"),
        value: CloudFormatting.formatBytes(store.oldPromotionsBytes),
        subtitle: L10n.tr("mail.metric.oldPromotionsSub", Int64(store.oldPromotionsCount)),
        systemImage: "tag.fill",
        tint: Theme.brewAmber,
        isSelected: store.selectedCategory == .oldPromotions
      ) {
        store.selectedCategory = .oldPromotions
      }

      SceneMetricCard(
        title: L10n.tr("mail.metric.largeAttachments"),
        value: CloudFormatting.formatBytes(store.largeAttachmentsBytes),
        subtitle: L10n.tr("mail.metric.largeAttachmentsSub", Int64(store.largeAttachmentsCount)),
        systemImage: "paperclip.circle.fill",
        tint: Theme.storeIndigo,
        isSelected: store.selectedCategory == .largeAttachments
      ) {
        store.selectedCategory = .largeAttachments
      }

      SceneMetricCard(
        title: L10n.tr("mail.metric.oneClickUnsub"),
        value: "\(store.unsubscribableSenderCount)",
        subtitle: L10n.tr("mail.metric.oneClickUnsubSub"),
        systemImage: "envelope.badge.minus",
        tint: Theme.safeEmerald
      ) {
        store.selectedCategory = .oldPromotions
      }
    }
  }

  private var controlsBar: some View {
    VStack(alignment: .leading, spacing: 10) {
      if layout.narrow {
        narrowCategoryTabsGrid
        HStack(spacing: 8) {
          accountFilterMenu
          searchField
            .frame(minWidth: 0, maxWidth: .infinity)
        }
        actionsRow(includeSearch: false)
      } else {
        HStack(spacing: 8) {
          wideCategoryTabsBar
          Spacer(minLength: 8)
          accountFilterMenu
        }
        actionsRow(includeSearch: true)
      }
    }
  }

  private var wideCategoryTabsBar: some View {
    GlassSegmentedBar(
      selection: $store.selectedCategory,
      options: MailCategory.allCases,
      compact: false,
      title: \.displayName,
      icon: \.systemImage
    )
  }

  private var narrowCategoryTabsGrid: some View {
    let firstRow: [MailCategory] = [.oldPromotions, .automatedEmails, .forgottenEmails]
    let secondRow: [MailCategory] = [.largeAttachments, .draftsAndTrash]
    return VStack(alignment: .leading, spacing: 6) {
      HStack(spacing: 6) {
        ForEach(firstRow) { category in
          categoryPillButton(category)
        }
        Spacer(minLength: 0)
      }
      HStack(spacing: 6) {
        ForEach(secondRow) { category in
          categoryPillButton(category)
        }
        Spacer(minLength: 0)
      }
    }
  }

  /// 在窄屏两行折行排布中渲染单个紧凑分类切换胶囊按钮，避免任何侧边栏或文字截断。
  private func categoryPillButton(_ category: MailCategory) -> some View {
    let isSelected = store.selectedCategory == category
    let count = store.categoryStats(for: category).count
    return Button {
      store.selectedCategory = category
    } label: {
      HStack(spacing: 5) {
        Image(systemName: category.systemImage)
          .font(.system(size: 11, weight: .semibold))
        Text(category.displayName)
          .font(.system(size: 11.5, weight: isSelected ? .semibold : .medium))
          .lineLimit(1)
        if count > 0 {
          Text("\(count)")
            .font(.system(size: 10.5, weight: .semibold).monospacedDigit())
            .foregroundStyle(isSelected ? Theme.accentBlue : Theme.detail)
        }
      }
      .padding(.horizontal, 10)
      .padding(.vertical, 6)
      .foregroundStyle(isSelected ? Theme.accentBlue : Theme.ink)
      .background(
        RoundedRectangle(cornerRadius: 9, style: .continuous)
          .fill(isSelected ? Theme.accentBlue.opacity(0.14) : Theme.field)
      )
      .overlay(
        RoundedRectangle(cornerRadius: 9, style: .continuous)
          .stroke(
            isSelected ? Theme.accentBlue.opacity(0.38) : Theme.line,
            lineWidth: 1
          )
      )
    }
    .buttonStyle(.plain)
    .fixedSize()
  }

  private var accountFilterMenu: some View {
    let currentTitle: String =
      if let id = store.selectedAccountIDFilter,
        let match = store.accounts.first(where: { $0.id == id })
      {
        match.profile.email
      } else {
        L10n.tr("mail.filter.allAccounts")
      }
    return GlassBubbleMenu(
      currentTitle,
      systemImage: "envelope",
      tooltip: L10n.tr("mail.filter.accountTooltip")
    ) {
      Button(L10n.tr("mail.filter.allAccounts")) {
        store.selectedAccountIDFilter = nil
      }
      ForEach(store.accounts) { account in
        Button(account.profile.email) {
          store.selectedAccountIDFilter = account.id
        }
      }
    }
  }

  private var searchField: some View {
    GlassSearchField(
      text: $store.searchText,
      prompt: L10n.tr("mail.search.placeholder")
    )
  }

  /// 渲染底部批量勾选与可逆操作栏，宽屏模式下将搜索框置于左侧保证充足输入宽度。
  private func actionsRow(includeSearch: Bool) -> some View {
    let allSelected = store.areAllVisibleSelected
    let selectedCount = store.selectedScopedMessages.count
    let trashableCount = store.selectedTrashableMessages.count
    return HStack(spacing: 8) {
      if includeSearch {
        searchField
          .frame(minWidth: 240, maxWidth: 300)
      }

      Button(
        allSelected
          ? L10n.tr("mail.action.clearSelection")
          : L10n.tr("mail.action.selectAll")
      ) {
        if allSelected {
          store.clearSelection()
        } else {
          store.selectAllVisible()
        }
      }
      .buttonStyle(MacButtonStyle(.secondary))
      .disabled(store.isMutationLocked || store.visibleScopedMessages.isEmpty)
      .fixedSize()

      MailCleanupAIReviewButton(store: store, hasTriggeredReview: $hasTriggeredAIReview)

      Spacer(minLength: 6)

      GlassBubbleButton(
        L10n.tr("mail.action.archiveSelected", Int64(selectedCount)),
        systemImage: "archivebox.fill",
        tint: Theme.safeEmerald,
        isProminent: selectedCount > 0,
        isDisabled: store.isMutationLocked || selectedCount == 0
      ) {
        store.requestCleanupConfirmation(action: .archive)
      }
      .fixedSize()

      GlassBubbleButton(
        L10n.tr("mail.action.trashSelected", Int64(trashableCount)),
        systemImage: "trash",
        tint: Theme.accentBlue,
        isProminent: false,
        isDisabled: store.isMutationLocked || trashableCount == 0
      ) {
        store.requestCleanupConfirmation(action: .moveToTrash)
      }
      .fixedSize()
    }
  }

  @ViewBuilder
  private var senderGroupsSection: some View {
    if store.isScanning && !store.hasAnyReport {
      GlassSurfaceCard(padding: 24, cornerRadius: 16) {
        HStack(spacing: 10) {
          ProgressView().controlSize(.small)
          Text(L10n.tr("mail.status.scanning"))
            .font(.system(size: 13))
            .foregroundStyle(Theme.detail)
          Spacer()
        }
      }
    } else if !store.hasAnyReport {
      GlassEmptyStateCard(
        title: L10n.tr("mail.empty.noScanTitle"),
        subtitle: L10n.tr("mail.empty.noScanSubtitle"),
        systemImage: "envelope.open",
        tint: Theme.accentBlue,
        actionTitle: L10n.tr("mail.action.scanAll"),
        actionIcon: "arrow.clockwise"
      ) {
        Task { await store.scanAllAccounts() }
      }
    } else if store.filteredSenderGroups.isEmpty {
      GlassEmptyStateCard(
        title: L10n.tr("mail.empty.categoryCleanTitle"),
        subtitle: L10n.tr("mail.empty.categoryCleanSubtitle"),
        systemImage: "checkmark.circle",
        tint: Theme.safeEmerald
      )
    } else {
      MailSenderGroupListView(
        rows: store.filteredSenderGroups,
        selectedMessageKeys: store.selectedMessageKeys,
        expandedSenderKeys: store.expandedSenderKeys,
        isLocked: store.isMutationLocked,
        onToggleExpand: { store.toggleSenderExpanded($0) },
        onToggleSenderSelect: { store.toggleSenderSelection($0) },
        onToggleMessageSelect: { acctID, msgID in
          store.toggleMessageSelection(accountID: acctID, messageID: msgID)
        },
        onRequestUnsubscribe: { row, target in
          store.requestUnsubscribeConfirmation(
            accountID: row.accountID,
            senderEmail: row.group.senderEmail,
            senderName: row.group.senderName,
            target: target
          )
        },
        onArchiveSingle: { scoped in
          store.requestCleanupConfirmation(action: .archive, explicitItems: [scoped])
        },
        onTrashSingle: { scoped in
          store.requestCleanupConfirmation(action: .moveToTrash, explicitItems: [scoped])
        }
      )
    }
  }

  private var onboardingEmptyCard: some View {
    GlassEmptyStateCard(
      title: L10n.tr("mail.empty.onboardingTitle"),
      subtitle: L10n.tr("mail.empty.onboardingSubtitle"),
      systemImage: "envelope.badge.shield.half.filled",
      tint: Theme.accentBlue,
      actionTitle: L10n.tr("mail.action.addAccount"),
      actionIcon: "plus.circle.fill"
    ) {
      store.openAddAccountSheet()
    }
  }

  /// 渲染邮箱工作区顶部操作结果反馈横幅。
  private func noticeBanner(_ message: String) -> some View {
    let style: (tint: Color, icon: String) =
      switch store.noticeSeverity {
      case .info: (Theme.safeEmerald, "checkmark.circle.fill")
      case .warning: (Theme.brewAmber, "exclamationmark.triangle.fill")
      case .error: (Theme.dangerCoral, "xmark.octagon.fill")
      }
    return GlassSurfaceCard(padding: 12, cornerRadius: 14, tint: style.tint) {
      HStack(spacing: 10) {
        Image(systemName: style.icon)
          .foregroundStyle(style.tint)
        Text(message)
          .font(.system(size: 12.5, weight: .medium))
          .foregroundStyle(Theme.ink)
        Spacer()
        Button(L10n.tr("common.close")) {
          store.dismissNotice()
        }
        .buttonStyle(MacButtonStyle(.link))
      }
    }
  }

  /// 渲染严格脱敏后的邮箱错误提示横幅。
  private func errorBanner(_ message: String) -> some View {
    GlassSurfaceCard(padding: 12, cornerRadius: 14, tint: Theme.dangerCoral) {
      HStack(spacing: 10) {
        Image(systemName: "exclamationmark.triangle.fill")
          .foregroundStyle(Theme.dangerCoral)
        Text(message)
          .font(.system(size: 12.5))
          .foregroundStyle(Theme.ink)
          .lineLimit(2)
        Spacer()
        Button(L10n.tr("common.close")) {
          store.dismissError()
        }
        .buttonStyle(MacButtonStyle(.link))
      }
    }
  }
}
