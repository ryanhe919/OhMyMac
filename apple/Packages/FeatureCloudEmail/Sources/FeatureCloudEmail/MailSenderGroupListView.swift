// 渲染按发件人聚合的可展开邮箱清理分组列表，支持一键 RFC 8058 退订及单封可逆归档/移入废纸篓。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 按发件人聚合展示可清理邮件分组、展开后的单封主题/附件体积明细及 RFC 8058 一键退订按钮。
struct MailSenderGroupListView: View {
  let rows: [MailSenderGroupRowModel]
  let selectedMessageKeys: Set<String>
  let expandedSenderKeys: Set<String>
  let isLocked: Bool
  let onToggleExpand: (String) -> Void
  let onToggleSenderSelect: (MailSenderGroupRowModel) -> Void
  let onToggleMessageSelect: (String, String) -> Void
  let onRequestUnsubscribe: (MailSenderGroupRowModel, MailUnsubscribeTarget) -> Void
  let onArchiveSingle: (MailScopedMessage) -> Void
  let onTrashSingle: (MailScopedMessage) -> Void

  @Environment(\.macLayout) private var layout
  @Environment(\.aiReviewCoordinator) private var aiCoordinator
  @Environment(\.aiConfigActions) private var aiConfigActions

  var body: some View {
    LazyVStack(alignment: .leading, spacing: 10) {
      ForEach(rows) { row in
        senderGroupCard(row)
      }
    }
  }

  /// 渲染单个发件人聚合分组卡片及其可选展开的子邮件清单。
  private func senderGroupCard(_ row: MailSenderGroupRowModel) -> some View {
    let isExpanded = expandedSenderKeys.contains(row.id)
    return MacGroup(cornerRadius: 15, horizontalPadding: 14) {
      senderHeaderRow(row, isExpanded: isExpanded)

      if isExpanded {
        ForEach(row.visibleMessages) { msg in
          MacRule()
          messageDetailRow(row: row, message: msg)
        }
      }
    }
  }

  /// 渲染发件人分组汇总头行（勾选、展开箭头、发件人名称/邮箱、体积/件数与 RFC 8058 一键退订）。
  private func senderHeaderRow(_ row: MailSenderGroupRowModel, isExpanded: Bool) -> some View {
    let keys = row.visibleMessages.map {
      MailCleanupStore.messageSelectionKey(accountID: row.accountID, messageID: $0.id)
    }
    let selectedCount = keys.filter { selectedMessageKeys.contains($0) }.count
    let checkboxIcon =
      if selectedCount == 0 {
        "circle"
      } else if selectedCount == keys.count {
        "checkmark.circle.fill"
      } else {
        "minus.circle.fill"
      }
    let tint = row.provider.mailThemeTint

    return HStack(spacing: 10) {
      Button {
        onToggleSenderSelect(row)
      } label: {
        Image(systemName: checkboxIcon)
          .font(.system(size: 16, weight: .medium))
          .foregroundStyle(selectedCount > 0 ? Theme.accentBlue : Theme.detail.opacity(0.65))
          .frame(width: 20, height: 20)
      }
      .buttonStyle(.plain)
      .disabled(isLocked)
      .accessibilityLabel(row.group.senderName)

      Button {
        onToggleExpand(row.id)
      } label: {
        Image(systemName: isExpanded ? "chevron.down" : "chevron.right")
          .font(.system(size: 11, weight: .semibold))
          .foregroundStyle(Theme.detail)
          .frame(width: 18, height: 18)
      }
      .buttonStyle(.plain)

      Image(systemName: row.provider.systemImage)
        .font(.system(size: 13, weight: .semibold))
        .foregroundStyle(tint)
        .frame(width: 28, height: 28)
        .background(
          tint.opacity(0.13),
          in: RoundedRectangle(cornerRadius: 8, style: .continuous)
        )

      VStack(alignment: .leading, spacing: 2) {
        HStack(spacing: 6) {
          TruncatedTooltipText(
            row.group.senderName,
            font: .system(size: 13, weight: .semibold),
            color: Theme.ink
          )
          StatusBadge(
            L10n.tr("mail.sender.countBadge", Int64(row.visibleMessages.count)),
            tint: tint,
            maxWidth: 88
          )
          senderVerdictBadge(for: row)
        }
        HStack(spacing: 6) {
          TruncatedTooltipText(
            "\(row.group.senderEmail) · \(row.accountEmail)",
            font: .system(size: 11),
            color: Theme.detail,
            truncationMode: .middle
          )
          Text("· \(CloudFormatting.formatAgeDays(row.oldestVisibleAgeDays))")
            .font(.system(size: 10.5))
            .foregroundStyle(Theme.detail.opacity(0.85))
            .fixedSize()
        }
      }
      .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

      senderTrailingControls(row)
    }
    .padding(.vertical, 9)
    .contentShape(Rectangle())
    .onTapGesture {
      onToggleExpand(row.id)
    }
  }

  /// 渲染发件人汇总行右侧的 RFC 8058 一键退订按钮、已退订徽章与字节体积列。
  private func senderTrailingControls(_ row: MailSenderGroupRowModel) -> some View {
    HStack(spacing: 10) {
      if row.isUnsubscribed {
        StatusBadge(
          L10n.tr("mail.badge.unsubscribed"),
          systemImage: "checkmark.seal.fill",
          tint: Theme.safeEmerald,
          maxWidth: 112
        )
      } else if let target = row.group.unsubscribeTarget, target.supportsRFC8058OneClick {
        GlassBubbleButton(
          layout.narrow ? nil : L10n.tr("mail.action.unsubscribe"),
          systemImage: "envelope.badge.minus",
          tooltip: L10n.tr("mail.action.unsubscribeTooltip"),
          tint: Theme.brewAmber,
          isDisabled: isLocked
        ) {
          onRequestUnsubscribe(row, target)
        }
        .fixedSize()
      }

      VStack(alignment: .trailing, spacing: 1) {
        Text(CloudFormatting.formatBytes(row.visibleTotalBytes))
          .font(.system(size: 13, weight: .semibold).monospacedDigit())
          .foregroundStyle(Theme.ink)
        if row.visibleAttachmentBytes > 0 {
          Text(
            L10n.tr(
              "mail.sender.attachmentSub",
              CloudFormatting.formatBytes(row.visibleAttachmentBytes)
            )
          )
          .font(.system(size: 10.5).monospacedDigit())
          .foregroundStyle(Theme.storeIndigo)
        }
      }
      .frame(minWidth: 74, alignment: .trailing)
    }
  }

  /// 渲染展开后的单封邮件摘要行（主题、文件夹、天数、附件大小与单封归档/废纸篓快捷按钮）。
  private func messageDetailRow(
    row: MailSenderGroupRowModel,
    message: MailClassifiedMessage
  ) -> some View {
    let key = MailCleanupStore.messageSelectionKey(
      accountID: row.accountID,
      messageID: message.id
    )
    let isSelected = selectedMessageKeys.contains(key)
    let scoped = MailScopedMessage(
      accountID: row.accountID,
      accountEmail: row.accountEmail,
      provider: row.provider,
      message: message
    )

    return HStack(spacing: 10) {
      Spacer().frame(width: 18)

      Button {
        onToggleMessageSelect(row.accountID, message.id)
      } label: {
        Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
          .font(.system(size: 14.5, weight: .medium))
          .foregroundStyle(isSelected ? Theme.accentBlue : Theme.detail.opacity(0.6))
          .frame(width: 18, height: 18)
      }
      .buttonStyle(.plain)
      .disabled(isLocked)
      .accessibilityLabel(message.subject)

      VStack(alignment: .leading, spacing: 2) {
        HStack(spacing: 6) {
          TruncatedTooltipText(
            message.subject.isEmpty ? L10n.tr("mail.message.noSubject") : message.subject,
            font: .system(size: 12.5, weight: message.isSeen ? .medium : .semibold),
            color: Theme.ink
          )
          if !message.isSeen {
            Circle()
              .fill(Theme.accentBlue)
              .frame(width: 6, height: 6)
          }
          messageVerdictBadge(accountID: row.accountID, message: message)
        }
        HStack(spacing: 6) {
          Text(message.mailbox)
            .font(.system(size: 10.5, weight: .medium))
            .foregroundStyle(Theme.detail)
          Text("· \(CloudFormatting.formatAgeDays(message.ageDays))")
            .font(.system(size: 10.5))
            .foregroundStyle(Theme.detail.opacity(0.85))
          if message.attachmentBytes > 0 {
            Text(
              "· \(L10n.tr("mail.sender.attachmentSub", CloudFormatting.formatBytes(message.attachmentBytes)))"
            )
            .font(.system(size: 10.5))
            .foregroundStyle(Theme.storeIndigo)
          }
        }
        .lineLimit(1)
      }
      .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

      Text(CloudFormatting.formatBytes(message.sizeBytes))
        .font(.system(size: 12, weight: .medium).monospacedDigit())
        .foregroundStyle(Theme.ink)
        .frame(minWidth: 68, alignment: .trailing)

      messageRowActions(scoped: scoped, isInTrash: message.isInTrash)
    }
    .padding(.vertical, 7)
    .contentShape(Rectangle())
    .onTapGesture {
      onToggleMessageSelect(row.accountID, message.id)
    }
  }

  /// 渲染单封邮件行尾的归档与废纸篓快捷按钮（已在废纸篓的邮件仅展示状态徽章）。
  private func messageRowActions(scoped: MailScopedMessage, isInTrash: Bool) -> some View {
    HStack(spacing: 6) {
      MacIconButton(
        L10n.tr("mail.action.archiveSingle"),
        symbol: "archivebox",
        style: .quiet
      ) {
        onArchiveSingle(scoped)
      }
      .disabled(isLocked)

      if isInTrash {
        StatusBadge(
          L10n.tr("mail.badge.alreadyInTrash"),
          tint: Theme.detail,
          maxWidth: 84
        )
      } else {
        MacIconButton(
          L10n.tr("mail.action.trashSingle"),
          symbol: "trash",
          style: .quiet
        ) {
          onTrashSingle(scoped)
        }
        .disabled(isLocked)
      }
    }
  }

  /// 渲染发件人聚合分组行的 AI 结论弹窗徽章并支持单组刷新复核。
  @ViewBuilder
  private func senderVerdictBadge(for row: MailSenderGroupRowModel) -> some View {
    if let aiCoordinator,
      let verdict = aiCoordinator.verdict(
        for: CloudEmailAIReviewSupport.mailSenderGroupItemID(for: row),
        in: .cloudAndEmail
      )
    {
      CloudEmailAIVerdictBadge(
        verdict: verdict,
        compact: true,
        isRefreshing: aiCoordinator.isReviewing(domain: .cloudAndEmail)
      ) {
        CloudEmailAIReviewSupport.triggerReview(
          coordinator: aiCoordinator,
          configActions: aiConfigActions,
          items: [CloudEmailAIReviewSupport.makeMailSenderGroupInput(row)],
          contextHint: "Single sender group metadata-only review"
        )
      }
    }
  }

  /// 渲染单封邮件明细行的 AI 结论弹窗徽章并支持单封刷新复核。
  @ViewBuilder
  private func messageVerdictBadge(
    accountID: String,
    message: MailClassifiedMessage
  ) -> some View {
    if let aiCoordinator,
      let verdict = aiCoordinator.verdict(
        for: CloudEmailAIReviewSupport.mailMessageItemID(
          accountID: accountID,
          messageID: message.id
        ),
        in: .cloudAndEmail
      )
    {
      CloudEmailAIVerdictBadge(
        verdict: verdict,
        compact: true,
        isRefreshing: aiCoordinator.isReviewing(domain: .cloudAndEmail)
      ) {
        CloudEmailAIReviewSupport.triggerReview(
          coordinator: aiCoordinator,
          configActions: aiConfigActions,
          items: [
            CloudEmailAIReviewSupport.makeMailMessageInput(
              accountID: accountID,
              message: message
            )
          ],
          contextHint: "Single email metadata-only review"
        )
      }
    }
  }
}
