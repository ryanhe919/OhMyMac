// 0700 安全隔离区与持久化白名单管理视图，支持误报一键还原、还原并加白与不可逆永久销毁确认。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 呈现 0700 加密隔离区文件列表、持久化白名单清单及安全处置操作的主视图。
struct QuarantineView: View {
  @Bindable var store: MalwareStore
  @Environment(\.macLayout) private var layout
  @Environment(\.aiReviewCoordinator) private var aiCoordinator
  @Environment(\.aiConfigActions) private var aiConfigActions

  var body: some View {
    OhMyMacScrollView {
      VStack(alignment: .leading, spacing: 14) {
        summaryMetricsGrid

        if let notice = store.lastNotice {
          ProtectionStatusBanner(style: .notice, message: notice) {
            store.dismissNotice()
          }
        }

        if let error = store.lastError {
          ProtectionStatusBanner(style: .error, message: error) {
            store.dismissError()
          }
        }

        quarantineSection
        whitelistSection
      }
      .padding(.vertical, 6)
      .padding(.bottom, 16)
    }
  }

  private var summaryMetricsGrid: some View {
    let columns = Array(
      repeating: GridItem(.flexible(), spacing: 10),
      count: layout.narrow ? 2 : 3
    )
    return LazyVGrid(columns: columns, spacing: 10) {
      SceneMetricCard(
        title: L10n.tr("malware.quarantine.vaultCardTitle"),
        value: L10n.tr("malware.quarantine.vaultCardValue"),
        subtitle: L10n.tr("malware.quarantine.vaultCardSub"),
        systemImage: "lock.shield.fill",
        tint: Theme.safeEmerald
      )

      SceneMetricCard(
        title: L10n.tr("malware.quarantine.countCardTitle"),
        value: "\(store.quarantineEntries.count)",
        subtitle: L10n.tr(
          "malware.quarantine.countCardSub",
          ProtectionFormatting.formatBytes(store.quarantineTotalBytes)
        ),
        systemImage: "tray.full.fill",
        tint: store.quarantineEntries.isEmpty ? Theme.accentBlue : Theme.brewAmber
      )

      SceneMetricCard(
        title: L10n.tr("malware.quarantine.whitelistCardTitle"),
        value: "\(store.whitelistEntries.count)",
        subtitle: L10n.tr("malware.quarantine.whitelistCardSub"),
        systemImage: "checkmark.seal.fill",
        tint: Theme.storeIndigo
      )
    }
  }

  @ViewBuilder
  private var quarantineSection: some View {
    VStack(alignment: .leading, spacing: 10) {
      Text(L10n.tr("malware.quarantine.sectionTitle", Int64(store.filteredQuarantineEntries.count)))
        .font(.system(size: 13.5, weight: .semibold))
        .foregroundStyle(Theme.ink)

      if store.filteredQuarantineEntries.isEmpty {
        let hasQuery = !store.quarantineSearchText.trimmingCharacters(in: .whitespacesAndNewlines)
          .isEmpty
        GlassEmptyStateCard(
          title: hasQuery
            ? L10n.tr("malware.quarantine.filteredEmptyTitle")
            : L10n.tr("malware.quarantine.emptyTitle"),
          subtitle: hasQuery
            ? L10n.tr("malware.quarantine.filteredEmptySubtitle")
            : L10n.tr("malware.quarantine.emptySubtitle"),
          systemImage: hasQuery ? "line.3.horizontal.decrease.circle" : "checkmark.shield.fill",
          tint: Theme.safeEmerald,
          actionTitle: hasQuery ? L10n.tr("common.resetFilters") : nil,
          actionIcon: hasQuery ? "xmark.circle" : nil
        ) {
          store.clearQuarantineSearch()
        }
      } else {
        LazyVStack(spacing: 10) {
          if let aiCoordinator {
            ProtectionAIBatchBanner(
              coordinator: aiCoordinator,
              configActions: aiConfigActions,
              domain: .protectionMalware,
              itemIDs: store.filteredQuarantineEntries.map(
                ProtectionAIReviewSupport.quarantineItemID(for:)
              )
            )
          }

          ForEach(store.filteredQuarantineEntries) { entry in
            let itemID = ProtectionAIReviewSupport.quarantineItemID(for: entry)
            QuarantineEntryCard(
              entry: entry,
              isLocked: store.hasActiveOperations,
              aiVerdict: aiCoordinator?.verdict(for: itemID, in: .protectionMalware),
              isAIReviewing: aiCoordinator?.isReviewing(domain: .protectionMalware) ?? false,
              onAIAnalyze: aiCoordinator.map { coordinator in
                {
                  ProtectionAIReviewSupport.triggerReview(
                    coordinator: coordinator,
                    configActions: aiConfigActions,
                    domain: .protectionMalware,
                    items: [ProtectionAIReviewSupport.makeQuarantineInput(entry)],
                    contextHint: "Quarantine vault decision: Restore vs Whitelist vs Destroy"
                  )
                }
              },
              onRestore: {
                Task { await store.restoreQuarantineEntry(entry, addToWhitelist: false) }
              },
              onRestoreWhitelist: {
                Task { await store.restoreQuarantineEntry(entry, addToWhitelist: true) }
              },
              onDestroy: { store.requestPermanentDestroy(entry) }
            )
          }
        }
      }
    }
  }

  private var whitelistSection: some View {
    GlassSurfaceCard(padding: 14, cornerRadius: 15) {
      VStack(alignment: .leading, spacing: 10) {
        Text(L10n.tr("malware.whitelist.sectionTitle", Int64(store.whitelistEntries.count)))
          .font(.system(size: 13.5, weight: .semibold))
          .foregroundStyle(Theme.ink)

        if store.whitelistEntries.isEmpty {
          Text(L10n.tr("malware.whitelist.emptyHint"))
            .font(.system(size: 12))
            .foregroundStyle(Theme.detail)
            .frame(maxWidth: .infinity, alignment: .leading)
        } else {
          VStack(spacing: 8) {
            ForEach(store.whitelistEntries) { item in
              HStack(spacing: 8) {
                StatusBadge(item.matchKind.displayName, tint: Theme.storeIndigo)

                VStack(alignment: .leading, spacing: 2) {
                  Text(item.value)
                    .font(.system(size: 11.5, design: .monospaced))
                    .foregroundStyle(Theme.ink)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .help(item.value)
                  if let note = item.note, !note.isEmpty {
                    Text(note)
                      .font(.system(size: 11))
                      .foregroundStyle(Theme.detail)
                      .lineLimit(1)
                  }
                }

                Spacer(minLength: 6)

                Button(L10n.tr("malware.whitelist.remove")) {
                  Task { await store.removeWhitelistEntry(item) }
                }
                .buttonStyle(MacButtonStyle(.link))
                .disabled(store.hasActiveOperations)
              }
            }
          }
        }
      }
    }
  }
}

/// 渲染 0700 安全隔离区内的单条已隔离文件卡片与还原/加白/销毁操作按钮。
private struct QuarantineEntryCard: View {
  let entry: QuarantineEntry
  let isLocked: Bool
  let aiVerdict: AIReviewVerdict?
  let isAIReviewing: Bool
  let onAIAnalyze: (() -> Void)?
  let onRestore: () -> Void
  let onRestoreWhitelist: () -> Void
  let onDestroy: () -> Void

  private var severityTint: Color {
    ProtectionFormatting.malwareSeverityTint(entry.severity)
  }

  var body: some View {
    GlassSurfaceCard(padding: 13, cornerRadius: 14, tint: severityTint) {
      VStack(alignment: .leading, spacing: 8) {
        HStack(alignment: .top, spacing: 8) {
          VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 6) {
              Text(entry.fileName)
                .font(.system(size: 13.5, weight: .semibold))
                .foregroundStyle(Theme.ink)
                .lineLimit(1)
                .truncationMode(.tail)
                .help(entry.fileName)

              StatusBadge(entry.severity.displayName, tint: severityTint)
              StatusBadge(L10n.tr("malware.quarantine.nonExecBadge"), tint: Theme.safeEmerald)
              if let aiVerdict {
                ProtectionAIVerdictBadge(
                  verdict: aiVerdict,
                  compact: true,
                  isRefreshing: isAIReviewing,
                  onRefresh: onAIAnalyze
                )
              }
            }

            Text(entry.originalPath)
              .font(.system(size: 11.5, design: .monospaced))
              .foregroundStyle(Theme.detail)
              .lineLimit(1)
              .truncationMode(.middle)
              .help(entry.originalPath)
          }

          Spacer(minLength: 6)

          Text(ProtectionFormatting.formatBytes(entry.fileSizeBytes))
            .font(.system(size: 11.5, weight: .medium))
            .monospacedDigit()
            .foregroundStyle(Theme.detail)
        }

        Text("\(entry.family) · \(entry.ruleID) — \(entry.reason)")
          .font(.system(size: 12))
          .foregroundStyle(Theme.ink.opacity(0.86))
          .lineLimit(2)
          .help(entry.reason)

        HStack(spacing: 8) {
          Text(
            "SHA-256: \(String(entry.sha256Hex.prefix(16)))… · \(ProtectionFormatting.formatTimestamp(entry.quarantinedAtEpochSecs))"
          )
          .font(.system(size: 10.5, design: .monospaced))
          .foregroundStyle(Theme.detail)
          .lineLimit(1)
          .help(entry.sha256Hex)

          Spacer(minLength: 6)

          if let onAIAnalyze {
            AIReviewActionButton(
              L10n.tr("ai.w2c.action.reviewShort"),
              loadingTitle: AIReviewLabels.reviewingButton,
              tooltip: AIReviewLabels.privacyMetadataOnlyNotice,
              isLoading: isAIReviewing,
              isCompact: true,
              isDisabled: isLocked,
              action: onAIAnalyze
            )
          }

          Button(L10n.tr("malware.quarantine.action.restore"), action: onRestore)
            .buttonStyle(MacButtonStyle(.secondary))
            .disabled(isLocked)
            .fixedSize()

          GlassBubbleButton(
            L10n.tr("malware.quarantine.action.restoreWhitelist"),
            systemImage: "checkmark.seal",
            tint: Theme.storeIndigo,
            isDisabled: isLocked,
            action: onRestoreWhitelist
          )
          .fixedSize()

          GlassBubbleButton(
            L10n.tr("malware.quarantine.action.destroy"),
            systemImage: "flame.fill",
            tint: Theme.dangerCoral,
            isProminent: true,
            isDisabled: isLocked,
            action: onDestroy
          )
          .fixedSize()
        }
      }
    }
  }
}

/// 永久销毁隔离区文件前强制要求用户输入口令的不可逆高危二次确认弹窗。
public struct QuarantineDestroyConfirmSheet: View {
  private let entry: QuarantineEntry
  private let isExecuting: Bool
  private let errorMessage: String?
  private let onConfirm: (String) async -> Bool
  private let onCancel: () -> Void
  @State private var typedPhrase: String

  /// 初始化隔离区永久销毁确认弹窗视图。
  public init(
    entry: QuarantineEntry,
    isExecuting: Bool = false,
    errorMessage: String? = nil,
    initialPhrase: String = "",
    onConfirm: @escaping (String) async -> Bool,
    onCancel: @escaping () -> Void
  ) {
    self.entry = entry
    self.isExecuting = isExecuting
    self.errorMessage = errorMessage
    self.onConfirm = onConfirm
    self.onCancel = onCancel
    _typedPhrase = State(initialValue: initialPhrase)
  }

  private var isPhraseValid: Bool {
    MalwareStore.isValidDestroyPhrase(typedPhrase)
  }

  public var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      HStack(spacing: 10) {
        Image(systemName: "flame.fill")
          .font(.system(size: 20, weight: .semibold))
          .foregroundStyle(Theme.dangerCoral)
        Text(L10n.tr("malware.destroyConfirm.title"))
          .font(.system(size: 16, weight: .semibold))
          .foregroundStyle(Theme.ink)
      }

      Text(L10n.tr("malware.destroyConfirm.subtitle"))
        .font(.system(size: 12.5))
        .foregroundStyle(Theme.detail)
        .fixedSize(horizontal: false, vertical: true)

      GlassSurfaceCard(padding: 12, cornerRadius: 12, tint: Theme.dangerCoral) {
        VStack(alignment: .leading, spacing: 4) {
          Text(L10n.tr("malware.destroyConfirm.fileLabel", entry.fileName))
            .font(.system(size: 12.5, weight: .semibold))
            .foregroundStyle(Theme.ink)
          Text(L10n.tr("malware.destroyConfirm.pathLabel", entry.originalPath))
            .font(.system(size: 11.5, design: .monospaced))
            .foregroundStyle(Theme.detail)
            .lineLimit(1)
            .truncationMode(.middle)
            .help(entry.originalPath)
        }
      }

      VStack(alignment: .leading, spacing: 6) {
        Text(L10n.tr("malware.destroyConfirm.phrasePrompt"))
          .font(.system(size: 12, weight: .medium))
          .foregroundStyle(Theme.ink)
        TextField(
          L10n.tr("malware.destroyConfirm.phrasePlaceholder"),
          text: $typedPhrase
        )
        .textFieldStyle(.roundedBorder)
      }

      if let errorMessage {
        Text(errorMessage)
          .font(.system(size: 11.5))
          .foregroundStyle(Theme.dangerCoral)
      }

      HStack {
        Spacer()
        Button(L10n.tr("common.cancel"), action: onCancel)
          .buttonStyle(MacButtonStyle(.secondary))

        GlassBubbleButton(
          L10n.tr("malware.destroyConfirm.execute"),
          systemImage: "flame.fill",
          tint: Theme.dangerCoral,
          isProminent: true,
          isDisabled: isExecuting || !isPhraseValid
        ) {
          let phrase = typedPhrase
          Task { _ = await onConfirm(phrase) }
        }
        .fixedSize()
      }
    }
    .padding(20)
    .frame(width: 480)
  }
}
