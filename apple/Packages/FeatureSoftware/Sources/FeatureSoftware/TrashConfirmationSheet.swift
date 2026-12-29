// 移入废纸篓确认弹窗视图，提供按风险分类核对与运行中应用提示。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 文件移入废纸篓前的分类核对与安全确认弹窗视图。
public struct TrashConfirmationSheet: View {
  let request: TrashConfirmationRequest
  let isExecuting: Bool
  let onConfirm: ([AssociatedArtifact], [SoftwareItem]) -> Void
  let onCancel: () -> Void

  @State private var selectedIDs: Set<String>
  @State private var quitRunningBeforeClean: Bool
  @Environment(\.aiReviewCoordinator) private var aiCoordinator

  /// 创建移入废纸篓确认弹窗视图实例。
  public init(
    request: TrashConfirmationRequest,
    isExecuting: Bool,
    onConfirm: @escaping ([AssociatedArtifact], [SoftwareItem]) -> Void,
    onCancel: @escaping () -> Void
  ) {
    self.request = request
    self.isExecuting = isExecuting
    self.onConfirm = onConfirm
    self.onCancel = onCancel
    _selectedIDs = State(
      initialValue: Set(request.artifacts.filter(\.isSelectableForRemoval).map(\.id)))
    _quitRunningBeforeClean = State(
      initialValue: request.isDestructiveAction
        || request.artifacts.contains { !$0.category.isSafeCache })
  }

  private var exactItems: [AssociatedArtifact] {
    request.artifacts.filter { $0.confidence == .exact && $0.isSelectableForRemoval }
  }

  private var binaryItems: [AssociatedArtifact] {
    exactItems.filter { $0.category == .appBinary }
  }

  private var userDataItems: [AssociatedArtifact] {
    exactItems.filter {
      [.userData, .preferences, .container, .groupContainer].contains($0.category)
    }
  }

  private var backgroundItems: [AssociatedArtifact] {
    exactItems.filter { [.launchAgent, .privilegedHelper].contains($0.category) }
  }

  private var cacheItems: [AssociatedArtifact] {
    exactItems.filter { $0.category.isSafeCache }
  }

  private var heuristicItems: [AssociatedArtifact] {
    request.artifacts.filter { $0.confidence == .heuristic && $0.isSelectableForRemoval }
  }

  private var skippedProtectedCount: Int {
    request.artifacts.filter { !$0.isSelectableForRemoval }.count
  }

  private var chosenArtifacts: [AssociatedArtifact] {
    request.artifacts.filter { selectedIDs.contains($0.id) && $0.isSelectableForRemoval }
  }

  private var chosenBytes: UInt64 {
    chosenArtifacts.reduce(0) { $0 &+ ($1.sizeBytes ?? 0) }
  }

  private var activeRunningAppsForSelection: [SoftwareItem] {
    guard !request.runningApps.isEmpty, !chosenArtifacts.isEmpty else { return [] }
    if request.runningApps.count == 1 {
      return request.runningApps
    }
    return request.runningApps.filter { app in
      chosenArtifacts.contains { art in
        art.path == app.installPath
          || (app.bundleID.map { art.path.localizedCaseInsensitiveContains($0) } ?? false)
          || art.path.localizedCaseInsensitiveContains(app.name)
      }
    }
  }

  private var hasDestructiveSelection: Bool {
    request.isDestructiveAction
      || chosenArtifacts.contains { $0.category == .appBinary || !$0.category.isSafeCache }
  }

  private var confirmButtonTitle: String {
    if isExecuting { return L10n.tr("trash.confirm.executing") }
    if request.isDestructiveUninstall
      || chosenArtifacts.contains(where: { $0.category == .appBinary })
    {
      return L10n.tr("trash.confirm.uninstall")
    }
    if request.isAppReset {
      return L10n.tr("trash.confirm.reset")
    }
    return L10n.tr("trash.confirm.move")
  }

  public var body: some View {
    VStack(alignment: .leading, spacing: 0) {
      HStack(spacing: 14) {
        if let app = request.relatedApps.first {
          SoftwareIcon(item: app, size: 48)
        } else {
          Image(systemName: hasDestructiveSelection ? "trash.circle.fill" : "sparkles")
            .font(.system(size: 32))
            .foregroundStyle(hasDestructiveSelection ? Theme.dangerCoral : Theme.accentBlue)
            .frame(width: 48, height: 48)
        }
        VStack(alignment: .leading, spacing: 4) {
          Text(request.title)
            .font(.system(size: 18, weight: .semibold))
          Text(request.subtitle)
            .font(.system(size: 12.5))
            .foregroundStyle(Theme.detail)
            .fixedSize(horizontal: false, vertical: true)
        }
        Spacer()
      }
      .padding(.bottom, 14)

      if request.isAppReset {
        HStack(alignment: .top, spacing: 9) {
          Image(systemName: "arrow.counterclockwise.circle.fill")
            .font(.system(size: 15))
            .foregroundStyle(Theme.brewAmber)
            .padding(.top, 1)
          VStack(alignment: .leading, spacing: 3) {
            Text(L10n.tr("trash.resetBannerTitle"))
              .font(.system(size: 12.5, weight: .semibold))
              .foregroundStyle(Theme.ink)
            Text(L10n.tr("trash.resetWarning"))
              .font(.system(size: 12))
              .foregroundStyle(Theme.detail)
              .fixedSize(horizontal: false, vertical: true)
          }
        }
        .padding(11)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
          Theme.brewAmber.opacity(0.11),
          in: RoundedRectangle(cornerRadius: 12, style: .continuous)
        )
        .overlay(
          RoundedRectangle(cornerRadius: 12, style: .continuous).strokeBorder(
            Theme.brewAmber.opacity(0.28), lineWidth: 0.8)
        )
        .padding(.bottom, 12)
      }

      let runningNow = activeRunningAppsForSelection
      if !runningNow.isEmpty {
        VStack(alignment: .leading, spacing: 8) {
          HStack(spacing: 8) {
            Image(systemName: "exclamationmark.triangle.fill")
              .foregroundStyle(Theme.brewAmber)
            Text(
              L10n.tr(
                "trash.runningHeader",
                runningNow.count,
                runningNow.map(\.name).joined(separator: ", ")
              )
            )
            .font(.system(size: 12.5, weight: .semibold))
          }
          Toggle(L10n.tr("trash.quitBeforeClean"), isOn: $quitRunningBeforeClean)
            .toggleStyle(.checkbox)
            .font(.system(size: 12))
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
          Theme.brewAmber.opacity(0.11), in: RoundedRectangle(cornerRadius: 14, style: .continuous)
        )
        .padding(.bottom, 14)
      }

      OhMyMacScrollView(trailingInset: 0) {
        VStack(alignment: .leading, spacing: 14) {
          let cautionVerdicts = chosenArtifacts.compactMap { artifact -> AIReviewVerdict? in
            guard
              let verdict = SoftwareAIReviewSupport.resolveTrashVerdict(
                for: artifact.id,
                request: request,
                coordinator: aiCoordinator
              ),
              verdict.verdict == .recommendKeep || verdict.verdict == .suspicious
            else {
              return nil
            }
            return verdict
          }
          if !cautionVerdicts.isEmpty {
            SoftwareTrashAIWarningStrip(
              cautionCount: cautionVerdicts.count,
              hasSuspicious: cautionVerdicts.contains { $0.verdict == .suspicious }
            )
          }
          artifactSection(
            L10n.tr("trash.section.binary"),
            badge: L10n.tr("trash.section.binaryBadge"),
            tint: Theme.dangerCoral,
            items: binaryItems
          )
          artifactSection(
            L10n.tr("trash.section.userData"),
            badge: L10n.tr("trash.section.userDataBadge"),
            tint: Theme.brewAmber,
            items: userDataItems
          )
          artifactSection(
            L10n.tr("trash.section.background"), badge: nil, tint: Theme.detail,
            items: backgroundItems)
          artifactSection(
            L10n.tr("trash.section.cache"),
            badge: L10n.tr("trash.section.cacheBadge"),
            tint: Theme.safeEmerald,
            items: cacheItems
          )
          artifactSection(
            L10n.tr("trash.section.heuristic"),
            badge: L10n.tr("trash.section.heuristicBadge"),
            tint: Theme.brewAmber,
            items: heuristicItems
          )
        }
      }
      .frame(maxHeight: 290)

      if skippedProtectedCount > 0 {
        Label(L10n.tr("trash.skippedProtected", skippedProtectedCount), systemImage: "lock")
          .font(.system(size: 11.5))
          .foregroundStyle(Theme.detail)
          .padding(.top, 10)
      }

      MacRule()
        .padding(.top, 12)

      HStack(spacing: 10) {
        VStack(alignment: .leading, spacing: 3) {
          let bytesText = ByteCountFormatter.string(
            fromByteCount: Int64(clamping: chosenBytes), countStyle: .file)
          Text(L10n.tr("trash.footer.selected", chosenArtifacts.count, bytesText))
            .font(.system(size: 13, weight: .semibold).monospacedDigit())
          Text(L10n.tr("trash.footer.reversible"))
            .font(.system(size: 11.5))
            .foregroundStyle(Theme.detail)
        }
        Spacer()
        Button(L10n.tr("common.cancel"), action: onCancel)
          .buttonStyle(MacButtonStyle(.secondary))
          .keyboardShortcut(.cancelAction)
          .disabled(isExecuting)

        Button {
          onConfirm(chosenArtifacts, quitRunningBeforeClean ? activeRunningAppsForSelection : [])
        } label: {
          HStack(spacing: 6) {
            if isExecuting { ProgressView().controlSize(.small) }
            Text(confirmButtonTitle)
          }
        }
        .buttonStyle(MacButtonStyle(hasDestructiveSelection ? .destructive : .primary))
        .disabled(chosenArtifacts.isEmpty || isExecuting)
      }
      .padding(.top, 14)
    }
    .padding(.horizontal, 24)
    .padding(.top, 22)
    .padding(.bottom, 18)
    .frame(width: 610)
    .macSheetSurface()
    .interactiveDismissDisabled(isExecuting)
    .overlay(alignment: .topTrailing) {
      MacIconButton(L10n.tr("common.close"), symbol: "xmark", style: .close, action: onCancel)
        .padding(14)
        .disabled(isExecuting)
    }
  }

  /// 渲染指定类别的待移除文件分组列表。
  @ViewBuilder
  private func artifactSection(
    _ title: String, badge: String?, tint: Color, items: [AssociatedArtifact]
  ) -> some View {
    if !items.isEmpty {
      VStack(alignment: .leading, spacing: 6) {
        HStack(spacing: 6) {
          MacSectionTitle("\(title) (\(items.count))")
          if let badge {
            Text(badge)
              .font(.system(size: 10.5, weight: .semibold))
              .foregroundStyle(tint)
              .padding(.horizontal, 6.5)
              .padding(.vertical, 1.5)
              .background(tint.opacity(0.12), in: Capsule())
          }
        }
        MacGroup(cornerRadius: 14, horizontalPadding: 12) {
          ForEach(Array(items.enumerated()), id: \.element.id) { idx, item in
            if idx > 0 { MacRule() }
            row(item)
          }
        }
      }
    }
  }

  /// 渲染单个待移入废纸篓文件项的勾选与定位行。
  private func row(_ item: AssociatedArtifact) -> some View {
    let checked = selectedIDs.contains(item.id)
    return HStack(spacing: 10) {
      Button {
        if checked { selectedIDs.remove(item.id) } else { selectedIDs.insert(item.id) }
      } label: {
        Image(systemName: checked ? "checkmark.square.fill" : "square")
          .font(.system(size: 15))
          .foregroundStyle(checked ? Theme.primaryButton : Theme.detail)
      }
      .buttonStyle(.plain)
      .accessibilityLabel(L10n.tr("cleaner.row.selectLabel", item.displayName))
      .accessibilityValue(checked ? L10n.tr("common.selected") : L10n.tr("common.unselected"))

      VStack(alignment: .leading, spacing: 2) {
        HStack(spacing: 6) {
          Text(item.displayName)
            .font(.system(size: 12.5, weight: .medium))
            .lineLimit(1)
          if let verdict = SoftwareAIReviewSupport.resolveTrashVerdict(
            for: item.id,
            request: request,
            coordinator: aiCoordinator
          ) {
            SoftwareVerdictPopoverBadgeView(verdict: verdict, compact: true)
          }
        }
        Text(item.shortDisplayPath)
          .font(.system(size: 11, design: .monospaced))
          .foregroundStyle(Theme.detail)
          .lineLimit(1)
          .truncationMode(.middle)
          .help(item.path)
      }
      .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

      Text(
        item.sizeBytes.map {
          ByteCountFormatter.string(fromByteCount: Int64(clamping: $0), countStyle: .file)
        } ?? "—"
      )
      .font(.system(size: 12).monospacedDigit())
      .foregroundStyle(Theme.detail)

      MacIconButton(L10n.tr("common.showInFinder"), symbol: "folder", style: .quiet) {
        MacOSHostServices.revealInFinder(path: item.path)
      }
    }
    .padding(.vertical, 8)
  }
}
