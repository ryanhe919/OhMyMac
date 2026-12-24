// 软件清单表格列表、图标视图与更新状态胶囊组件。

import AppKit
import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

extension SoftwareItem {
  var sourceTitle: String {
    source.displayName
  }

  var sizeTitle: String {
    guard let diskBytes else { return L10n.tr("common.unknown") }
    return ByteCountFormatter.string(fromByteCount: Int64(clamping: diskBytes), countStyle: .file)
  }

  var relativeLastUsedTitle: String {
    guard let date = lastUsedDate else { return L10n.tr("common.unknown") }
    let formatter = RelativeDateTimeFormatter()
    formatter.locale = LocalizationStore.shared.effectiveLocale
    formatter.unitsStyle = .short
    return formatter.localizedString(for: date, relativeTo: Date())
  }

  /// 复制当前软件的安装路径到系统剪贴板。
  @MainActor func copyPath() {
    NSPasteboard.general.clearContents()
    NSPasteboard.general.setString(installPath, forType: .string)
  }
}

/// 展示软件图标或命令行工具标识的通用图标视图。
struct SoftwareIcon: View {
  let item: SoftwareItem
  let size: CGFloat

  var body: some View {
    Group {
      if item.source == .homebrewFormula
        || (item.source == .homebrewCask && !item.installPath.hasSuffix(".app"))
      {
        let formula = item.source == .homebrewFormula
        Image(systemName: formula ? "terminal" : "shippingbox")
          .font(.system(size: size * 0.39, weight: .medium))
          .foregroundStyle(.white)
          .frame(width: size * 0.81, height: size * 0.81)
          .background(
            LinearGradient(
              colors: formula ? [.gray, .black] : [.indigo, .blue],
              startPoint: .topLeading, endPoint: .bottomTrailing),
            in: RoundedRectangle(cornerRadius: size * 0.2, style: .continuous)
          )
      } else {
        Image(nsImage: AppIconCache.shared.icon(forPath: item.installPath))
          .resizable().interpolation(.high).scaledToFit()
      }
    }
    .frame(width: size, height: size)
    .accessibilityHidden(true)
  }
}

/// 支持列排序、键盘导航与批量勾选的软件列表视图。
struct SoftwareList: View {
  @Bindable var store: SoftwareStore
  let items: [SoftwareItem]
  let focused: FocusState<Bool>.Binding
  @Environment(\.macLayout) private var layout
  @Environment(\.controlActiveState) private var activeState

  var body: some View {
    GeometryReader { proxy in
      let focusID =
        store.focusedItemID.flatMap { id in items.contains(where: { $0.id == id }) ? id : nil }
        ?? items.first?.id
      let inset: CGFloat = layout.narrow ? 10 : 14
      let showStatusColumn = proxy.size.width >= 500
      let inner = proxy.size.width - 2 * inset
      let sourceWidth = max(84, min(110, inner * 0.17))
      let statusWidth = showStatusColumn ? max(112, min(142, inner * 0.22)) : 0
      let sizeWidth = max(78, min(96, inner * 0.14))

      VStack(spacing: 0) {
        HStack(spacing: 6) {
          if store.isBatchSelectionMode {
            Spacer().frame(width: 24)
          }
          sortButton(L10n.tr("software.list.colApp"), order: .nameAscending)
            .frame(maxWidth: .infinity, alignment: .leading)
          sortButton(L10n.tr("software.list.colSource"), order: .sourceThenName)
            .frame(width: sourceWidth, alignment: .leading)
          if showStatusColumn {
            sortButton(L10n.tr("software.list.colStatus"), order: .updateFirst)
              .frame(width: statusWidth, alignment: .leading)
          }
          sortButton(L10n.tr("software.list.colSize"), order: .sizeDescending)
            .frame(width: sizeWidth, alignment: .trailing)
        }
        .padding(.horizontal, inset)
        .frame(height: 32)
        .overlay(alignment: .bottom) { MacRule() }
        .padding(.bottom, 4)

        ScrollViewReader { reader in
          OhMyMacScrollView(trailingInset: 0) {
            LazyVStack(spacing: 0) {
              ForEach(items) { item in
                SoftwareRow(
                  item: item,
                  selected: item.id == store.selectedItemID,
                  isRunning: store.isRunning(item),
                  updateStatus: store.updateStatus(for: item),
                  totalBytes: store.totalBytes(for: item),
                  cacheBytes: store.cacheBytesForApp(item.id),
                  batchMode: store.isBatchSelectionMode,
                  batchChecked: store.batchSelectedAppIDs.contains(item.id),
                  showStatusColumn: showStatusColumn,
                  sourceWidth: sourceWidth,
                  statusWidth: statusWidth,
                  sizeWidth: sizeWidth,
                  inset: inset,
                  onToggleBatch: {
                    guard !item.isProtected else { return }
                    if store.batchSelectedAppIDs.contains(item.id) {
                      store.batchSelectedAppIDs.remove(item.id)
                    } else {
                      store.batchSelectedAppIDs.insert(item.id)
                    }
                  },
                  onInspectFiles: { preset in
                    store.openDeepFileCleaner(for: item, preset: preset)
                  },
                  onResetApp: {
                    Task { await store.requestResetApp(item) }
                  },
                  select: {
                    store.selectedItemID = store.selectedItemID == item.id ? nil : item.id
                    if !layout.floatingInspector { focused.wrappedValue = true }
                  }
                )
                .frame(height: layout.row)
                .overlay {
                  if activeState != .inactive && focused.wrappedValue && item.id == focusID
                    && !(layout.floatingInspector && store.selectedItemID != nil)
                  {
                    RoundedRectangle(cornerRadius: 11, style: .continuous)
                      .strokeBorder(Theme.accentBlue, lineWidth: 2)
                      .allowsHitTesting(false)
                  }
                }
                .id(item.id)
              }
            }
          }
          .focusable()
          .focusEffectDisabled()
          .focused(focused)
          .accessibilityLabel(L10n.tr("software.list.accessibility"))
          .onKeyPress(.upArrow) { move(-1, using: reader) }
          .onKeyPress(.downArrow) { move(1, using: reader) }
          .onChange(of: store.sortOrder) { scrollToFirst(using: reader) }
          .onChange(of: store.selectedFilter) { scrollToFirst(using: reader) }
          .onChange(of: store.searchText) { scrollToFirst(using: reader) }
        }
        footer
      }
    }
  }

  /// 按方向键偏移移动当前选中软件并滚动至可见区域。
  private func move(_ delta: Int, using reader: ScrollViewProxy) -> KeyPress.Result {
    guard let id = store.moveSelection(by: delta) else { return .ignored }
    reader.scrollTo(id)
    return .handled
  }

  /// 将列表滚动回首条软件记录位置。
  private func scrollToFirst(using reader: ScrollViewProxy) {
    if let id = items.first?.id { reader.scrollTo(id, anchor: .top) }
  }

  /// 渲染表头排序切换按钮。
  private func sortButton(_ title: String, order: SoftwareSortOrder) -> some View {
    Button {
      store.sortOrder = order
    } label: {
      HStack(spacing: 4) {
        Text(title)
        if store.sortOrder == order {
          Image(systemName: order == .sizeDescending ? "chevron.down" : "chevron.up")
            .font(.system(size: 9, weight: .medium))
        }
      }
      .font(.system(size: 12))
      .foregroundStyle(Theme.detail)
      .frame(minHeight: 28)
      .contentShape(Rectangle())
    }
    .buttonStyle(.plain)
    .help(order.displayName)
    .accessibilityAddTraits(store.sortOrder == order ? .isSelected : [])
  }

  private var footer: some View {
    let totalDisk = ByteCountFormatter.string(
      fromByteCount: Int64(clamping: store.totalInventoryBytes),
      countStyle: .file
    )
    let cleanable = ByteCountFormatter.string(
      fromByteCount: Int64(clamping: store.totalCleanableCacheBytes),
      countStyle: .file
    )
    return HStack(spacing: 8) {
      if items.count == store.visibleUniverse.count {
        Text(
          L10n.tr("software.list.footerTotal", items.count, totalDisk)
            + (store.totalCleanableCacheBytes > 0
              ? L10n.tr("software.list.footerCleanable", cleanable) : "")
        )
      } else {
        Text(L10n.tr("software.list.footerFiltered", items.count, store.visibleUniverse.count))
      }
      Spacer(minLength: 0)
      if store.isScanning, let progress = store.progress {
        Text(progress.message).lineLimit(1).truncationMode(.middle).help(progress.message)
        ProgressView(value: progress.fractionCompleted)
          .progressViewStyle(.linear).frame(width: 58)
          .accessibilityLabel(L10n.tr("software.list.scanProgress"))
      } else {
        Text(
          store.sortOrder == .sizeDescending
            ? L10n.tr("software.sort.sizeDescFooter") : store.sortOrder.displayName
        )
      }
    }
    .font(.system(size: 12).monospacedDigit())
    .foregroundStyle(Theme.detail)
    .padding(.horizontal, 6)
    .frame(height: 33, alignment: .bottom)
    .overlay(alignment: .top) { MacRule() }
    .padding(.top, 6)
  }
}

/// 展示单个软件摘要信息与快捷右键菜单的列表行视图。
private struct SoftwareRow: View {
  let item: SoftwareItem
  let selected: Bool
  let isRunning: Bool
  let updateStatus: SoftwareUpdateStatus
  let totalBytes: UInt64?
  let cacheBytes: UInt64?
  let batchMode: Bool
  let batchChecked: Bool
  let showStatusColumn: Bool
  let sourceWidth: CGFloat
  let statusWidth: CGFloat
  let sizeWidth: CGFloat
  let inset: CGFloat
  let onToggleBatch: () -> Void
  let onInspectFiles: (CleanerInitialPreset) -> Void
  let onResetApp: () -> Void
  let select: () -> Void

  @State private var hovered = false

  private var subtitleText: String {
    let ver = item.version ?? L10n.tr("software.row.versionUnknown")
    if let cache = cacheBytes, cache >= 1_000_000 {
      let formatted = ByteCountFormatter.string(
        fromByteCount: Int64(clamping: cache), countStyle: .file)
      return L10n.tr("software.row.cacheSuffix", ver, formatted)
    }
    if item.source == .homebrewFormula {
      let role =
        item.isTransitiveFormulaDependency
        ? L10n.tr("software.row.formulaDep") : L10n.tr("software.row.formulaCli")
      return "\(ver) · \(role)"
    }
    return ver
  }

  private var sizeLabel: String {
    guard let bytes = totalBytes else { return L10n.tr("common.unknown") }
    return ByteCountFormatter.string(fromByteCount: Int64(clamping: bytes), countStyle: .file)
  }

  private var rowRiskBadge: (text: String, symbol: String, tint: Color)? {
    if item.codeSignStatus == .brokenSignature {
      return (
        L10n.tr("software.row.badge.brokenSignature"),
        "exclamationmark.shield.fill",
        Theme.dangerCoral
      )
    }
    if item.codeSignStatus == .unsigned {
      return (L10n.tr("software.row.badge.unsigned"), "shield.slash", Theme.brewAmber)
    }
    if item.isLegacy32Bit {
      return (L10n.tr("software.row.badge.legacy32Bit"), "cpu", Theme.dangerCoral)
    }
    return nil
  }

  var body: some View {
    Button(action: batchMode ? onToggleBatch : select) {
      HStack(spacing: 6) {
        if batchMode {
          Image(systemName: batchChecked ? "checkmark.square.fill" : "square")
            .font(.system(size: 15))
            .foregroundStyle(
              item.isProtected
                ? Theme.detail.opacity(0.35) : (batchChecked ? Theme.primaryButton : Theme.detail)
            )
            .frame(width: 22)
        }

        HStack(spacing: 10) {
          ZStack(alignment: .bottomTrailing) {
            SoftwareIcon(item: item, size: 42).padding(.leading, -4)
            if isRunning {
              Circle()
                .fill(Theme.safeEmerald)
                .frame(width: 9, height: 9)
                .overlay(Circle().stroke(Theme.panel, lineWidth: 1.5))
                .help(L10n.tr("software.row.runningTooltip"))
            }
          }

          VStack(alignment: .leading, spacing: 2.5) {
            HStack(spacing: 6) {
              TruncatedTooltipText(
                item.name, font: .system(size: 13.5, weight: .medium), color: Theme.ink)
              if let risk = rowRiskBadge {
                HStack(spacing: 3) {
                  Image(systemName: risk.symbol)
                    .font(.system(size: 8.5, weight: .semibold))
                  Text(risk.text)
                    .font(.system(size: 10, weight: .semibold))
                }
                .foregroundStyle(risk.tint)
                .padding(.horizontal, 6)
                .padding(.vertical, 1.5)
                .background(risk.tint.opacity(0.13), in: Capsule())
                .fixedSize()
              }
            }
            TruncatedTooltipText(subtitleText, font: .system(size: 11.5), color: Theme.detail)
          }
          .frame(maxWidth: .infinity, alignment: .leading)
        }

        HStack(spacing: 5) {
          Text(item.sourceTitle)
          if item.isProtected {
            Image(systemName: "lock")
              .font(.system(size: 10.5, weight: .medium))
              .accessibilityLabel(L10n.tr("software.row.protectedLabel"))
          }
        }
        .font(.system(size: 12.5))
        .foregroundStyle(Theme.detail)
        .frame(width: sourceWidth, alignment: .leading)

        if showStatusColumn {
          UpdateStatusPill(status: updateStatus)
            .frame(width: statusWidth, alignment: .leading)
        }

        Text(sizeLabel)
          .font(.system(size: 12.5, weight: .medium))
          .monospacedDigit()
          .frame(width: sizeWidth, alignment: .trailing)
      }
      .lineLimit(1)
      .padding(.horizontal, inset)
      .frame(maxWidth: .infinity, maxHeight: .infinity)
      .background(
        selected ? Theme.selection : (hovered ? Theme.field : .clear),
        in: RoundedRectangle(cornerRadius: 11, style: .continuous)
      )
      .contentShape(Rectangle())
    }
    .buttonStyle(.plain)
    .accessibilityAddTraits(selected ? .isSelected : [])
    .accessibilityHint(L10n.tr("software.row.showDetailsHint"))
    .help(item.installPath)
    .overlay(alignment: .bottom) {
      if !selected && !hovered { MacRule().padding(.leading, inset + 48).padding(.trailing, inset) }
    }
    .onHover { hovered = $0 }
    .contextMenu {
      Button(L10n.tr("software.row.context.files"), systemImage: "folder.badge.minus") {
        onInspectFiles(.cachesOnly)
      }
      if !item.isProtected && item.source != .system {
        if item.source != .homebrewFormula {
          Button(L10n.tr("software.row.context.reset"), systemImage: "arrow.counterclockwise") {
            onResetApp()
          }
        }
        Button(L10n.tr("software.row.context.uninstall"), systemImage: "trash", role: .destructive)
        {
          onInspectFiles(.fullUninstall)
        }
      }
      Divider()
      Button(L10n.tr("common.showInFinder"), systemImage: "folder") {
        MacOSHostServices.revealInFinder(path: item.installPath)
      }
      Button(L10n.tr("software.row.context.copyPath"), systemImage: "doc.on.doc") {
        item.copyPath()
      }
    }
  }
}

/// 展示软件更新、固定、忽略或受系统管理状态的胶囊标签视图。
struct UpdateStatusPill: View {
  let status: SoftwareUpdateStatus

  var body: some View {
    switch status {
    case .updateAvailable(let latest, _, _, _, _, _):
      HStack(spacing: 3) {
        Text(L10n.tr("software.pill.update", latest))
          .lineLimit(1)
          .truncationMode(.tail)
      }
      .font(.system(size: 11, weight: .semibold).monospacedDigit())
      .foregroundStyle(Color.white)
      .padding(.horizontal, 8)
      .frame(height: 22)
      .background(Theme.primaryButton, in: Capsule())
      .help(L10n.tr("software.pill.updateTooltip", latest))

    case .upToDate(_, _, let note, let adoptable):
      HStack(spacing: 3) {
        Image(systemName: "checkmark")
          .font(.system(size: 9.5, weight: .bold))
        Text(
          adoptable != nil ? L10n.tr("software.pill.adoptable") : L10n.tr("software.pill.upToDate")
        )
      }
      .font(.system(size: 11, weight: .medium))
      .foregroundStyle(Theme.safeEmerald)
      .padding(.horizontal, 8)
      .frame(height: 22)
      .background(Theme.safeEmerald.opacity(0.12), in: Capsule())
      .help(
        note
          ?? (adoptable.map { L10n.tr("software.pill.adoptableTooltip", $0) }
            ?? L10n.tr("software.pill.upToDate"))
      )

    case .pinned(let latest, _, let token, _):
      HStack(spacing: 3) {
        Image(systemName: "pin.fill")
          .font(.system(size: 9))
        Text(L10n.tr("software.pill.pinned"))
      }
      .font(.system(size: 11, weight: .medium))
      .foregroundStyle(Theme.brewAmber)
      .padding(.horizontal, 8)
      .frame(height: 22)
      .background(Theme.brewAmber.opacity(0.13), in: Capsule())
      .help(
        latest.map { L10n.tr("software.pill.pinnedWithLatest", token, $0) }
          ?? L10n.tr("software.pill.pinnedSimple", token)
      )

    case .ignored(_, _, let rule):
      HStack(spacing: 3) {
        Image(systemName: "bell.slash")
          .font(.system(size: 9))
        Text(L10n.tr("software.pill.ignored"))
      }
      .font(.system(size: 11, weight: .medium))
      .foregroundStyle(Theme.detail)
      .padding(.horizontal, 8)
      .frame(height: 22)
      .background(Theme.field, in: Capsule())
      .help(rule.displaySummary)

    case .systemManaged:
      Text(L10n.tr("software.pill.system"))
        .font(.system(size: 11, weight: .medium))
        .foregroundStyle(Theme.detail)
        .padding(.horizontal, 8)
        .frame(height: 22)
        .background(Theme.field, in: Capsule())

    case .checking:
      HStack(spacing: 4) {
        ProgressView().controlSize(.mini)
        Text(L10n.tr("software.pill.checking"))
          .font(.system(size: 11))
          .foregroundStyle(Theme.detail)
      }

    case .unsupported(let reason):
      Text(L10n.tr("software.pill.unsupported"))
        .font(.system(size: 11))
        .foregroundStyle(Theme.detail.opacity(0.8))
        .help(reason)

    case .unchecked:
      Text("—")
        .font(.system(size: 11))
        .foregroundStyle(Theme.detail.opacity(0.6))
    }
  }
}
