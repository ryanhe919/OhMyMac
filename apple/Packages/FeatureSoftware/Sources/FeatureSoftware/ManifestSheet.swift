// 软件环境快照清单弹窗视图，提供清单导出、差异比对与恢复选择。

import AppKit
import OhMyMacCore
import OhMyMacUI
import SwiftUI
import UniformTypeIdentifiers

private typealias Theme = OhMyMacTheme

/// 软件环境快照导出与差异恢复弹窗视图。
public struct ManifestSheet: View {
  /// 快照清单弹窗的功能标签页选项。
  public enum Tab: String, CaseIterable, Identifiable {
    case export
    case restore

    public var id: String { rawValue }

    public var displayName: String {
      switch self {
      case .export: L10n.tr("manifest.tab.export")
      case .restore: L10n.tr("manifest.tab.restore")
      }
    }
  }

  @Bindable var store: SoftwareStore
  let onClose: () -> Void

  @State private var selectedTab: Tab
  @State private var selectedRestoreIDs: Set<String> = []
  @State private var localNotice: String?
  @State private var localError: String?

  /// 创建软件环境快照清单弹窗视图实例。
  public init(store: SoftwareStore, initialTab: Tab = .export, onClose: @escaping () -> Void) {
    self.store = store
    self.onClose = onClose
    _selectedTab = State(initialValue: initialTab)
    if let plan = store.importedManifestPlan {
      _selectedRestoreIDs = State(initialValue: Set(plan.installableMissing.map(\.id)))
    }
  }

  private var currentManifest: OhMyMacManifest {
    store.buildCurrentManifest()
  }

  public var body: some View {
    VStack(alignment: .leading, spacing: 0) {
      HStack(spacing: 14) {
        ZStack {
          RoundedRectangle(cornerRadius: 14, style: .continuous)
            .fill(Theme.accentBlue.opacity(0.13))
            .frame(width: 46, height: 46)
          Image(systemName: "doc.badge.gearshape.fill")
            .font(.system(size: 22))
            .foregroundStyle(Theme.accentBlue)
        }

        VStack(alignment: .leading, spacing: 3) {
          Text(L10n.tr("manifest.title"))
            .font(.system(size: 17.5, weight: .semibold))
          Text(L10n.tr("manifest.subtitle"))
            .font(.system(size: 12))
            .foregroundStyle(Theme.detail)
        }
        Spacer()
      }
      .padding(.bottom, 14)

      MacFloatingGlassBar(
        selection: $selectedTab,
        options: Tab.allCases,
        title: { $0.displayName }
      )
      .padding(.bottom, 14)

      if let localNotice {
        HStack(spacing: 8) {
          Image(systemName: "checkmark.circle.fill").foregroundStyle(Theme.safeEmerald)
          Text(localNotice).font(.system(size: 12))
          Spacer()
        }
        .padding(10)
        .background(
          Theme.safeEmerald.opacity(0.10),
          in: RoundedRectangle(cornerRadius: 10, style: .continuous)
        )
        .padding(.bottom, 10)
      }

      if let localError {
        HStack(spacing: 8) {
          Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(Theme.dangerCoral)
          Text(localError).font(.system(size: 12))
          Spacer()
        }
        .padding(10)
        .background(
          Theme.dangerCoral.opacity(0.10),
          in: RoundedRectangle(cornerRadius: 10, style: .continuous)
        )
        .padding(.bottom, 10)
      }

      if selectedTab == .export {
        exportView
      } else {
        restoreView
      }

      MacRule()
        .padding(.top, 12)

      HStack {
        if selectedTab == .restore, let plan = store.importedManifestPlan {
          let chosen = plan.installableMissing.filter { selectedRestoreIDs.contains($0.id) }
          Text(
            L10n.tr("manifest.footer.restoreSelected", chosen.count, plan.installableMissing.count)
          )
          .font(.system(size: 12, weight: .medium).monospacedDigit())
          .foregroundStyle(Theme.detail)
          Spacer()
          Button(L10n.tr("common.close"), action: onClose)
            .buttonStyle(MacButtonStyle(.secondary))
            .keyboardShortcut(.cancelAction)
          Button(L10n.tr("manifest.footer.restoreButton", chosen.count)) {
            onClose()
            store.requestManifestRestore(items: chosen)
          }
          .buttonStyle(MacButtonStyle(.primary))
          .disabled(chosen.isEmpty || store.isUpgrading)
        } else {
          Text(L10n.tr("manifest.footer.formatHint"))
            .font(.system(size: 11.5))
            .foregroundStyle(Theme.detail)
          Spacer()
          Button(L10n.tr("common.done"), action: onClose)
            .buttonStyle(MacButtonStyle(.secondary))
            .keyboardShortcut(.cancelAction)
        }
      }
      .padding(.top, 12)
    }
    .padding(.horizontal, 24)
    .padding(.top, 22)
    .padding(.bottom, 18)
    .frame(width: 650, height: 560)
    .macSheetSurface()
    .overlay(alignment: .topTrailing) {
      MacIconButton(L10n.tr("common.close"), symbol: "xmark", style: .close, action: onClose)
        .padding(14)
    }
  }

  private var exportView: some View {
    let manifest = currentManifest
    let adoptableIndependent = manifest.independentApps.filter { $0.suggestedBrewCask != nil }.count
    return VStack(alignment: .leading, spacing: 14) {
      LazyVGrid(
        columns: Array(repeating: GridItem(.flexible(), spacing: 10), count: 4), spacing: 10
      ) {
        statTile("Brew Cask", value: "\(manifest.casks.count)", symbol: "shippingbox")
        statTile(
          L10n.tr("manifest.stat.formulae"), value: "\(manifest.formulae.count)",
          symbol: "terminal")
        statTile("App Store", value: "\(manifest.masApps.count)", symbol: "bag")
        statTile(
          L10n.tr("manifest.stat.independent"), value: "\(manifest.independentApps.count)",
          symbol: "arrow.down.app")
      }

      MacGroup(cornerRadius: 14, horizontalPadding: 14) {
        summaryRow(
          L10n.tr("manifest.row.taps"),
          value: L10n.tr("manifest.row.tapsValue", manifest.taps.count))
        MacRule()
        summaryRow(
          L10n.tr("manifest.row.adoptable"),
          value: adoptableIndependent == 1
            ? L10n.tr("common.appCountSingular")
            : L10n.tr("common.appsCount", adoptableIndependent))
        MacRule()
        summaryRow(
          L10n.tr("manifest.row.rules"),
          value: L10n.tr("manifest.row.rulesValue", manifest.updateRules.count))
        MacRule()
        summaryRow(
          L10n.tr("manifest.row.host"),
          value: "macOS \(manifest.host.macOSVersion) · \(manifest.host.arch)")
      }

      HStack(spacing: 10) {
        Button {
          exportJSON(manifest)
        } label: {
          Label(L10n.tr("manifest.export.json"), systemImage: "square.and.arrow.up")
        }
        .buttonStyle(MacButtonStyle(.primary))

        Button {
          exportBrewfile(manifest)
        } label: {
          Label(L10n.tr("manifest.export.brewfile"), systemImage: "doc.text")
        }
        .buttonStyle(MacButtonStyle(.secondary))

        Spacer()
      }

      Spacer(minLength: 0)
    }
  }

  private var restoreView: some View {
    VStack(alignment: .leading, spacing: 12) {
      HStack(spacing: 10) {
        Button {
          importManifestFile()
        } label: {
          Label(
            store.importedManifestPlan == nil
              ? L10n.tr("manifest.restore.chooseFile")
              : L10n.tr("manifest.restore.rechooseFile"),
            systemImage: "folder")
        }
        .buttonStyle(MacButtonStyle(.secondary))

        if let plan = store.importedManifestPlan {
          Text(
            L10n.tr(
              "manifest.restore.fromHost",
              plan.manifest.host.macOSVersion,
              plan.manifest.host.exportedAt.formatted(date: .abbreviated, time: .shortened)
            )
          )
          .font(.system(size: 11.5))
          .foregroundStyle(Theme.detail)
        }
        Spacer()
        if let plan = store.importedManifestPlan, !plan.installableMissing.isEmpty {
          Button(
            selectedRestoreIDs.count == plan.installableMissing.count
              ? L10n.tr("common.deselectAll") : L10n.tr("manifest.restore.selectMissing")
          ) {
            if selectedRestoreIDs.count == plan.installableMissing.count {
              selectedRestoreIDs.removeAll()
            } else {
              selectedRestoreIDs = Set(plan.installableMissing.map(\.id))
            }
          }
          .buttonStyle(MacButtonStyle(.link))
          .font(.system(size: 12))
        }
      }

      if let plan = store.importedManifestPlan {
        OhMyMacScrollView(trailingInset: 0) {
          VStack(alignment: .leading, spacing: 14) {
            if !plan.installableMissing.isEmpty {
              VStack(alignment: .leading, spacing: 6) {
                MacSectionTitle(
                  L10n.tr("manifest.restore.sectionMissing", plan.installableMissing.count))
                MacGroup(cornerRadius: 14, horizontalPadding: 12) {
                  ForEach(Array(plan.installableMissing.enumerated()), id: \.element.id) {
                    idx, item in
                    if idx > 0 { MacRule() }
                    restoreRow(item, selectable: true)
                  }
                }
              }
            }

            if !plan.manualOnly.isEmpty {
              VStack(alignment: .leading, spacing: 6) {
                MacSectionTitle(L10n.tr("manifest.restore.sectionManual", plan.manualOnly.count))
                MacGroup(cornerRadius: 14, horizontalPadding: 12) {
                  ForEach(Array(plan.manualOnly.enumerated()), id: \.element.id) { idx, item in
                    if idx > 0 { MacRule() }
                    restoreRow(item, selectable: false)
                  }
                }
              }
            }

            if !plan.alreadyInstalled.isEmpty {
              VStack(alignment: .leading, spacing: 6) {
                MacSectionTitle(
                  L10n.tr("manifest.restore.sectionInstalled", plan.alreadyInstalled.count))
                MacGroup(cornerRadius: 14, horizontalPadding: 12) {
                  ForEach(Array(plan.alreadyInstalled.enumerated()), id: \.element.id) {
                    idx, item in
                    if idx > 0 { MacRule() }
                    restoreRow(item, selectable: false)
                  }
                }
              }
            }
          }
        }
      } else {
        VStack(spacing: 10) {
          Image(systemName: "arrow.down.doc")
            .font(.system(size: 28))
            .foregroundStyle(Theme.detail)
          Text(L10n.tr("manifest.restore.emptyTitle"))
            .font(.system(size: 14.5, weight: .semibold))
          Text(L10n.tr("manifest.restore.emptySubtitle"))
            .font(.system(size: 12))
            .foregroundStyle(Theme.detail)
            .multilineTextAlignment(.center)
            .frame(maxWidth: 400)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
      }
    }
  }

  /// 渲染恢复计划中的单个软件条目及勾选控件。
  private func restoreRow(_ item: ManifestRestoreItem, selectable: Bool) -> some View {
    let checked = selectedRestoreIDs.contains(item.id)
    return HStack(spacing: 10) {
      if selectable {
        Button {
          if checked {
            selectedRestoreIDs.remove(item.id)
          } else {
            selectedRestoreIDs.insert(item.id)
          }
        } label: {
          Image(systemName: checked ? "checkmark.square.fill" : "square")
            .font(.system(size: 15))
            .foregroundStyle(checked ? Theme.primaryButton : Theme.detail)
        }
        .buttonStyle(.plain)
        .accessibilityLabel(L10n.tr("manifest.restore.selectLabel", item.name))
        .accessibilityValue(checked ? L10n.tr("common.selected") : L10n.tr("common.unselected"))
      } else {
        Image(
          systemName: item.status == .alreadyInstalled
            ? "checkmark.circle.fill" : "arrow.up.right.square"
        )
        .font(.system(size: 13))
        .foregroundStyle(item.status == .alreadyInstalled ? Theme.safeEmerald : Theme.brewAmber)
      }

      VStack(alignment: .leading, spacing: 2) {
        Text(item.name)
          .font(.system(size: 12.5, weight: .semibold))
          .lineLimit(1)
        Text(item.detail)
          .font(.system(size: 11, design: selectable ? .monospaced : .default))
          .foregroundStyle(Theme.detail)
          .lineLimit(1)
          .truncationMode(.middle)
          .help(item.detail)
      }
      .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

      if case .manualLink(let url) = item.action, let url {
        Button(L10n.tr("manifest.restore.openLink")) {
          MacOSHostServices.openExternalURL(url)
        }
        .buttonStyle(MacButtonStyle(.link))
        .font(.system(size: 11.5))
      }
    }
    .padding(.vertical, 8)
  }

  /// 渲染环境快照分类计数卡片。
  private func statTile(_ title: String, value: String, symbol: String) -> some View {
    VStack(alignment: .leading, spacing: 6) {
      HStack(spacing: 5) {
        Image(systemName: symbol).font(.system(size: 11.5)).foregroundStyle(Theme.accentBlue)
        Text(title).font(.system(size: 11.5)).foregroundStyle(Theme.detail)
      }
      Text(value)
        .font(.system(size: 20, weight: .bold, design: .rounded).monospacedDigit())
    }
    .padding(12)
    .frame(maxWidth: .infinity, alignment: .leading)
    .background(Theme.paper, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
    .overlay(
      RoundedRectangle(cornerRadius: 12, style: .continuous).strokeBorder(
        Theme.edge, lineWidth: 0.7))
  }

  /// 渲染环境快照元数据键值对展示行。
  private func summaryRow(_ title: String, value: String) -> some View {
    HStack {
      Text(title).font(.system(size: 12.5)).foregroundStyle(Theme.detail)
      Spacer()
      Text(value).font(.system(size: 12.5, weight: .semibold).monospacedDigit())
    }
    .padding(.vertical, 9)
  }

  /// 弹出保存面板并将环境快照导出为 JSON 文件。
  private func exportJSON(_ manifest: OhMyMacManifest) {
    localNotice = nil
    localError = nil
    let panel = NSSavePanel()
    panel.allowedContentTypes = [.json]
    panel.nameFieldStringValue = "OhMyMac-Manifest.json"
    guard panel.runModal() == .OK, let url = panel.url else { return }
    do {
      let data = try ManifestService.encodeJSON(manifest)
      try data.write(to: url, options: .atomic)
      localNotice = L10n.tr("manifest.notice.exported", url.lastPathComponent)
    } catch {
      localError = L10n.tr("manifest.error.exportJson", error.localizedDescription)
    }
  }

  /// 弹出保存面板并将环境快照导出为 Brewfile 文件。
  private func exportBrewfile(_ manifest: OhMyMacManifest) {
    localNotice = nil
    localError = nil
    let panel = NSSavePanel()
    panel.nameFieldStringValue = "Brewfile"
    guard panel.runModal() == .OK, let url = panel.url else { return }
    do {
      let text = ManifestService.renderBrewfile(manifest)
      try Data(text.utf8).write(to: url, options: .atomic)
      localNotice = L10n.tr("manifest.notice.exported", url.lastPathComponent)
    } catch {
      localError = L10n.tr("manifest.error.exportBrewfile", error.localizedDescription)
    }
  }

  /// 弹出文件选择面板并加载环境快照以生成恢复计划。
  private func importManifestFile() {
    localNotice = nil
    localError = nil
    let panel = NSOpenPanel()
    panel.allowedContentTypes = [.json]
    panel.allowsMultipleSelection = false
    guard panel.runModal() == .OK, let url = panel.url else { return }
    do {
      let data = try Data(contentsOf: url)
      try store.loadManifestForRestore(from: data)
      if let plan = store.importedManifestPlan {
        selectedRestoreIDs = Set(plan.installableMissing.map(\.id))
        localNotice = L10n.tr(
          "manifest.notice.loaded", plan.installableMissing.count, plan.alreadyInstalled.count)
      }
    } catch {
      localError = L10n.tr("manifest.error.parse", error.localizedDescription)
    }
  }
}
