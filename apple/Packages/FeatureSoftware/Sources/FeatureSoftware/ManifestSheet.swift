import AppKit
import OhMyMacCore
import OhMyMacUI
import SwiftUI
import UniformTypeIdentifiers

private typealias Theme = OhMyMacTheme

/// Top 3: OhMyMac Environment Snapshot (`OhMyMac Manifest` JSON + `Brewfile`) Export, Diff & Confirmed Restore Sheet.
public struct ManifestSheet: View {
    public enum Tab: String, CaseIterable, Identifiable {
        case export = "导出本机清单"
        case restore = "导入与换机恢复"

        public var id: String { rawValue }
    }

    @Bindable var store: SoftwareStore
    let onClose: () -> Void

    @State private var selectedTab: Tab
    @State private var selectedRestoreIDs: Set<String> = []
    @State private var localNotice: String?
    @State private var localError: String?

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
                    Text("换机清单与环境备份（OhMyMac Manifest）")
                        .font(.system(size: 17.5, weight: .semibold))
                    Text("仅包含软件清单与更新偏好，绝不导出个人数据、密码或密钥。")
                        .font(.system(size: 12))
                        .foregroundStyle(Theme.detail)
                }
                Spacer()
            }
            .padding(.bottom, 14)

            MacFloatingGlassBar(
                selection: $selectedTab,
                options: Tab.allCases,
                title: { $0.rawValue }
            )
            .padding(.bottom, 14)

            if let localNotice {
                HStack(spacing: 8) {
                    Image(systemName: "checkmark.circle.fill").foregroundStyle(Theme.safeEmerald)
                    Text(localNotice).font(.system(size: 12))
                    Spacer()
                }
                .padding(10)
                .background(Theme.safeEmerald.opacity(0.10), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                .padding(.bottom, 10)
            }

            if let localError {
                HStack(spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(Theme.dangerCoral)
                    Text(localError).font(.system(size: 12))
                    Spacer()
                }
                .padding(10)
                .background(Theme.dangerCoral.opacity(0.10), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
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
                    Text("已选 \(chosen.count) / \(plan.installableMissing.count) 项缺失软件待恢复")
                        .font(.system(size: 12, weight: .medium).monospacedDigit())
                        .foregroundStyle(Theme.detail)
                    Spacer()
                    Button("关闭", action: onClose)
                        .buttonStyle(MacButtonStyle(.secondary))
                        .keyboardShortcut(.cancelAction)
                    Button("恢复所选 (\(chosen.count))") {
                        onClose()
                        store.requestManifestRestore(items: chosen)
                    }
                    .buttonStyle(MacButtonStyle(.primary))
                    .disabled(chosen.isEmpty || store.isUpgrading)
                } else {
                    Text("支持标准 JSON 快照与 Homebrew Brewfile 双格式")
                        .font(.system(size: 11.5))
                        .foregroundStyle(Theme.detail)
                    Spacer()
                    Button("完成", action: onClose)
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
            MacIconButton("关闭", symbol: "xmark", style: .close, action: onClose)
                .padding(14)
        }
    }

    // MARK: - Export Tab

    private var exportView: some View {
        let manifest = currentManifest
        let adoptableIndependent = manifest.independentApps.filter { $0.suggestedBrewCask != nil }.count
        return VStack(alignment: .leading, spacing: 14) {
            LazyVGrid(columns: Array(repeating: GridItem(.flexible(), spacing: 10), count: 4), spacing: 10) {
                statTile("Brew Cask", value: "\(manifest.casks.count)", symbol: "shippingbox")
                statTile("显式 Formula", value: "\(manifest.formulae.count)", symbol: "terminal")
                statTile("App Store", value: "\(manifest.masApps.count)", symbol: "bag")
                statTile("独立应用", value: "\(manifest.independentApps.count)", symbol: "arrow.down.app")
            }

            MacGroup(cornerRadius: 14, horizontalPadding: 14) {
                summaryRow("第三方 Tap 仓库", value: "\(manifest.taps.count) 个")
                MacRule()
                summaryRow("可自动转 Cask 恢复的独立应用", value: "\(adoptableIndependent) 款")
                MacRule()
                summaryRow("已保存的忽略 / 锁定规则", value: "\(manifest.updateRules.count) 条")
                MacRule()
                summaryRow("系统环境", value: "macOS \(manifest.host.macOSVersion) · \(manifest.host.arch)")
            }

            HStack(spacing: 10) {
                Button {
                    exportJSON(manifest)
                } label: {
                    Label("导出 OhMyMac 清单 (.json)…", systemImage: "square.and.arrow.up")
                }
                .buttonStyle(MacButtonStyle(.primary))

                Button {
                    exportBrewfile(manifest)
                } label: {
                    Label("导出标准 Brewfile…", systemImage: "doc.text")
                }
                .buttonStyle(MacButtonStyle(.secondary))

                Spacer()
            }

            Spacer(minLength: 0)
        }
    }

    // MARK: - Restore Diff Tab

    private var restoreView: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                Button {
                    importManifestFile()
                } label: {
                    Label(store.importedManifestPlan == nil ? "选择 Manifest JSON 文件…" : "重新选择清单文件…", systemImage: "folder")
                }
                .buttonStyle(MacButtonStyle(.secondary))

                if let plan = store.importedManifestPlan {
                    Text("来自 macOS \(plan.manifest.host.macOSVersion) · \(plan.manifest.host.exportedAt.formatted(date: .abbreviated, time: .shortened))")
                        .font(.system(size: 11.5))
                        .foregroundStyle(Theme.detail)
                }
                Spacer()
                if let plan = store.importedManifestPlan, !plan.installableMissing.isEmpty {
                    Button(selectedRestoreIDs.count == plan.installableMissing.count ? "取消全选" : "全选缺失项") {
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
                                MacSectionTitle("缺失可一键安装（\(plan.installableMissing.count)）")
                                MacGroup(cornerRadius: 14, horizontalPadding: 12) {
                                    ForEach(Array(plan.installableMissing.enumerated()), id: \.element.id) { idx, item in
                                        if idx > 0 { MacRule() }
                                        restoreRow(item, selectable: true)
                                    }
                                }
                            }
                        }

                        if !plan.manualOnly.isEmpty {
                            VStack(alignment: .leading, spacing: 6) {
                                MacSectionTitle("需手动下载或安装依赖（\(plan.manualOnly.count)）")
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
                                MacSectionTitle("本机已存在（\(plan.alreadyInstalled.count)）")
                                MacGroup(cornerRadius: 14, horizontalPadding: 12) {
                                    ForEach(Array(plan.alreadyInstalled.enumerated()), id: \.element.id) { idx, item in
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
                    Text("尚未导入 Manifest 清单")
                        .font(.system(size: 14.5, weight: .semibold))
                    Text("导入其他 Mac 导出的 OhMyMac JSON 清单后，将自动比对本机差异并列出缺失软件（执行前需二次确认）。")
                        .font(.system(size: 12))
                        .foregroundStyle(Theme.detail)
                        .multilineTextAlignment(.center)
                        .frame(maxWidth: 400)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
    }

    private func restoreRow(_ item: ManifestRestoreItem, selectable: Bool) -> some View {
        let checked = selectedRestoreIDs.contains(item.id)
        return HStack(spacing: 10) {
            if selectable {
                Button {
                    if checked { selectedRestoreIDs.remove(item.id) } else { selectedRestoreIDs.insert(item.id) }
                } label: {
                    Image(systemName: checked ? "checkmark.square.fill" : "square")
                        .font(.system(size: 15))
                        .foregroundStyle(checked ? Theme.primaryButton : Theme.detail)
                }
                .buttonStyle(.plain)
                .accessibilityLabel("选择恢复 \(item.name)")
                .accessibilityValue(checked ? "已选中" : "未选中")
            } else {
                Image(systemName: item.status == .alreadyInstalled ? "checkmark.circle.fill" : "arrow.up.right.square")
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
                Button("前往 ↗") {
                    MacOSHostServices.openExternalURL(url)
                }
                .buttonStyle(MacButtonStyle(.link))
                .font(.system(size: 11.5))
            }
        }
        .padding(.vertical, 8)
    }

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
        .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).strokeBorder(Theme.edge, lineWidth: 0.7))
    }

    private func summaryRow(_ title: String, value: String) -> some View {
        HStack {
            Text(title).font(.system(size: 12.5)).foregroundStyle(Theme.detail)
            Spacer()
            Text(value).font(.system(size: 12.5, weight: .semibold).monospacedDigit())
        }
        .padding(.vertical, 9)
    }

    // MARK: - File Panels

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
            localNotice = "已成功导出 Manifest 至 \(url.lastPathComponent)"
        } catch {
            localError = "导出 JSON 失败：\(error.localizedDescription)"
        }
    }

    private func exportBrewfile(_ manifest: OhMyMacManifest) {
        localNotice = nil
        localError = nil
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "Brewfile"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            let text = ManifestService.renderBrewfile(manifest)
            try Data(text.utf8).write(to: url, options: .atomic)
            localNotice = "已成功导出 Brewfile 至 \(url.lastPathComponent)"
        } catch {
            localError = "导出 Brewfile 失败：\(error.localizedDescription)"
        }
    }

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
                localNotice = "已加载清单：发现 \(plan.installableMissing.count) 项缺失可恢复，\(plan.alreadyInstalled.count) 项本机已有"
            }
        } catch {
            localError = "无法解析 Manifest 文件：\(error.localizedDescription)"
        }
    }
}
