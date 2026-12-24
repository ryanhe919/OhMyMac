import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// Stitch Screen 15: Global Space Reclaim hub combining Orphan Leftovers,
/// ShipIt / Homebrew Quick-Clean caches, and the Top App Caches leaderboard.
struct SpaceCleanupView: View {
    @Bindable var store: SoftwareStore
    @Environment(\.colorScheme) private var scheme

    private var report: GlobalSpaceReport? { store.spaceReport }

    private var query: String {
        store.searchText.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private var filteredOrphans: [OrphanLeftoverGroup] {
        guard let report else { return [] }
        if query.isEmpty { return report.orphanGroups }
        return report.orphanGroups.filter {
            $0.inferredName.localizedCaseInsensitiveContains(query)
                || ($0.bundleID?.localizedCaseInsensitiveContains(query) ?? false)
                || $0.artifacts.contains { $0.path.localizedCaseInsensitiveContains(query) }
        }
    }

    private var filteredQuickItems: [AssociatedArtifact] {
        guard let report else { return [] }
        if query.isEmpty { return report.quickCleanItems }
        return report.quickCleanItems.filter {
            $0.displayName.localizedCaseInsensitiveContains(query)
                || $0.path.localizedCaseInsensitiveContains(query)
        }
    }

    private var filteredAppCaches: [AppCacheSummary] {
        guard let report else { return [] }
        return report.appCacheSummaries.filter { summary in
            if !store.includeSystemAppCaches && summary.isProtected { return false }
            if query.isEmpty { return true }
            return summary.appName.localizedCaseInsensitiveContains(query)
                || summary.categoriesSummary.localizedCaseInsensitiveContains(query)
        }
    }

    /// Audit P0 fix: when a search query is active, scope cleaning & selected totals strictly to currently visible filtered items!
    private var visibleArtifacts: [AssociatedArtifact] {
        var map: [String: AssociatedArtifact] = [:]
        for summary in filteredAppCaches {
            for art in summary.artifacts { map[art.id] = art }
        }
        for q in filteredQuickItems { map[q.id] = q }
        for g in filteredOrphans {
            for art in g.artifacts { map[art.id] = art }
        }
        return Array(map.values)
    }

    private var selectedArtifacts: [AssociatedArtifact] {
        let pool = query.isEmpty ? store.allSelectableSpaceArtifacts() : visibleArtifacts
        return pool.filter { art in
            if store.isHomebrewCacheProtected && art.category == .homebrewCache {
                return false
            }
            return store.selectedSpaceArtifactIDs.contains(art.id)
        }
    }

    private var selectedBytes: UInt64 {
        selectedArtifacts.reduce(0) { $0 &+ ($1.sizeBytes ?? 0) }
    }

    var body: some View {
        VStack(spacing: 0) {
            if store.isScanningSpace && report == nil {
                VStack(spacing: 12) {
                    ProgressView()
                    Text("正在高速统计全机应用缓存、ShipIt 更新包与孤立残余…")
                        .font(.system(size: 13.5))
                        .foregroundStyle(Theme.detail)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if let report {
                OhMyMacScrollView(trailingInset: 2) {
                    VStack(alignment: .leading, spacing: 18) {
                        heroBanner(report)

                        if !filteredOrphans.isEmpty {
                            let orphanBytes = filteredOrphans.reduce(0 as UInt64) { $0 &+ $1.totalBytes }
                            orphanSection(filteredOrphans, totalBytes: orphanBytes)
                        }

                        if !filteredQuickItems.isEmpty {
                            let quickBytes = filteredQuickItems.reduce(0 as UInt64) { $0 &+ ($1.sizeBytes ?? 0) }
                            quickCleanSection(filteredQuickItems, totalBytes: quickBytes)
                        }

                        let cacheBytes = filteredAppCaches.reduce(0 as UInt64) { $0 &+ $1.cacheBytes }
                        appCachesSection(filteredAppCaches, totalBytes: cacheBytes)
                    }
                    .padding(.bottom, 16)
                }

                MacRule()
                bottomTrustStrip(report)
            } else {
                VStack(spacing: 12) {
                    Image(systemName: "sparkles")
                        .font(.system(size: 32))
                        .foregroundStyle(Theme.accentBlue)
                    Text("点击开始分析可释放空间")
                        .font(.system(size: 16, weight: .semibold))
                    Button("开始扫描缓存与残余") {
                        Task { await store.loadGlobalSpace(force: true) }
                    }
                    .buttonStyle(MacButtonStyle(.primary))
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
    }

    // MARK: - Hero Reclaimable Space Banner (Stitch Screen 15)

    private func heroBanner(_ report: GlobalSpaceReport) -> some View {
        let shape = RoundedRectangle(cornerRadius: 22, style: .continuous)
        return HStack(spacing: 20) {
            VStack(alignment: .leading, spacing: 8) {
                Text("预计可快速释放空间")
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(Theme.detail)

                HStack(alignment: .center, spacing: 10) {
                    Text(formatBytes(report.totalReclaimableBytes))
                        .font(.system(size: 28, weight: .bold, design: .rounded).monospacedDigit())

                    Label("移入废纸篓可恢复 · 孤立用户数据默认不勾选", systemImage: "checkmark.shield")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(Theme.safeEmerald)
                        .padding(.horizontal, 9)
                        .padding(.vertical, 4)
                        .background(Theme.safeEmerald.opacity(0.12), in: Capsule())
                }

                StorageCompositionBar(
                    segments: [
                        .init(id: "cache", label: "安全应用缓存", bytes: report.totalCacheBytes, color: Theme.safeEmerald),
                        .init(id: "quick", label: "ShipIt / Brew", bytes: report.totalQuickCleanBytes, color: Theme.accentBlue),
                        .init(id: "orphan", label: "已删应用残余", bytes: report.totalOrphanBytes, color: Theme.storeIndigo),
                    ],
                    showLegend: true
                )
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            HStack(spacing: 10) {
                Button("全选安全项") {
                    store.selectAllSafeSpaceItems()
                }
                .buttonStyle(MacButtonStyle(.secondary))

                Button {
                    triggerCleanSelected()
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: "sparkles")
                        Text("一键清理所选 (\(formatBytes(selectedBytes)))")
                    }
                }
                .buttonStyle(MacButtonStyle(.primary))
                .disabled(selectedArtifacts.isEmpty)
            }
        }
        .padding(20)
        .background {
            ZStack {
                shape.fill(.thinMaterial)
                LinearGradient(
                    colors: [
                        Theme.accentBlue.opacity(scheme == .dark ? 0.14 : 0.08),
                        Theme.safeEmerald.opacity(scheme == .dark ? 0.10 : 0.06),
                    ],
                    startPoint: .topLeading,
                    endPoint: .bottomTrailing
                )
                .clipShape(shape)
            }
        }
        .overlay(shape.strokeBorder(Theme.edge, lineWidth: 0.85))
    }

    // MARK: - Section A: Orphan Leftovers

    private func orphanSection(_ groups: [OrphanLeftoverGroup], totalBytes: UInt64) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                MacSectionTitle("已删除应用的孤立残余")
                Text("\(groups.count) 项 · \(formatBytes(totalBytes))")
                    .font(.system(size: 11.5, weight: .medium).monospacedDigit())
                    .foregroundStyle(Theme.detail)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 2)
                    .background(Theme.field, in: Capsule())
                Spacer()
                Text("这些软件未在「应用程序」中找到，启发式项默认不勾选")
                    .font(.system(size: 11.5))
                    .foregroundStyle(Theme.detail)
            }

            MacGroup(cornerRadius: 16, horizontalPadding: 14) {
                ForEach(Array(groups.enumerated()), id: \.element.id) { index, group in
                    if index > 0 { MacRule() }
                    orphanGroupRow(group)
                }
            }
        }
    }

    private func orphanGroupRow(_ group: OrphanLeftoverGroup) -> some View {
        let groupIDs = Set(group.artifacts.map(\.id))
        let allSelected = !groupIDs.isEmpty && groupIDs.isSubset(of: store.selectedSpaceArtifactIDs)

        return HStack(spacing: 11) {
            Button {
                if allSelected {
                    store.selectedSpaceArtifactIDs.subtract(groupIDs)
                } else {
                    store.selectedSpaceArtifactIDs.formUnion(groupIDs)
                }
            } label: {
                Image(systemName: allSelected ? "checkmark.square.fill" : "square")
                    .font(.system(size: 15))
                    .foregroundStyle(allSelected ? Theme.primaryButton : Theme.detail)
            }
            .buttonStyle(.plain)

            Image(systemName: "folder.badge.questionmark")
                .font(.system(size: 16))
                .foregroundStyle(Theme.detail)
                .frame(width: 28, height: 28)
                .background(Theme.field, in: RoundedRectangle(cornerRadius: 8, style: .continuous))

            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(group.inferredName)
                        .font(.system(size: 13.5, weight: .medium))
                    Text(group.confidence == .exact ? "本体已移除" : "疑似遗留")
                        .font(.system(size: 10.5))
                        .foregroundStyle(Theme.detail)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 1.5)
                        .background(Theme.field, in: Capsule())
                }
                if let first = group.artifacts.first {
                    Text(first.shortDisplayPath + (group.artifacts.count > 1 ? " 等 \(group.artifacts.count) 个目录" : ""))
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(Theme.detail)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .help(first.path)
                }
            }
            .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

            Text(group.confidence == .exact ? "精确匹配" : "启发式 · 需人工核对")
                .font(.system(size: 10.5, weight: .semibold))
                .foregroundStyle(group.confidence == .exact ? Theme.safeEmerald : Theme.brewAmber)
                .padding(.horizontal, 8)
                .padding(.vertical, 3)
                .background(
                    (group.confidence == .exact ? Theme.safeEmerald : Theme.brewAmber).opacity(0.12),
                    in: Capsule()
                )

            Text(formatBytes(group.totalBytes))
                .font(.system(size: 12.5, weight: .semibold).monospacedDigit())
                .frame(width: 76, alignment: .trailing)

            if let first = group.artifacts.first {
                MacIconButton("在 Finder 中显示", symbol: "folder", style: .quiet) {
                    MacOSHostServices.revealInFinder(path: first.path)
                }
            }
        }
        .padding(.vertical, 10)
    }

    // MARK: - Section B: Quick Clean (Electron ShipIt & Homebrew Download Cache)

    private func quickCleanSection(_ items: [AssociatedArtifact], totalBytes: UInt64) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                MacSectionTitle("更新暂存包与 Homebrew 下载缓存")
                Text("\(items.count) 项 · \(formatBytes(totalBytes))")
                    .font(.system(size: 11.5, weight: .medium).monospacedDigit())
                    .foregroundStyle(Theme.detail)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 2)
                    .background(Theme.field, in: Capsule())
                Spacer()
                Text("Electron ShipIt / Updater 残留与 Brew 下载包，零风险清理")
                    .font(.system(size: 11.5))
                    .foregroundStyle(Theme.detail)
            }

            MacGroup(cornerRadius: 16, horizontalPadding: 14) {
                ForEach(Array(items.enumerated()), id: \.element.id) { index, item in
                    if index > 0 { MacRule() }
                    let lockedByUpgrade = store.isHomebrewCacheProtected && item.category == .homebrewCache
                    let checked = !lockedByUpgrade && store.selectedSpaceArtifactIDs.contains(item.id)
                    HStack(spacing: 11) {
                        Button {
                            guard !lockedByUpgrade else { return }
                            if checked {
                                store.selectedSpaceArtifactIDs.remove(item.id)
                            } else {
                                store.selectedSpaceArtifactIDs.insert(item.id)
                            }
                        } label: {
                            Image(systemName: lockedByUpgrade ? "lock.fill" : (checked ? "checkmark.square.fill" : "square"))
                                .font(.system(size: lockedByUpgrade ? 13.5 : 15))
                                .foregroundStyle(lockedByUpgrade ? Theme.brewAmber : (checked ? Theme.primaryButton : Theme.detail))
                        }
                        .buttonStyle(.plain)
                        .disabled(lockedByUpgrade)

                        Image(systemName: item.category == .homebrewCache ? "shippingbox" : "arrow.down.doc")
                            .font(.system(size: 15))
                            .foregroundStyle(Theme.accentBlue)
                            .frame(width: 28, height: 28)
                            .background(Theme.accentBlue.opacity(0.11), in: RoundedRectangle(cornerRadius: 8, style: .continuous))

                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 6) {
                                Text(item.displayName)
                                    .font(.system(size: 13, weight: .medium))
                                if lockedByUpgrade {
                                    Text("升级中已锁定")
                                        .font(.system(size: 10, weight: .semibold))
                                        .foregroundStyle(Theme.brewAmber)
                                        .padding(.horizontal, 6.5)
                                        .padding(.vertical, 1.5)
                                        .background(Theme.brewAmber.opacity(0.14), in: Capsule())
                                }
                            }
                            Text(lockedByUpgrade
                                 ? "检测到 Homebrew 升级任务正在运行，暂不可清理下载缓存"
                                 : item.shortDisplayPath)
                                .font(.system(size: 11, design: lockedByUpgrade ? .default : .monospaced))
                                .foregroundStyle(lockedByUpgrade ? Theme.brewAmber : Theme.detail)
                                .lineLimit(1)
                                .truncationMode(.middle)
                        }
                        .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

                        Text(formatBytes(item.sizeBytes ?? 0))
                            .font(.system(size: 12.5, weight: .semibold).monospacedDigit())

                        MacIconButton("在 Finder 中显示", symbol: "folder", style: .quiet) {
                            MacOSHostServices.revealInFinder(path: item.path)
                        }
                    }
                    .padding(.vertical, 9)
                }
            }
        }
    }

    // MARK: - Section C: Top App Caches Leaderboard

    private func appCachesSection(_ summaries: [AppCacheSummary], totalBytes: UInt64) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                MacSectionTitle("全机应用缓存排行榜")
                Text("\(summaries.count) 个应用 · \(formatBytes(totalBytes))")
                    .font(.system(size: 11.5, weight: .medium).monospacedDigit())
                    .foregroundStyle(Theme.detail)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 2)
                    .background(Theme.field, in: Capsule())
                Spacer()
                Toggle("包含系统应用缓存", isOn: $store.includeSystemAppCaches)
                    .toggleStyle(.checkbox)
                    .font(.system(size: 12))
                    .foregroundStyle(Theme.accentBlue)
            }

            if summaries.isEmpty {
                MacGroup(cornerRadius: 16, horizontalPadding: 16) {
                    Text("当前筛选下未发现大于 512 KB 的可清理应用缓存。")
                        .font(.system(size: 12.5))
                        .foregroundStyle(Theme.detail)
                        .padding(.vertical, 18)
                }
            } else {
                MacGroup(cornerRadius: 16, horizontalPadding: 14) {
                    ForEach(Array(summaries.enumerated()), id: \.element.id) { index, summary in
                        if index > 0 { MacRule() }
                        appCacheRow(summary)
                    }
                }
            }
        }
    }

    private func appCacheRow(_ summary: AppCacheSummary) -> some View {
        let ids = Set(summary.artifacts.map(\.id))
        let allSelected = !ids.isEmpty && ids.isSubset(of: store.selectedSpaceArtifactIDs)
        let matchingApp = store.items.first(where: { $0.id == summary.appID })

        return HStack(spacing: 11) {
            Button {
                if allSelected {
                    store.selectedSpaceArtifactIDs.subtract(ids)
                } else {
                    store.selectedSpaceArtifactIDs.formUnion(ids)
                }
            } label: {
                Image(systemName: allSelected ? "checkmark.square.fill" : "square")
                    .font(.system(size: 15))
                    .foregroundStyle(allSelected ? Theme.primaryButton : Theme.detail)
            }
            .buttonStyle(.plain)

            Image(nsImage: AppIconCache.shared.icon(forPath: summary.installPath))
                .resizable()
                .interpolation(.high)
                .frame(width: 34, height: 34)

            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(summary.appName)
                        .font(.system(size: 13.5, weight: .semibold))
                        .lineLimit(1)
                    HStack(spacing: 3) {
                        Text(summary.source.displayName)
                        if summary.isProtected {
                            Image(systemName: "lock").font(.system(size: 9.5))
                        }
                    }
                    .font(.system(size: 10.5, weight: .medium))
                    .foregroundStyle(Theme.detail)
                    .padding(.horizontal, 6.5)
                    .padding(.vertical, 1.5)
                    .background(Theme.field, in: Capsule())
                }
                Text(summary.isProtected
                     ? "仅清理用户缓存，系统本体受 SIP 保护只读（\(summary.artifactCount) 项）"
                     : "\(summary.categoriesSummary)（\(summary.artifactCount) 项，保留个人配置）")
                    .font(.system(size: 11.5))
                    .foregroundStyle(Theme.detail)
                    .lineLimit(1)
            }
            .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

            Text(formatBytes(summary.cacheBytes))
                .font(.system(size: 12.5, weight: .semibold).monospacedDigit())

            if let matchingApp {
                Button {
                    store.openDeepFileCleaner(for: matchingApp)
                } label: {
                    HStack(spacing: 2) {
                        Text("明细")
                        Image(systemName: "chevron.right").font(.system(size: 9.5, weight: .semibold))
                    }
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(Theme.accentBlue)
                }
                .buttonStyle(.plain)
            }
        }
        .padding(.vertical, 10)
    }

    // MARK: - Bottom Trust Strip

    private func bottomTrustStrip(_ report: GlobalSpaceReport) -> some View {
        HStack(spacing: 8) {
            Image(systemName: "checkmark.shield")
                .foregroundStyle(Theme.safeEmerald)
            Text("所有清理均经过 Rust SafetyGuard 校验，仅通过 macOS 废纸篓移除"
                 + (report.restrictedDirCount > 0 ? "（已安全跳过 \(report.restrictedDirCount) 个受限系统目录）" : ""))
                .font(.system(size: 11.5))
                .foregroundStyle(Theme.detail)
            Spacer()
            Text("已选 \(selectedArtifacts.count) 项 · 共 \(formatBytes(selectedBytes))")
                .font(.system(size: 12, weight: .medium).monospacedDigit())
                .foregroundStyle(Theme.ink)
        }
        .padding(.top, 10)
    }

    private func triggerCleanSelected() {
        let targets = selectedArtifacts
        guard !targets.isEmpty else { return }

        let targetIDs = Set(targets.map(\.id))
        // Detect running apps across both app caches and Electron ShipIt quick-clean targets
        var relatedAppIDs = Set(
            (report?.appCacheSummaries ?? [])
                .filter { summary in summary.artifacts.contains { targetIDs.contains($0.id) } }
                .map(\.appID)
        )
        for art in targets where art.category == .shipItUpdater {
            for app in store.items {
                if let bid = app.bundleID, art.path.localizedCaseInsensitiveContains(bid) {
                    relatedAppIDs.insert(app.id)
                } else if art.path.localizedCaseInsensitiveContains(app.name) {
                    relatedAppIDs.insert(app.id)
                }
            }
        }
        let relatedApps = store.items.filter { relatedAppIDs.contains($0.id) }
        let includesUserData = targets.contains { !$0.category.isSafeCache }

        store.requestTrash(
            artifacts: targets,
            title: query.isEmpty ? "一键清理所选缓存与残余" : "清理当前筛选下的所选项目",
            subtitle: includesUserData
                ? "包含孤立用户数据或配置，均通过 macOS 废纸篓可撤销移除，不卸载已安装应用"
                : "所选缓存将移入 macOS 废纸篓，不卸载任何已安装应用本体",
            isDestructiveUninstall: false,
            isDestructiveReset: includesUserData,
            relatedApps: relatedApps
        )
    }

    private func formatBytes(_ bytes: UInt64) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(clamping: bytes), countStyle: .file)
    }
}
