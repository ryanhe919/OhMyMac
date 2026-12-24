import AppKit
import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// Stitch Screen 14 + Top 1 & Top 3: Unified Updater Hub with Pin/Ignore rules, non-destructive `--adopt`,
/// `mas` CLI App Store updates, optional post-upgrade Brew cache auto-clean, and mandatory secondary confirmations.
struct SoftwareUpdaterView: View {
    @Bindable var store: SoftwareStore
    @Environment(\.colorScheme) private var scheme

    private var currentItems: [SoftwareItem] {
        store.updaterItems(for: store.updateChannelFilter)
    }

    private var focusedItem: SoftwareItem? {
        if let id = store.focusedUpdateAppID, let found = store.items.first(where: { $0.id == id }) {
            return found
        }
        return currentItems.first ?? store.outdatedItems.first
    }

    private var selectedUpgradable: [SoftwareItem] {
        store.visibleUniverse.filter {
            store.selectedUpdateAppIDs.contains($0.id)
                && store.updateStatus(for: $0).isUpdateAvailable
                && store.updateStatus(for: $0).supportsInAppUpgrade
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            channelFilterBar

            HStack(alignment: .top, spacing: 18) {
                leftUpdateList
                    .frame(maxWidth: .infinity, maxHeight: .infinity)

                rightDetailAndStreamPanel
                    .frame(width: 336)
            }

            bottomBatchUpgradeBar
        }
    }

    // MARK: - Channel Filter Bar

    private var channelFilterBar: some View {
        HStack(spacing: 10) {
            ScrollView(.horizontal, showsIndicators: false) {
                MacFloatingGlassBar(
                    selection: $store.updateChannelFilter,
                    options: UpdateChannelFilter.allCases,
                    title: { $0.rawValue },
                    badge: { "\(store.updaterItems(for: $0).count)" }
                )
            }
            .fixedSize(horizontal: false, vertical: true)

            if store.transitiveDependencyCount > 0 {
                Toggle(isOn: $store.showFormulaDependencies) {
                    Text("含 Formula 依赖")
                        .font(.system(size: 11.5))
                        .foregroundStyle(Theme.detail)
                }
                .toggleStyle(.checkbox)
                .fixedSize()
            }
        }
    }

    // MARK: - Left Updatable Apps List

    private var leftUpdateList: some View {
        let upToDateCount = store.updaterItems(for: .upToDate).count
        let adoptableCount = store.adoptableUpToDateItems.count
        let unsupportedCount = store.updaterItems(for: .unsupported).count

        return MacGroup(cornerRadius: 18, horizontalPadding: 14) {
            HStack {
                Text(store.updateChannelFilter == .allOutdated
                     ? "发现 \(currentItems.count) 项可用更新"
                     : "\(store.updateChannelFilter.rawValue)（\(currentItems.count) 项）")
                    .font(.system(size: 13.5, weight: .semibold))
                Spacer()
                if store.updateChannelFilter == .allOutdated
                    || store.updateChannelFilter == .brewCask
                    || store.updateChannelFilter == .brewFormula
                    || store.updateChannelFilter == .appStore
                    || store.updateChannelFilter == .independent
                {
                    Button("全选可一键升级项") {
                        let upgradable = currentItems.filter {
                            store.updateStatus(for: $0).supportsInAppUpgrade
                        }
                        store.selectedUpdateAppIDs = Set(upgradable.map(\.id))
                    }
                    .buttonStyle(MacButtonStyle(.link))
                    .font(.system(size: 12))
                    .disabled(store.isUpgrading)
                }
            }
            .padding(.vertical, 11)

            MacRule()

            if store.isCheckingUpdates && currentItems.isEmpty {
                VStack(spacing: 10) {
                    ProgressView()
                    Text("正在并发检测 Homebrew、App Store、Sparkle 与官网镜像源更新…")
                        .font(.system(size: 12.5))
                        .foregroundStyle(Theme.detail)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .padding(32)
            } else if currentItems.isEmpty {
                VStack(spacing: 8) {
                    Image(systemName: store.updateChannelFilter == .pinnedOrIgnored ? "pin.slash" : "checkmark.seal.fill")
                        .font(.system(size: 28))
                        .foregroundStyle(store.updateChannelFilter == .pinnedOrIgnored ? Theme.detail : Theme.safeEmerald)
                    Text(emptyTitleForCurrentFilter)
                        .font(.system(size: 14.5, weight: .semibold))
                    if let checked = store.lastUpdateCheckDate {
                        Text("上次检测：\(checked.formatted(date: .omitted, time: .shortened))")
                            .font(.system(size: 12))
                            .foregroundStyle(Theme.detail)
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .padding(32)
            } else {
                OhMyMacScrollView(trailingInset: 0) {
                    LazyVStack(spacing: 0) {
                        ForEach(currentItems) { item in
                            updaterRow(item)
                            MacRule()
                        }
                    }
                }
            }

            // Quiet summary strip at bottom
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Image(systemName: "checkmark").font(.system(size: 10, weight: .bold)).foregroundStyle(Theme.safeEmerald)
                    Text("其余 \(upToDateCount) 款软件已是最新版本" + (adoptableCount > 0 ? "（其中 \(adoptableCount) 款独立应用可在「已是最新」页无痛纳管至 Homebrew）" : ""))
                }
                if unsupportedCount > 0 {
                    HStack(spacing: 6) {
                        Image(systemName: "info.circle").font(.system(size: 10.5))
                        Text("\(unsupportedCount) 款独立安装软件未提供公开更新源（需在应用内手动检查）")
                    }
                }
            }
            .font(.system(size: 11.5))
            .foregroundStyle(Theme.detail)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.vertical, 10)
        }
    }

    private var emptyTitleForCurrentFilter: String {
        switch store.updateChannelFilter {
        case .allOutdated: "所有已识别软件均为最新版本"
        case .pinnedOrIgnored: "暂无已锁定或已忽略更新的软件"
        default: "该分类下暂无软件"
        }
    }

    private func updaterRow(_ item: SoftwareItem) -> some View {
        let status = store.updateStatus(for: item)
        let isFocused = focusedItem?.id == item.id
        let isChecked = store.selectedUpdateAppIDs.contains(item.id)
        let itemState = store.upgradeItemStates[item.id]
        let isActivelyRunning: Bool = {
            if case .running = itemState { return true }
            return false
        }()

        return HStack(spacing: 10) {
            if status.isUpdateAvailable && status.supportsInAppUpgrade {
                Button {
                    if isChecked {
                        store.selectedUpdateAppIDs.remove(item.id)
                    } else {
                        store.selectedUpdateAppIDs.insert(item.id)
                    }
                } label: {
                    Image(systemName: isChecked ? "checkmark.square.fill" : "square")
                        .font(.system(size: 15))
                        .foregroundStyle(isChecked ? Theme.primaryButton : Theme.detail)
                }
                .buttonStyle(.plain)
                .disabled(store.isUpgrading)
                .accessibilityLabel("选择更新 \(item.name)")
                .accessibilityValue(isChecked ? "已选中" : "未选中")
            }

            SoftwareIcon(item: item, size: 36)

            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(item.name)
                        .font(.system(size: 13.5, weight: .semibold))
                        .lineLimit(1)
                    Text(routeBadgeTitle(for: status))
                        .font(.system(size: 10.5, weight: .medium))
                        .foregroundStyle(routeBadgeColor(for: status))
                        .padding(.horizontal, 6.5)
                        .padding(.vertical, 1.5)
                        .background(routeBadgeBackground(for: status), in: Capsule())
                        .help(routeBadgeHelp(for: status))
                    if (item.requiresAdminUpgrade || status.requiresAdminExecution) && status.isUpdateAvailable {
                        HStack(spacing: 3) {
                            Image(systemName: "lock.fill")
                                .font(.system(size: 8.5))
                            Text("需管理员")
                        }
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundStyle(Theme.brewAmber)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 1.5)
                        .background(Theme.brewAmber.opacity(0.13), in: Capsule())
                        .help("该安装包升级期间将通过安全授权弹窗请求管理员密码")
                    }
                }

                statusDetailLine(for: item, status: status)

                if isActivelyRunning, let liveText = store.activeUpgradeStatusText, !liveText.isEmpty {
                    Text(liveText)
                        .font(.system(size: 11).monospacedDigit())
                        .foregroundStyle(Theme.accentBlue)
                        .lineLimit(1)
                        .truncationMode(.tail)
                } else if case .failed(let message) = itemState {
                    Text(message)
                        .font(.system(size: 11))
                        .foregroundStyle(Theme.dangerCoral)
                        .lineLimit(1)
                        .truncationMode(.tail)
                        .help(message)
                }
            }
            .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

            rowTrailingActions(item: item, status: status, itemState: itemState)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 10)
        .background(
            isFocused ? Theme.selection : Color.clear,
            in: RoundedRectangle(cornerRadius: 11, style: .continuous)
        )
        .contentShape(Rectangle())
        .onTapGesture { store.focusedUpdateAppID = item.id }
    }

    @ViewBuilder
    private func statusDetailLine(for item: SoftwareItem, status: SoftwareUpdateStatus) -> some View {
        switch status {
        case .updateAvailable(let latest, _, _, let date, _, let execution):
            HStack(spacing: 4) {
                Text(item.version ?? "未知")
                    .foregroundStyle(Theme.detail)
                Image(systemName: "arrow.right")
                    .font(.system(size: 9.5, weight: .bold))
                    .foregroundStyle(Theme.accentBlue)
                Text(latest)
                    .fontWeight(.semibold)
                    .foregroundStyle(Theme.accentBlue)
                if let date {
                    Text("· \(date)").foregroundStyle(Theme.detail)
                } else {
                    switch execution {
                    case .brewUpgrade:
                        Text("· 支持一键升级").foregroundStyle(Theme.detail)
                    case .brewCaskAdopt(let token, _, _):
                        Text("· 转 Brew 纳管 (\(token))").foregroundStyle(Theme.detail)
                    case .masUpgrade:
                        Text("· 通过 mas CLI 更新").foregroundStyle(Theme.detail)
                    case .sparkleDirect:
                        Text("· 验签直装更新").foregroundStyle(Theme.detail)
                    case .openExternal:
                        EmptyView()
                    }
                }
            }
            .font(.system(size: 11.5).monospacedDigit())
            .lineLimit(1)

        case .upToDate(let ver, _, let note, let adoptable):
            Text(note ?? (adoptable.map { "已是最新 (\(ver ?? item.version ?? "—")) · 可无痛纳管至 Brew Cask (\($0))" } ?? "当前版本 \(ver ?? item.version ?? "最新") 已是最新"))
                .font(.system(size: 11.5))
                .foregroundStyle(Theme.safeEmerald)
                .lineLimit(1)

        case .pinned(let latest, _, let token, _):
            Text("已锁定当前版本 \(item.version ?? "—")（\(token)\(latest.map { " · 上游最新 \($0)" } ?? "")）")
                .font(.system(size: 11.5))
                .foregroundStyle(Theme.brewAmber)
                .lineLimit(1)

        case .ignored(let latest, _, let rule):
            Text("\(rule.displaySummary)\(latest.map { "（当前上游 \($0)）" } ?? "")")
                .font(.system(size: 11.5))
                .foregroundStyle(Theme.detail)
                .lineLimit(1)

        case .unsupported(let reason):
            Text(reason)
                .font(.system(size: 11.5))
                .foregroundStyle(Theme.detail)
                .lineLimit(1)

        default:
            EmptyView()
        }
    }

    @ViewBuilder
    private func rowTrailingActions(item: SoftwareItem, status: SoftwareUpdateStatus, itemState: BrewUpgradeItemState?) -> some View {
        HStack(spacing: 6) {
            switch itemState {
            case .running(let stage, let progress):
                HStack(spacing: 5) {
                    ProgressView().controlSize(.mini)
                    Text("\(stage) \(Int(progress * 100))%")
                        .font(.system(size: 11.5, weight: .semibold).monospacedDigit())
                        .foregroundStyle(Theme.accentBlue)
                }
                .padding(.horizontal, 10)
                .frame(height: 28)
                .background(Theme.accentBlue.opacity(scheme == .dark ? 0.24 : 0.14), in: Capsule())
                .overlay(Capsule().strokeBorder(Theme.accentBlue.opacity(0.32), lineWidth: 0.7))

            case .queued(let position, let total):
                HStack(spacing: 5) {
                    Image(systemName: "clock").font(.system(size: 10.5))
                    Text("排队中 \(position)/\(total)")
                        .font(.system(size: 11.5, weight: .medium).monospacedDigit())
                }
                .foregroundStyle(Theme.detail)
                .padding(.horizontal, 10)
                .frame(height: 28)
                .background(Theme.field, in: Capsule())

            case .succeeded:
                HStack(spacing: 4) {
                    Image(systemName: "checkmark.circle.fill").font(.system(size: 11.5))
                    Text("已更新").font(.system(size: 11.5, weight: .semibold))
                }
                .foregroundStyle(Theme.safeEmerald)
                .padding(.horizontal, 10)
                .frame(height: 28)
                .background(Theme.safeEmerald.opacity(0.12), in: Capsule())

            case .failed(let message):
                if item.brewToken != nil || status.executionPlan.isRouteABrewAdopt {
                    Button {
                        store.requestOpenUpgradeInTerminal(for: item)
                    } label: {
                        Text("终端 ↗").font(.system(size: 11.5, weight: .medium))
                    }
                    .buttonStyle(MacButtonStyle(.secondary))
                    .help("二次确认后在终端中交互式运行 Homebrew 更新")
                } else if case .updateAvailable(_, _, _, _, let actionURL, _) = status, let actionURL {
                    Button {
                        MacOSHostServices.openExternalURL(actionURL)
                    } label: {
                        Text("手动下载 ↗").font(.system(size: 11.5, weight: .medium))
                    }
                    .buttonStyle(MacButtonStyle(.secondary))
                }

                Button {
                    store.focusedUpdateAppID = item.id
                    store.requestUpgradeConfirmation(for: [item])
                } label: {
                    HStack(spacing: 4) {
                        Image(systemName: "exclamationmark.triangle.fill").font(.system(size: 10.5))
                        Text("失败 · 重试").font(.system(size: 11.5, weight: .semibold))
                    }
                    .foregroundStyle(Theme.dangerCoral)
                }
                .buttonStyle(MacButtonStyle(.secondary))
                .disabled(store.isUpgrading)
                .help(message)

            case .cancelled, .none:
                switch status {
                case .updateAvailable(_, let ch, _, _, let actionURL, let execution):
                    Button {
                        store.focusedUpdateAppID = item.id
                        if execution.supportsInAppUpgrade {
                            store.requestUpgradeConfirmation(for: [item])
                        } else if let actionURL {
                            MacOSHostServices.openExternalURL(actionURL)
                        } else if ch == .appStore, let fallback = URL(string: "macappstore://showUpdatesPage") {
                            MacOSHostServices.openExternalURL(fallback)
                        }
                    } label: {
                        Text(actionButtonTitle(for: ch, execution: execution))
                            .font(.system(size: 12, weight: .medium))
                    }
                    .buttonStyle(MacButtonStyle(.secondary))
                    .disabled(store.isUpgrading && execution.supportsInAppUpgrade)

                case .upToDate(_, _, _, let adoptableToken) where adoptableToken != nil:
                    if let token = adoptableToken, store.isHomebrewInstalled {
                        Button("无痛纳管") {
                            store.focusedUpdateAppID = item.id
                            store.requestAdoptUpToDateCask(for: item, token: token)
                        }
                        .buttonStyle(MacButtonStyle(.secondary))
                        .font(.system(size: 11.5, weight: .medium))
                        .disabled(store.isUpgrading)
                        .help("非破坏性执行 brew install --cask --adopt \(token)")
                    }

                case .pinned:
                    Button("解除锁定") {
                        Task { await store.toggleBrewPin(for: item) }
                    }
                    .buttonStyle(MacButtonStyle(.secondary))
                    .font(.system(size: 11.5, weight: .medium))
                    .disabled(store.isUpgrading)

                case .ignored:
                    Button("恢复提醒") {
                        Task { await store.restoreIgnoredRule(for: item) }
                    }
                    .buttonStyle(MacButtonStyle(.secondary))
                    .font(.system(size: 11.5, weight: .medium))

                default:
                    EmptyView()
                }
            }

            // Pin / Ignore rule menu for eligible rows
            if item.source != .system && itemState == nil {
                rowRuleMenu(item: item, status: status)
            }
        }
    }

    @ViewBuilder
    private func rowRuleMenu(item: SoftwareItem, status: SoftwareUpdateStatus) -> some View {
        let canPin = (item.source == .homebrewFormula || item.source == .homebrewCask) && item.brewToken != nil
        let canIgnore = status.isUpdateAvailable
        let hasIgnoreRule = store.updateRulesStore.rule(for: item.stableRuleKey) != nil

        if canPin || canIgnore || hasIgnoreRule {
            Menu {
                if canPin {
                    Button(
                        item.isPinned ? "解除版本锁定 (brew unpin)" : "锁定当前版本 (brew pin)",
                        systemImage: item.isPinned ? "pin.slash" : "pin"
                    ) {
                        Task { await store.toggleBrewPin(for: item) }
                    }
                }
                if case .updateAvailable(let latest, _, _, _, _, _) = status {
                    Button("跳过此版本 (\(latest))", systemImage: "forward.end") {
                        Task { await store.ignoreCurrentUpdateVersion(for: item) }
                    }
                    Button("永久忽略此应用更新", systemImage: "bell.slash") {
                        Task { await store.ignoreAllUpdates(for: item) }
                    }
                }
                if hasIgnoreRule {
                    Divider()
                    Button("恢复更新提醒", systemImage: "bell") {
                        Task { await store.restoreIgnoredRule(for: item) }
                    }
                }
            } label: {
                Image(systemName: "ellipsis.circle")
                    .font(.system(size: 14))
                    .foregroundStyle(Theme.detail)
                    .frame(width: 24, height: 24)
                    .contentShape(Circle())
            }
            .menuStyle(.borderlessButton)
            .menuIndicator(.hidden)
            .fixedSize()
            .accessibilityLabel("版本锁定与忽略选项")
            .help("锁定版本或忽略此更新")
        }
    }

    // MARK: - Right Update Detail & Live Terminal Stream

    private var rightDetailAndStreamPanel: some View {
        let shape = RoundedRectangle(cornerRadius: 24, style: .continuous)
        return VStack(alignment: .leading, spacing: 14) {
            if let item = focusedItem {
                let status = store.updateStatus(for: item)
                HStack(spacing: 12) {
                    SoftwareIcon(item: item, size: 48)
                    VStack(alignment: .leading, spacing: 3) {
                        Text(item.name)
                            .font(.system(size: 16, weight: .semibold))
                            .lineLimit(1)
                        Text(detailSubtitle(for: item, status: status))
                            .font(.system(size: 11.5))
                            .foregroundStyle(Theme.detail)
                        if case .updateAvailable(let latest, _, _, _, _, _) = status {
                            Text("\(item.version ?? "—") → \(latest)")
                                .font(.system(size: 11.5, weight: .semibold, design: .monospaced))
                                .foregroundStyle(Theme.accentBlue)
                                .padding(.horizontal, 8)
                                .padding(.vertical, 2)
                                .background(Theme.selection, in: Capsule())
                        }
                    }
                }

                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Text("本次更新内容")
                            .font(.system(size: 12.5, weight: .semibold))
                        Spacer()
                        if (item.brewToken != nil || status.executionPlan.isRouteABrewAdopt) && status.isUpdateAvailable {
                            Button("在终端中升级 ↗") {
                                store.requestOpenUpgradeInTerminal(for: item)
                            }
                            .buttonStyle(MacButtonStyle(.link))
                            .font(.system(size: 11.5))
                            .help("预览命令并二次确认后在终端窗口执行 Homebrew 更新")
                        }
                    }
                    ScrollView {
                        Text(releaseNotesText(for: item, status: status))
                            .font(.system(size: 12))
                            .foregroundStyle(Theme.detail)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .frame(maxHeight: 110)
                }
                .padding(12)
                .background(Theme.paper.opacity(scheme == .dark ? 0.55 : 0.72), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
            }

            // Live Upgrade Streaming Terminal Card
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Text("实时升级日志")
                        .font(.system(size: 12.5, weight: .semibold))
                    Spacer()
                    if store.isUpgrading {
                        if store.upgradeTotalCount > 1 {
                            Text("已完成 \(store.upgradeCompletedCount)/\(store.upgradeTotalCount) · \(Int(store.operationProgress * 100))%")
                                .font(.system(size: 11.5, weight: .semibold).monospacedDigit())
                                .foregroundStyle(Theme.accentBlue)
                        } else {
                            Text("\(Int(store.operationProgress * 100))%")
                                .font(.system(size: 11.5, weight: .semibold).monospacedDigit())
                                .foregroundStyle(Theme.accentBlue)
                        }
                    }
                }

                VStack(alignment: .leading, spacing: 8) {
                    ScrollViewReader { proxy in
                        ScrollView {
                            LazyVStack(alignment: .leading, spacing: 3) {
                                if store.operationLogs.isEmpty {
                                    Text("$ 等待执行软件更新或恢复任务…\n支持 Homebrew 升级、路线 A 纳管、路线 B Sparkle 验签直装与 mas CLI 更新。")
                                        .font(.system(size: 11, design: .monospaced))
                                        .foregroundStyle(Color.white.opacity(0.55))
                                } else {
                                    ForEach(store.operationLogs) { entry in
                                        Text(entry.line)
                                            .font(.system(size: 11, design: .monospaced))
                                            .foregroundStyle(logColor(for: entry))
                                            .textSelection(.enabled)
                                            .id(entry.id)
                                    }
                                }
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        .onChange(of: store.operationLogs.count) {
                            if let last = store.operationLogs.last {
                                proxy.scrollTo(last.id, anchor: .bottom)
                            }
                        }
                    }

                    if store.isUpgrading {
                        if let liveStatus = store.activeUpgradeStatusText, !liveStatus.isEmpty {
                            Text(liveStatus)
                                .font(.system(size: 10.5, design: .monospaced))
                                .foregroundStyle(Color(red: 0.56, green: 0.85, blue: 1.0))
                                .lineLimit(2)
                        }
                        ProgressView(value: store.operationProgress)
                            .progressViewStyle(.linear)
                            .tint(Theme.primaryButton)
                    }

                    HStack {
                        if store.isUpgrading {
                            Button("取消任务") {
                                store.requestCancelActiveUpgrade()
                            }
                            .buttonStyle(.plain)
                            .font(.system(size: 11, weight: .semibold))
                            .foregroundStyle(Color(red: 1.0, green: 0.58, blue: 0.55))
                            .padding(.horizontal, 10)
                            .padding(.vertical, 4)
                            .background(Color.white.opacity(0.10), in: Capsule())
                        }
                        Spacer()
                        Button {
                            let allText = store.operationLogs.map(\.line).joined(separator: "\n")
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(allText, forType: .string)
                        } label: {
                            Image(systemName: "doc.on.doc")
                                .font(.system(size: 11.5))
                                .foregroundStyle(Color.white.opacity(0.75))
                        }
                        .buttonStyle(.plain)
                        .disabled(store.operationLogs.isEmpty)
                        .help("复制终端日志")
                    }
                }
                .padding(12)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(Color(red: 0.11, green: 0.125, blue: 0.165), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
            }
            .frame(maxHeight: .infinity)
        }
        .padding(16)
        .background {
            ZStack {
                shape.fill(.thinMaterial)
                shape.fill(Theme.soft.opacity(scheme == .dark ? 0.72 : 0.78))
            }
        }
        .clipShape(shape)
        .overlay(shape.strokeBorder(Theme.edge, lineWidth: 0.8))
    }

    private func logColor(for entry: OperationLogEvent) -> Color {
        if entry.succeeded == true { return Color(red: 0.43, green: 0.90, blue: 0.67) }
        if entry.succeeded == false { return Color(red: 1.0, green: 0.58, blue: 0.55) }
        if entry.stream == "progress" { return Color(red: 0.56, green: 0.85, blue: 1.0) }
        if entry.stream == "status" { return Color(red: 0.50, green: 0.75, blue: 1.0) }
        if entry.stream == "stderr" { return Color(red: 1.0, green: 0.80, blue: 0.48) }
        return Color.white.opacity(0.88)
    }

    private func routeBadgeTitle(for status: SoftwareUpdateStatus) -> String {
        switch status {
        case .pinned: return "已锁定"
        case .ignored: return "已忽略"
        default:
            switch status.executionPlan {
            case .brewCaskAdopt(_, _, let force): return force ? "Brew 纳管" : "无痛纳管"
            case .masUpgrade: return "App Store · mas"
            case .sparkleDirect: return "Sparkle 直装"
            default: return status.channel.displayName
            }
        }
    }

    private func routeBadgeColor(for status: SoftwareUpdateStatus) -> Color {
        switch status {
        case .pinned: return Theme.brewAmber
        case .ignored: return Theme.detail
        default:
            switch status.executionPlan {
            case .brewCaskAdopt: return Theme.accentBlue
            case .masUpgrade: return Theme.storeIndigo
            case .sparkleDirect: return Theme.caskViolet
            default: return Theme.detail
            }
        }
    }

    private func routeBadgeBackground(for status: SoftwareUpdateStatus) -> Color {
        switch status {
        case .pinned: return Theme.brewAmber.opacity(0.13)
        case .ignored: return Theme.field
        default:
            switch status.executionPlan {
            case .brewCaskAdopt: return Theme.accentBlue.opacity(0.12)
            case .masUpgrade: return Theme.storeIndigo.opacity(0.12)
            case .sparkleDirect: return Theme.caskViolet.opacity(0.12)
            default: return Theme.field
            }
        }
    }

    private func routeBadgeHelp(for status: SoftwareUpdateStatus) -> String {
        switch status.executionPlan {
        case .brewCaskAdopt(let token, _, _):
            return "路线 A：匹配官方 Homebrew Cask (\(token))，二次确认后一键安装新版并纳管"
        case .masUpgrade(let appID):
            return "通过本机 mas CLI 直接升级 App Store 应用（ID: \(appID)）"
        case .sparkleDirect:
            return "路线 B：通过 Sparkle Appcast 下载并校验签名后直接原子替换"
        default:
            return status.channel.displayName
        }
    }

    private func actionButtonTitle(for channel: UpdateCheckChannel, execution: UpdateExecutionPlan) -> String {
        switch execution {
        case .brewUpgrade: "更新"
        case .brewCaskAdopt: "纳管更新"
        case .masUpgrade: "一键更新"
        case .sparkleDirect: "直接更新"
        case .openExternal: channel == .appStore ? "打开更新 ↗" : "前往下载 ↗"
        }
    }

    private func detailSubtitle(for item: SoftwareItem, status: SoftwareUpdateStatus) -> String {
        if let token = item.brewToken {
            return "\(item.sourceTitle) · \(token)"
        }
        switch status.executionPlan {
        case .brewCaskAdopt(let token, _, _): return "\(item.sourceTitle) · 路线 A 纳管 (\(token))"
        case .masUpgrade(let appID): return "\(item.sourceTitle) · mas ID \(appID)"
        case .sparkleDirect: return "\(item.sourceTitle) · 路线 B Sparkle 验签直装"
        default: return item.sourceTitle
        }
    }

    private func releaseNotesText(for item: SoftwareItem, status: SoftwareUpdateStatus) -> String {
        switch status {
        case .updateAvailable(let latest, let ch, let notes, _, _, let execution):
            let routeNote: String = switch execution {
            case .brewUpgrade(let token, let isCask):
                isCask
                    ? "通过 Homebrew Cask (\(token)) 升级至 \(latest)，自动保留你的个人配置与用户数据。"
                    : "通过 Homebrew Formula (\(token)) 升级 CLI 工具至 \(latest)。"
            case .brewCaskAdopt(let token, _, _):
                "路线 A：已精确匹配 Homebrew 官方 Cask (\(token))。二次确认后将下载并覆盖安装新版 \(latest)，同时纳入 Homebrew 管理以便后续一键升级，完整保留个人数据。"
            case .masUpgrade(let appID):
                "通过本机 mas CLI 直接升级 App Store 应用（ID: \(appID)）至 \(latest)。"
            case .sparkleDirect:
                "路线 B：将从 Sparkle 官方源下载新版 \(latest)，验证 Ed25519 / macOS 开发者代码签名后原子替换，旧版本自动移入废纸篓，失败可自动回滚。"
            case .openExternal:
                ch == .appStore
                    ? "App Store 已发布 \(latest) 版本；可打开商店更新，或安装 mas CLI 开启应用内一键升级。"
                    : "检测到官方新版本 \(latest)，可打开官方发布页或在应用内完成更新。"
            }
            if let notes, !notes.isEmpty {
                return "\(notes)\n\n\(routeNote)"
            }
            return routeNote
        case .upToDate(_, _, let note, let adoptable):
            if let adoptable {
                return "当前已是最新版本。检测到官方 Homebrew Cask（\(adoptable)）匹配，点击「无痛纳管」可通过 --adopt 纳入统一管理。"
            }
            return note ?? "当前已安装最新版本，无需更新。"
        case .pinned(let latest, _, let token, _):
            return "已通过 brew pin 锁定 \(token)\(latest.map { "（上游最新 \($0)）" } ?? "")。解除锁定后才会恢复常规升级提示。"
        case .ignored(_, _, let rule):
            return "\(rule.displaySummary)。你可以随时点击「恢复提醒」重新纳入更新检测。"
        case .unsupported(let reason):
            return reason
        case .systemManaged:
            return "macOS 系统自带应用随「系统设置 › 软件更新」统一维护。"
        default:
            return "点击右上角「重新检查更新」获取最新版本号与更新日志。"
        }
    }

    // MARK: - Sticky Bottom Batch Action Bar

    private var bottomBatchUpgradeBar: some View {
        let count = selectedUpgradable.count
        let brewManaged = selectedUpgradable.filter {
            if case .brewUpgrade = store.updateStatus(for: $0).executionPlan { return true }
            return false
        }.count
        let adoptCount = selectedUpgradable.filter { store.updateStatus(for: $0).executionPlan.isRouteABrewAdopt }.count
        let sparkleCount = selectedUpgradable.filter { store.updateStatus(for: $0).executionPlan.isRouteBSparkleDirect }.count
        let masCount = selectedUpgradable.filter { store.updateStatus(for: $0).executionPlan.isMasUpgrade }.count

        var breakdownParts: [String] = []
        if brewManaged > 0 { breakdownParts.append("\(brewManaged) Brew") }
        if masCount > 0 { breakdownParts.append("\(masCount) App Store") }
        if adoptCount > 0 { breakdownParts.append("\(adoptCount) Brew 纳管") }
        if sparkleCount > 0 { breakdownParts.append("\(sparkleCount) Sparkle 直装") }
        let breakdownSuffix = breakdownParts.isEmpty ? "" : "（\(breakdownParts.joined(separator: " · "))）"

        return HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 3) {
                Text("已选 \(count) 项支持一键升级\(breakdownSuffix)")
                    .font(.system(size: 12.5, weight: .semibold).monospacedDigit())
                HStack(spacing: 12) {
                    if store.isHomebrewInstalled {
                        Toggle("更新后自动清理下载缓存", isOn: $store.autoCleanBrewCacheAfterUpgrade)
                            .toggleStyle(.checkbox)
                            .font(.system(size: 11.5))
                            .foregroundStyle(Theme.detail)
                            .help("每次升级成功后自动运行 brew cleanup -s 清理本次升级产生的旧缓存包")
                    } else {
                        Text("本机未安装 Homebrew，独立应用将直接通过 Sparkle 验签更新（路线 B）")
                            .font(.system(size: 11.5))
                            .foregroundStyle(Theme.detail)
                    }
                }
            }

            Spacer()

            if !store.isMasInstalled && store.isHomebrewInstalled {
                Button("安装 mas CLI") {
                    store.requestInstallMasCLI()
                }
                .buttonStyle(MacButtonStyle(.secondary))
                .disabled(store.isUpgrading)
                .help("通过 Homebrew 安装 mas CLI 后，支持在应用内直接一键升级 App Store 软件")
            } else {
                Button("打开 App Store 更新页") {
                    if let url = URL(string: "macappstore://showUpdatesPage") {
                        MacOSHostServices.openExternalURL(url)
                    }
                }
                .buttonStyle(MacButtonStyle(.secondary))
            }

            Button {
                store.requestUpgradeConfirmation(for: selectedUpgradable)
            } label: {
                if store.isUpgrading {
                    let activeStep = min(store.upgradeCompletedCount + 1, max(store.upgradeTotalCount, 1))
                    Text("正在升级 (\(activeStep)/\(max(store.upgradeTotalCount, 1)))…")
                } else {
                    Text("升级所选 (\(count))…")
                }
            }
            .buttonStyle(MacButtonStyle(.primary))
            .disabled(count == 0 || store.isUpgrading)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .macGlassPanel(cornerRadius: 16)
    }
}
