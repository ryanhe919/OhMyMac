import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

public struct FloatingSoftwareInspector: View {
    public let item: SoftwareItem
    private let store: SoftwareStore?
    public let onClose: () -> Void
    @Environment(\.colorScheme) private var scheme
    @Environment(\.macLayout) private var layout

    public init(item: SoftwareItem, store: SoftwareStore? = nil, onClose: @escaping () -> Void) {
        self.item = item
        self.store = store
        self.onClose = onClose
    }

    public var body: some View {
        ZStack(alignment: .trailing) {
            Theme.veil.opacity(scheme == .dark ? 0.53 : 0.28)
                .contentShape(Rectangle())
                .onTapGesture(perform: onClose)
                .accessibilityHidden(true)
            SoftwareInspector(item: item, store: store, onClose: onClose)
                .frame(width: layout.inspector)
                .shadow(color: .black.opacity(0.20), radius: 22, y: 9)
                .padding(8)
        }
        .accessibilityElement(children: .contain)
        .accessibilityAddTraits(.isModal)
    }
}

struct SoftwareInspector: View {
    let item: SoftwareItem
    let store: SoftwareStore?
    let onClose: () -> Void

    @Environment(\.macLayout) private var layout
    @Environment(\.colorScheme) private var scheme
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @State private var copied = false
    @FocusState private var closeFocused: Bool

    private var breakdown: AppStorageBreakdown? {
        store?.breakdowns[item.id]
    }

    private var isLoadingBreakdown: Bool {
        store?.loadingBreakdownIDs.contains(item.id) ?? false
    }

    private var launchItems: [LaunchItemRecord] {
        store?.launchItemsByAppID[item.id] ?? []
    }

    private var isLoadingLaunchItems: Bool {
        store?.loadingLaunchItemsIDs.contains(item.id) ?? false
    }

    private var tccResult: TccInspectionResult? {
        store?.tccResultsByAppID[item.id]
    }

    private var isLoadingTcc: Bool {
        store?.loadingTccIDs.contains(item.id) ?? false
    }

    private var updateStatus: SoftwareUpdateStatus {
        store?.updateStatus(for: item) ?? (item.source == .system ? .systemManaged : .unchecked)
    }

    private var isRunning: Bool {
        store?.isRunning(item) ?? false
    }

    private var safeCacheArtifacts: [AssociatedArtifact] {
        breakdown?.artifacts.filter { $0.safeToClean && $0.confidence == .exact } ?? []
    }

    private var safeCacheBytes: UInt64 {
        safeCacheArtifacts.reduce(0) { $0 &+ ($1.sizeBytes ?? 0) }
    }

    var body: some View {
        let dockedShape = RoundedRectangle(cornerRadius: 26, style: .continuous)
        VStack(spacing: 0) {
            OhMyMacScrollView(trailingInset: 0) {
                VStack(spacing: 0) {
                    identity
                    inspectorModePills
                        .padding(.bottom, 12)
                    storageBreakdownCard
                        .padding(.bottom, 10)
                    MacRule()
                    VStack(spacing: 0) {
                        pair("架构", item.architecture == .unknown ? "未知" : item.architecture.displayName)
                        if let identifier = item.bundleID {
                            pair("Bundle ID", identifier, technical: true)
                        }
                        if let token = item.brewToken {
                            pair("Brew 标识", token, technical: true)
                        }
                        pair("最近打开", item.relativeLastUsedTitle)
                        pair("运行状态", isRunning ? "运行中" : "未运行", highlight: isRunning ? Theme.safeEmerald : nil)
                        pair("安全策略", item.isProtected ? "受系统保护" : "废纸篓优先", locked: item.isProtected)
                    }
                    .padding(.vertical, 8)
                    MacRule()
                    if item.source != .homebrewFormula {
                        governanceSection
                        MacRule()
                    }
                    installationPath
                }
                .padding(.horizontal, 18)
            }
            .id(item.id)

            bottomActionStack
                .padding(.horizontal, 14)
                .padding(.top, 8)
                .padding(.bottom, layout.short ? 12 : 14)
        }
        .background {
            if layout.floatingInspector {
                if #available(macOS 26.0, *) {
                    let shape = ConcentricRectangle(corners: .concentric(minimum: .fixed(12)), isUniform: true)
                    if reduceTransparency {
                        shape.fill(Theme.panel)
                    } else {
                        ZStack {
                            shape.fill(.regularMaterial)
                            shape.fill(Theme.panel.opacity(scheme == .dark ? 0.68 : 0.72))
                        }
                    }
                } else {
                    let shape = RoundedRectangle(cornerRadius: 12, style: .continuous)
                    if reduceTransparency {
                        shape.fill(Theme.panel)
                    } else {
                        ZStack {
                            shape.fill(.regularMaterial)
                            shape.fill(Theme.panel.opacity(scheme == .dark ? 0.68 : 0.72))
                        }
                    }
                }
            } else {
                if reduceTransparency {
                    dockedShape.fill(Theme.soft)
                } else {
                    ZStack {
                        dockedShape.fill(.thinMaterial)
                        dockedShape.fill(Theme.soft.opacity(scheme == .dark ? 0.78 : 0.82))
                    }
                }
            }
        }
        .modifier(InspectorBorderAndClip(floating: layout.floatingInspector, dockedShape: dockedShape))
        .overlay(alignment: .topTrailing) {
            MacIconButton("关闭详情", symbol: "xmark", style: .close, action: onClose)
                .keyboardShortcut(.cancelAction)
                .focused($closeFocused)
                .padding(13)
        }
        .onAppear { if layout.floatingInspector { closeFocused = true } }
        .onChange(of: item.id) { copied = false }
        .task(id: item.id) {
            if let store {
                await store.loadBreakdown(for: item)
                if item.source != .homebrewFormula {
                    await store.loadGovernance(for: item)
                }
            }
        }
        .task(id: copied) {
            guard copied else { return }
            try? await Task.sleep(for: .seconds(1.5))
            if !Task.isCancelled { copied = false }
        }
    }

    // MARK: - Hero Header

    private var identity: some View {
        VStack(spacing: 0) {
            SoftwareIcon(item: item, size: layout.short ? 58 : 66)
                .shadow(color: .blue.opacity(0.18), radius: 10, y: 7)
                .padding(.bottom, 5)

            Text(item.name)
                .font(.system(size: 18, weight: .semibold))
                .tracking(-0.35).multilineTextAlignment(.center)
                .lineLimit(2).truncationMode(.tail)
                .frame(maxWidth: 224)
                .help(item.name)

            Text("v\(item.version ?? "未知") · \(item.sourceTitle)")
                .font(.system(size: 12))
                .foregroundStyle(Theme.detail)
                .lineLimit(1).truncationMode(.middle)
                .padding(.top, 3)

            if case .updateAvailable(let latest, _, _, _, _, _) = updateStatus {
                HStack(spacing: 4) {
                    Image(systemName: "arrow.down.circle.fill")
                        .font(.system(size: 11))
                    Text("发现新版本 \(latest)")
                        .font(.system(size: 11.5, weight: .semibold).monospacedDigit())
                }
                .foregroundStyle(Theme.accentBlue)
                .padding(.horizontal, 10)
                .padding(.vertical, 4)
                .background(Theme.accentBlue.opacity(0.13), in: Capsule())
                .padding(.top, 8)
            } else if case .pinned = updateStatus {
                HStack(spacing: 4) {
                    Image(systemName: "pin.fill").font(.system(size: 10))
                    Text("已锁定当前版本")
                        .font(.system(size: 11, weight: .semibold))
                }
                .foregroundStyle(Theme.brewAmber)
                .padding(.horizontal, 10)
                .padding(.vertical, 4)
                .background(Theme.brewAmber.opacity(0.13), in: Capsule())
                .padding(.top, 8)
            }
        }
        .padding(.top, layout.short ? 12 : 16)
        .padding(.bottom, 10)
        .frame(maxWidth: .infinity)
        .background {
            RadialGradient(colors: [.blue.opacity(0.15), .clear],
                           center: .init(x: 0.52, y: 0.30), startRadius: 0, endRadius: 130)
        }
    }

    private var inspectorModePills: some View {
        let count = breakdown?.artifacts.count ?? 0
        return HStack(spacing: 3) {
            Text("概览")
                .font(.system(size: 12, weight: .semibold))
                .foregroundStyle(Theme.ink)
                .frame(maxWidth: .infinity, minHeight: 26)
                .background(Theme.paper.opacity(scheme == .dark ? 0.75 : 0.92), in: Capsule())

            Button {
                store?.openDeepFileCleaner(for: item, preset: .cachesOnly)
            } label: {
                HStack(spacing: 4) {
                    Text("关联文件与缓存")
                    if count > 0 {
                        Text("(\(count))")
                            .monospacedDigit()
                    }
                }
                .font(.system(size: 12, weight: .medium))
                .foregroundStyle(Theme.accentBlue)
                .frame(maxWidth: .infinity, minHeight: 26)
                .contentShape(Capsule())
            }
            .buttonStyle(.plain)
            .help("展开所有关联用户目录、容器、日志与缓存")
        }
        .padding(3)
        .background(Theme.field.opacity(0.7), in: Capsule())
    }

    // MARK: - Storage Composition Bar

    private var storageBreakdownCard: some View {
        let binary = breakdown?.binaryBytes ?? (item.diskBytes ?? 0)
        let data = breakdown?.userDataBytes ?? 0
        let cache = breakdown?.cacheBytes ?? 0
        let total = binary &+ data &+ cache &+ (breakdown?.otherBytes ?? 0)

        return VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text("存储构成")
                    .font(.system(size: 11.5, weight: .medium))
                    .foregroundStyle(Theme.detail)
                Spacer()
                if isLoadingBreakdown {
                    ProgressView().controlSize(.mini)
                } else {
                    Text("总占用 \(ByteCountFormatter.string(fromByteCount: Int64(clamping: total), countStyle: .file))")
                        .font(.system(size: 11.5, weight: .semibold).monospacedDigit())
                }
            }

            StorageCompositionBar(
                segments: [
                    .init(id: "bin", label: "本体", bytes: binary, color: Theme.primaryButton),
                    .init(id: "data", label: "数据", bytes: data, color: Theme.storeIndigo),
                    .init(id: "cache", label: "缓存", bytes: cache, color: Theme.safeEmerald),
                ],
                showLegend: true
            )
        }
    }

    // MARK: - Top 2: Background Launch Items & Privacy Permissions Governance

    private var governanceSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            // 1. Background LaunchAgents / Daemons / LoginItems
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Label("后台启动项", systemImage: "bolt.circle")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(Theme.ink)
                    Spacer()
                    if isLoadingLaunchItems {
                        ProgressView().controlSize(.mini)
                    } else {
                        Text("\(launchItems.count) 项")
                            .font(.system(size: 11).monospacedDigit())
                            .foregroundStyle(Theme.detail)
                    }
                }

                if launchItems.isEmpty && !isLoadingLaunchItems {
                    Text("未检测到关联的 LaunchAgent / Daemon 或内嵌登录项")
                        .font(.system(size: 11))
                        .foregroundStyle(Theme.detail)
                } else {
                    VStack(spacing: 6) {
                        ForEach(launchItems) { record in
                            launchItemRow(record)
                        }
                    }
                }
            }

            // 2. TCC Privacy Permissions (Read-Only Inspector + Deep Links + Confirmed Reset)
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Label("隐私权限 (TCC)", systemImage: "hand.raised")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(Theme.ink)
                    Spacer()
                    if isLoadingTcc {
                        ProgressView().controlSize(.mini)
                    } else if let perms = tccResult?.permissions {
                        Text("\(perms.count) 项")
                            .font(.system(size: 11).monospacedDigit())
                            .foregroundStyle(Theme.detail)
                    }
                }

                if let tccResult {
                    if !tccResult.permissions.isEmpty {
                        VStack(spacing: 5) {
                            ForEach(tccResult.permissions) { perm in
                                tccRow(perm)
                            }
                        }
                    } else if tccResult.isPartiallyRestricted {
                        Text("部分系统级隐私记录需授予 OhMyMac「完全磁盘访问权限」后方可读取。")
                            .font(.system(size: 11))
                            .foregroundStyle(Theme.brewAmber)
                            .fixedSize(horizontal: false, vertical: true)
                    } else {
                        Text("未在系统 TCC 隐私数据库中发现该应用的已授权记录")
                            .font(.system(size: 11))
                            .foregroundStyle(Theme.detail)
                    }

                    if !tccResult.permissions.isEmpty && tccResult.isPartiallyRestricted {
                        Text("注：系统级 TCC.db 受限，当前仅展示可读取权限。")
                            .font(.system(size: 10.5))
                            .foregroundStyle(Theme.detail)
                    }
                }
            }
        }
        .padding(.vertical, 10)
    }

    private func launchItemRow(_ record: LaunchItemRecord) -> some View {
        let isEnabled = !record.isDisabled
        return HStack(spacing: 7) {
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 4) {
                    Circle()
                        .fill(record.isLoaded ? Theme.safeEmerald : (record.isDisabled ? Theme.detail.opacity(0.4) : Theme.brewAmber))
                        .frame(width: 6, height: 6)
                    Text(record.label)
                        .font(.system(size: 11, design: .monospaced))
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .help("\(record.label)\n\(record.plistPath)")
                }
                Text("\(record.scope.displayName)\(record.isLoaded ? " · 运行中" : (record.isDisabled ? " · 已停用" : " · 未加载"))")
                    .font(.system(size: 10))
                    .foregroundStyle(Theme.detail)
            }
            .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

            if record.scope != .loginItem, let store {
                Button(isEnabled ? "停用" : "启用") {
                    store.requestToggleLaunchItem(app: item, record: record, enabled: !isEnabled)
                }
                .buttonStyle(.plain)
                .font(.system(size: 10.5, weight: .semibold))
                .foregroundStyle(isEnabled ? Theme.dangerCoral : Theme.accentBlue)
                .padding(.horizontal, 7)
                .padding(.vertical, 3)
                .background((isEnabled ? Theme.dangerCoral : Theme.accentBlue).opacity(0.11), in: Capsule())
                .disabled(store.isExecutingGovernanceAction)
                .help("需二次确认后调用 launchctl \(isEnabled ? "停用" : "启用")该后台服务")
            } else {
                Button("定位") {
                    MacOSHostServices.revealInFinder(path: record.plistPath)
                }
                .buttonStyle(.plain)
                .font(.system(size: 10.5, weight: .medium))
                .foregroundStyle(Theme.accentBlue)
            }
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 6)
        .background(Theme.field.opacity(0.65), in: RoundedRectangle(cornerRadius: 9, style: .continuous))
    }

    private func tccRow(_ perm: TccPermissionRecord) -> some View {
        HStack(spacing: 7) {
            Image(systemName: perm.symbolName)
                .font(.system(size: 11))
                .foregroundStyle(perm.allowed ? Theme.safeEmerald : Theme.detail)
                .frame(width: 15)

            VStack(alignment: .leading, spacing: 1) {
                Text(perm.displayName)
                    .font(.system(size: 11.5, weight: .medium))
                    .lineLimit(1)
                Text("\(perm.allowed ? "已允许" : "已拒绝") · \(perm.scope.displayName)")
                    .font(.system(size: 10))
                    .foregroundStyle(perm.allowed ? Theme.safeEmerald : Theme.detail)
            }
            .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

            if let url = perm.settingsURL {
                Button {
                    MacOSHostServices.openExternalURL(url)
                } label: {
                    Image(systemName: "gearshape")
                        .font(.system(size: 11))
                        .foregroundStyle(Theme.detail)
                }
                .buttonStyle(.plain)
                .help("在系统设置中打开「\(perm.displayName)」权限面板")
            }

            if perm.tccutilServiceName != nil, let store {
                Button("重置") {
                    store.requestResetTccPermission(app: item, permission: perm)
                }
                .buttonStyle(.plain)
                .font(.system(size: 10.5, weight: .semibold))
                .foregroundStyle(Theme.dangerCoral)
                .padding(.horizontal, 6.5)
                .padding(.vertical, 2.5)
                .background(Theme.dangerCoral.opacity(0.10), in: Capsule())
                .disabled(store.isExecutingGovernanceAction)
                .help("二次确认后调用 tccutil reset 重置此隐私权限")
            }
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 5.5)
        .background(Theme.field.opacity(0.65), in: RoundedRectangle(cornerRadius: 9, style: .continuous))
    }

    private func pair(
        _ title: String,
        _ value: String,
        technical: Bool = false,
        locked: Bool = false,
        highlight: Color? = nil
    ) -> some View {
        let label = Text(title).font(.system(size: 12)).foregroundStyle(Theme.detail).fixedSize()
        let detail = HStack(spacing: 4) {
            if locked { Image(systemName: "lock").font(.system(size: 10.5)) }
            Text(value).textSelection(.enabled).help(value)
                .font(technical ? .system(size: 11.5, design: .monospaced) : .system(size: 12.5, weight: .medium))
                .foregroundStyle(highlight ?? Theme.ink)
        }
        return ViewThatFits(in: .horizontal) {
            HStack(spacing: 10) {
                label
                Spacer(minLength: 0)
                detail.fixedSize()
            }
            VStack(alignment: .leading, spacing: 3) {
                label
                detail.fixedSize(horizontal: false, vertical: true)
            }
            .padding(.vertical, 4)
        }
        .frame(maxWidth: .infinity, minHeight: layout.short ? 24 : 26, alignment: .leading)
    }

    private var installationPath: some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack {
                Text("安装路径").font(.system(size: 12)).foregroundStyle(Theme.detail)
                Spacer()
                MacIconButton(copied ? "已复制" : "复制路径", symbol: copied ? "checkmark" : "doc.on.doc", style: .accessory) {
                    item.copyPath()
                    copied = true
                }
            }
            Text(item.installPath)
                .font(.system(size: 11.5, design: .monospaced))
                .fixedSize(horizontal: false, vertical: true)
                .textSelection(.enabled)
                .help(item.installPath)
                .padding(.horizontal, 10)
                .padding(.vertical, 7)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Theme.field.opacity(0.65), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        }
        .padding(.top, 10)
        .padding(.bottom, 10)
    }

    // MARK: - Bottom Action Stack

    private var bottomActionStack: some View {
        VStack(spacing: 8) {
            if safeCacheBytes > 0, let store {
                let formatted = ByteCountFormatter.string(fromByteCount: Int64(clamping: safeCacheBytes), countStyle: .file)
                Button {
                    store.requestTrash(
                        artifacts: safeCacheArtifacts,
                        title: "清理 \(item.name) 缓存",
                        subtitle: "仅移除安全缓存与运行日志，完整保留应用本体与个人配置",
                        isDestructiveUninstall: false,
                        relatedApps: [item]
                    )
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: "sparkles")
                        Text("清理缓存 · 释放 \(formatted)")
                    }
                }
                .buttonStyle(MacButtonStyle(.primary, wide: true))
            } else {
                Button {
                    MacOSHostServices.revealInFinder(path: item.installPath)
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: "folder")
                        Text("在 Finder 中显示")
                    }
                }
                .buttonStyle(MacButtonStyle(.primary, wide: true))
            }

            HStack(spacing: 8) {
                if case .updateAvailable(_, _, _, _, let url, let execution) = updateStatus {
                    Button {
                        if execution.supportsInAppUpgrade, let store {
                            store.focusedUpdateAppID = item.id
                            store.requestUpgradeConfirmation(for: [item])
                        } else if let url {
                            MacOSHostServices.openExternalURL(url)
                        } else {
                            store?.focusedUpdateAppID = item.id
                            store?.mode = .updates
                        }
                    } label: {
                        let buttonTitle: String = switch execution {
                        case .brewUpgrade: "升级…"
                        case .brewCaskAdopt: "纳管更新…"
                        case .masUpgrade: "更新…"
                        case .sparkleDirect: "直接更新…"
                        case .openExternal: "前往更新"
                        }
                        Text(buttonTitle)
                            .font(.system(size: 12, weight: .medium))
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(MacButtonStyle(.secondary, wide: true))
                } else if let adoptToken = updateStatus.adoptableCaskToken, let store, store.isHomebrewInstalled {
                    Button {
                        store.requestAdoptUpToDateCask(for: item, token: adoptToken)
                    } label: {
                        Text("无痛纳管…")
                            .font(.system(size: 12, weight: .medium))
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(MacButtonStyle(.secondary, wide: true))
                    .help("非破坏性纳管至 Homebrew Cask (\(adoptToken))")
                } else {
                    Button {
                        store?.openDeepFileCleaner(for: item, preset: .cachesOnly)
                    } label: {
                        Text("关联目录")
                            .font(.system(size: 12, weight: .medium))
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(MacButtonStyle(.secondary, wide: true))
                }

                Button {
                    MacOSHostServices.revealInFinder(path: item.installPath)
                } label: {
                    Text("在 Finder 显示")
                        .font(.system(size: 12, weight: .medium))
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(MacButtonStyle(.secondary, wide: true))
            }

            if !item.isProtected, let store {
                HStack(spacing: 14) {
                    Button {
                        store.openDeepFileCleaner(for: item, preset: .resetApp)
                    } label: {
                        Text("重置应用…")
                            .font(.system(size: 12, weight: .medium))
                            .foregroundStyle(Theme.brewAmber)
                    }
                    .buttonStyle(.plain)
                    .help("保留应用本体，清除配置/缓存/登录态并刷新 cfprefsd")

                    Text("·").foregroundStyle(Theme.detail)

                    Button {
                        store.openDeepFileCleaner(for: item, preset: .fullUninstall)
                    } label: {
                        Text("彻底卸载…")
                            .font(.system(size: 12, weight: .medium))
                            .foregroundStyle(Theme.dangerCoral)
                    }
                    .buttonStyle(.plain)
                    .help("勾选应用本体与所有精确关联目录，二次确认后移入废纸篓")
                }
                .padding(.top, 2)
            }
        }
    }
}

private struct InspectorBorderAndClip: ViewModifier {
    let floating: Bool
    let dockedShape: RoundedRectangle

    func body(content: Content) -> some View {
        if floating {
            if #available(macOS 26.0, *) {
                let shape = ConcentricRectangle(corners: .concentric(minimum: .fixed(12)), isUniform: true)
                content
                    .clipShape(shape)
                    .overlay(shape.stroke(Theme.edge, lineWidth: 2).clipShape(shape))
            } else {
                let shape = RoundedRectangle(cornerRadius: 12, style: .continuous)
                content
                    .clipShape(shape)
                    .overlay(shape.strokeBorder(Theme.edge, lineWidth: 1))
            }
        } else {
            content
                .clipShape(dockedShape)
                .overlay(dockedShape.strokeBorder(Theme.line, lineWidth: 1))
        }
    }
}
