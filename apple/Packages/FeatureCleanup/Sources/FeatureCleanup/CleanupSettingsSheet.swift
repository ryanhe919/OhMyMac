import AppKit
import OhMyMacCore
import OhMyMacUI
import SwiftUI

public struct CleanupSettingsSheet: View {
    @State private var draft: CleanupConfig
    private let onSave: (CleanupConfig) -> Void
    private let onReset: () -> Void
    private let onCancel: () -> Void

    public init(
        initialConfig: CleanupConfig,
        onSave: @escaping (CleanupConfig) -> Void,
        onReset: @escaping () -> Void,
        onCancel: @escaping () -> Void
    ) {
        _draft = State(initialValue: initialConfig)
        self.onSave = onSave
        self.onReset = onReset
        self.onCancel = onCancel
    }

    public var body: some View {
        ZStack {
            UnifiedAppBackdrop()

            VStack(spacing: 0) {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("深度清理扫描设置")
                            .font(.system(size: 17, weight: .semibold, design: .rounded))
                        Text("配置休眠项目阈值、自定义扫描文件夹、启用的策略与永久忽略名单。")
                            .font(.system(size: 12))
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    GlassBubbleButton(systemImage: "xmark", tooltip: "关闭", fixedWidth: 28, action: onCancel)
                }
                .padding(.horizontal, 20)
                .padding(.top, 18)
                .padding(.bottom, 12)

                OhMyMacScrollView {
                    VStack(alignment: .leading, spacing: 14) {
                        thresholdsCard
                        projectRootsCard
                        scanDirectoriesCard
                        categoriesCard
                        ignoredPathsCard
                    }
                    .padding(.horizontal, 20)
                    .padding(.bottom, 16)
                }

                HStack(spacing: 10) {
                    GlassBubbleButton("恢复默认", systemImage: "arrow.counterclockwise") {
                        draft = CleanupConfig()
                        onReset()
                    }
                    Spacer()
                    GlassBubbleButton("取消", systemImage: "xmark", action: onCancel)
                    GlassBubbleButton(
                        "保存设置",
                        systemImage: "checkmark",
                        tint: OhMyMacTheme.accentBlue,
                        isProminent: true
                    ) {
                        onSave(draft)
                    }
                }
                .padding(.horizontal, 20)
                .padding(.vertical, 14)
            }
        }
    }

    // MARK: - Thresholds

    private var thresholdsCard: some View {
        GlassSurfaceCard(padding: 14, cornerRadius: 15) {
            VStack(alignment: .leading, spacing: 12) {
                Text("时间与体积阈值")
                    .font(.system(size: 13.5, weight: .semibold))

                thresholdRow(
                    title: "休眠项目闲置天数",
                    subtitle: "源码与 Git 超过该天数未修改时建议清理依赖/构建物",
                    valueText: "\(draft.staleProjectDays) 天"
                ) {
                    HStack(spacing: 5) {
                        ForEach([14, 30, 60, 90, 180], id: \.self) { days in
                            presetChip(
                                "\(days)天",
                                isSelected: draft.staleProjectDays == UInt32(days)
                            ) {
                                draft.staleProjectDays = UInt32(days)
                            }
                        }
                    }
                }

                thresholdRow(
                    title: "重复文件最小体积",
                    subtitle: "低于该体积的小文件不参与全量哈希比对",
                    valueText: "\(max(draft.duplicateMinBytes / 1_048_576, 1)) MB"
                ) {
                    HStack(spacing: 5) {
                        ForEach([1, 5, 10, 50], id: \.self) { mb in
                            presetChip(
                                "\(mb) MB",
                                isSelected: draft.duplicateMinBytes == UInt64(mb) * 1_048_576
                            ) {
                                draft.duplicateMinBytes = UInt64(mb) * 1_048_576
                            }
                        }
                    }
                }

                thresholdRow(
                    title: "Docker 镜像/容器闲置天数",
                    subtitle: "悬空镜像立即识别，带标签无依赖镜像需超过该天数",
                    valueText: "\(draft.dockerUnusedDays) 天"
                ) {
                    HStack(spacing: 5) {
                        ForEach([14, 30, 60, 90], id: \.self) { days in
                            presetChip(
                                "\(days)天",
                                isSelected: draft.dockerUnusedDays == UInt32(days)
                            ) {
                                draft.dockerUnusedDays = UInt32(days)
                            }
                        }
                    }
                }

                thresholdRow(
                    title: "大文件雷达最小体积",
                    subtitle: "单文件超过该体积且长期未修改时列出提醒",
                    valueText: draft.largeFileMinBytes >= 1_073_741_824
                        ? "\(draft.largeFileMinBytes / 1_073_741_824) GB"
                        : "\(draft.largeFileMinBytes / 1_048_576) MB"
                ) {
                    HStack(spacing: 5) {
                        ForEach([(200, "200 MB"), (500, "500 MB"), (1024, "1 GB")], id: \.0) { mb, label in
                            presetChip(
                                label,
                                isSelected: draft.largeFileMinBytes == UInt64(mb) * 1_048_576
                            ) {
                                draft.largeFileMinBytes = UInt64(mb) * 1_048_576
                            }
                        }
                    }
                }

                thresholdRow(
                    title: "大文件未修改天数",
                    subtitle: "结合上方体积阈值共同筛选长期未动的大文件",
                    valueText: "\(draft.largeFileInactiveDays) 天"
                ) {
                    HStack(spacing: 5) {
                        ForEach([30, 60, 90, 180], id: \.self) { days in
                            presetChip(
                                "\(days)天",
                                isSelected: draft.largeFileInactiveDays == UInt32(days)
                            ) {
                                draft.largeFileInactiveDays = UInt32(days)
                            }
                        }
                    }
                }

                thresholdRow(
                    title: "Xcode DerivedData 闲置天数",
                    subtitle: "超过该天数的项目 DerivedData 标记为安全推荐",
                    valueText: "\(draft.xcodeDerivedDataDays) 天"
                ) {
                    HStack(spacing: 5) {
                        ForEach([7, 14, 30, 60], id: \.self) { days in
                            presetChip(
                                "\(days)天",
                                isSelected: draft.xcodeDerivedDataDays == UInt32(days)
                            ) {
                                draft.xcodeDerivedDataDays = UInt32(days)
                            }
                        }
                    }
                }
            }
        }
    }

    // MARK: - Project Roots

    private var projectRootsCard: some View {
        GlassSurfaceCard(padding: 14, cornerRadius: 15) {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("休眠项目代码目录")
                            .font(.system(size: 13.5, weight: .semibold))
                        Text("扫描 Python / Node / Rust / Swift / Java / Flutter 等项目依赖与构建目录")
                            .font(.system(size: 11.5))
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    GlassBubbleButton("添加目录", systemImage: "folder.badge.plus", tint: OhMyMacTheme.accentBlue) {
                        if let chosen = pickFolder(prompt: "选择代码项目根目录") {
                            if !draft.projectRoots.contains(chosen) {
                                draft.projectRoots.append(chosen)
                            }
                        }
                    }
                }

                Toggle(isOn: $draft.autoDetectProjectRoots) {
                    Text(verbatim: "自动探测常见代码目录（~/Projects、~/Code、~/Workspace、~/Developer 等）")
                        .font(.system(size: 12))
                }

                if draft.projectRoots.isEmpty {
                    Text("尚未添加额外自定义代码目录（开启上方自动探测即可覆盖常见代码目录）。")
                        .font(.system(size: 11.5))
                        .foregroundStyle(.secondary)
                } else {
                    directoryChipList(paths: draft.projectRoots) { path in
                        draft.projectRoots.removeAll { $0 == path }
                    }
                }
            }
        }
    }

    // MARK: - Duplicate / Installer / Large File Directories

    private var scanDirectoriesCard: some View {
        GlassSurfaceCard(padding: 14, cornerRadius: 15) {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("深度检测文件夹（重复文件 / 安装包 / 大文件雷达）")
                            .font(.system(size: 13.5, weight: .semibold))
                        Text("默认扫描 Documents 与 Downloads，可自由添加 Desktop、外置磁盘或归档目录。")
                            .font(.system(size: 11.5))
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    GlassBubbleButton("添加文件夹", systemImage: "folder.badge.plus", tint: OhMyMacTheme.brewAmber) {
                        if let chosen = pickFolder(prompt: "选择要深度检测的文件夹") {
                            if !draft.scanDirectories.contains(chosen) {
                                draft.scanDirectories.append(chosen)
                            }
                        }
                    }
                }

                if draft.scanDirectories.isEmpty {
                    Text("当前未配置任何深度检测目录，请点击右上角「添加文件夹」。")
                        .font(.system(size: 11.5))
                        .foregroundStyle(OhMyMacTheme.brewAmber)
                } else {
                    directoryChipList(paths: draft.scanDirectories) { path in
                        draft.scanDirectories.removeAll { $0 == path }
                    }
                }
            }
        }
    }

    // MARK: - Categories Toggle Grid

    private var categoriesCard: some View {
        GlassSurfaceCard(padding: 14, cornerRadius: 15) {
            VStack(alignment: .leading, spacing: 10) {
                Text("启用的清理策略（\(draft.enabledCategories.count) / \(CleanupCategory.allCases.count)）")
                    .font(.system(size: 13.5, weight: .semibold))

                LazyVGrid(
                    columns: [GridItem(.flexible(), spacing: 10), GridItem(.flexible(), spacing: 10)],
                    spacing: 8
                ) {
                    ForEach(CleanupCategory.allCases) { category in
                        let binding = Binding<Bool>(
                            get: { draft.enabledCategories.contains(category) },
                            set: { enabled in
                                if enabled {
                                    if !draft.enabledCategories.contains(category) {
                                        draft.enabledCategories.append(category)
                                    }
                                } else {
                                    draft.enabledCategories.removeAll { $0 == category }
                                }
                            }
                        )
                        Toggle(isOn: binding) {
                            HStack(spacing: 6) {
                                Image(systemName: category.systemImage)
                                    .font(.system(size: 12))
                                    .foregroundStyle(cleanupCategoryTint(category))
                                    .frame(width: 16)
                                Text(category.fullTitle)
                                    .font(.system(size: 12))
                                    .lineLimit(1)
                            }
                        }
                        .toggleStyle(.checkbox)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
            }
        }
    }

    // MARK: - Ignore List

    private var ignoredPathsCard: some View {
        GlassSurfaceCard(padding: 14, cornerRadius: 15) {
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Text("永久忽略名单（\(draft.ignoredPaths.count)）")
                        .font(.system(size: 13.5, weight: .semibold))
                    Spacer()
                    if !draft.ignoredPaths.isEmpty {
                        Button("清空忽略名单") {
                            draft.ignoredPaths.removeAll()
                        }
                        .buttonStyle(.plain)
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundStyle(OhMyMacTheme.dangerCoral)
                    }
                }

                if draft.ignoredPaths.isEmpty {
                    Text("暂无忽略项。在扫描结果任意条目的详情面板或右键菜单中可将其加入永久忽略名单。")
                        .font(.system(size: 11.5))
                        .foregroundStyle(.secondary)
                } else {
                    directoryChipList(paths: draft.ignoredPaths) { path in
                        draft.ignoredPaths.removeAll { $0 == path }
                    }
                }
            }
        }
    }

    // MARK: - Reusable Row Builders

    private func thresholdRow<Controls: View>(
        title: String,
        subtitle: String,
        valueText: String,
        @ViewBuilder controls: () -> Controls
    ) -> some View {
        HStack(alignment: .center, spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(title)
                        .font(.system(size: 12.5, weight: .medium))
                    Text(valueText)
                        .font(.system(size: 11, weight: .semibold, design: .monospaced))
                        .foregroundStyle(OhMyMacTheme.accentBlue)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 1.5)
                        .background(OhMyMacTheme.accentBlue.opacity(0.12), in: Capsule())
                }
                Text(subtitle)
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
            }
            Spacer(minLength: 8)
            controls()
        }
    }

    private func presetChip(_ label: String, isSelected: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(label)
                .font(.system(size: 11, weight: isSelected ? .semibold : .medium))
                .lineLimit(1)
                .fixedSize()
                .foregroundStyle(isSelected ? OhMyMacTheme.accentBlue : .secondary)
                .padding(.horizontal, 8)
                .padding(.vertical, 4)
                .background(
                    isSelected ? OhMyMacTheme.accentBlue.opacity(0.16) : Color.primary.opacity(0.055),
                    in: Capsule()
                )
        }
        .buttonStyle(.plain)
    }

    private func directoryChipList(paths: [String], onRemove: @escaping (String) -> Void) -> some View {
        VStack(spacing: 5) {
            ForEach(paths, id: \.self) { path in
                HStack(spacing: 8) {
                    Image(systemName: "folder")
                        .font(.system(size: 11.5))
                        .foregroundStyle(.secondary)
                    TruncatedTooltipText(
                        path,
                        font: .system(size: 11.5, design: .monospaced),
                        color: .primary,
                        truncationMode: .middle
                    )
                    Spacer()
                    Button {
                        onRemove(path)
                    } label: {
                        Image(systemName: "minus.circle.fill")
                            .font(.system(size: 13))
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                    .help("移除此路径")
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
                .background(Color.primary.opacity(0.045), in: RoundedRectangle(cornerRadius: 9, style: .continuous))
            }
        }
    }

    @MainActor
    private func pickFolder(prompt: String) -> String? {
        let panel = NSOpenPanel()
        panel.title = prompt
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = false
        panel.canCreateDirectories = false
        guard panel.runModal() == .OK, let url = panel.url else { return nil }
        return url.path
    }
}
