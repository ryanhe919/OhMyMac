import OhMyMacCore
import OhMyMacUI
import SwiftUI

public struct CleanupConfirmSheet: View {
    @Bindable private var store: CleanupStore
    private let onClose: () -> Void

    @State private var confirmedIrreversible = false
    @State private var executionSummary: CleanupExecutionSummary?

    public init(store: CleanupStore, onClose: @escaping () -> Void) {
        self.store = store
        self.onClose = onClose
    }

    public var body: some View {
        ZStack {
            UnifiedAppBackdrop()

            VStack(spacing: 0) {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(executionSummary == nil ? "确认执行深度清理" : "清理结果报告")
                            .font(.system(size: 17, weight: .semibold, design: .rounded))
                        Text(headerSubtitle)
                            .font(.system(size: 12))
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    GlassBubbleButton(
                        systemImage: "xmark",
                        tooltip: "关闭",
                        isDisabled: store.isExecutingCleanup,
                        fixedWidth: 28,
                        action: onClose
                    )
                }
                .padding(.horizontal, 20)
                .padding(.top, 18)
                .padding(.bottom, 12)

                if let summary = executionSummary {
                    resultContent(summary)
                } else {
                    reviewContent
                }

                footerBar
            }
        }
    }

    private var headerSubtitle: String {
        if let summary = executionSummary {
            return "成功 \(summary.succeededCount) 项，失败 \(summary.failedCount) 项，共释放约 \(formatBytes(summary.freedBytes))"
        }
        return "共选中 \(store.selectedCount) 项，预计释放 \(formatBytes(store.selectedBytes))"
    }

    private var reviewContent: some View {
        let trashItems = store.selectedTrashItems
        let cliItems = store.selectedIrreversibleCLIItems
        let trashBytes = trashItems.reduce(UInt64(0)) { $0 + $1.sizeBytes }
        let cliBytes = cliItems.reduce(UInt64(0)) { $0 + $1.sizeBytes }

        return OhMyMacScrollView {
            VStack(alignment: .leading, spacing: 14) {
                if !trashItems.isEmpty {
                    GlassSurfaceCard(padding: 14, cornerRadius: 15, tint: OhMyMacTheme.safeEmerald) {
                        VStack(alignment: .leading, spacing: 8) {
                            HStack {
                                Label("移入 macOS 废纸篓（可撤销）", systemImage: "trash")
                                    .font(.system(size: 13.5, weight: .semibold))
                                    .foregroundStyle(OhMyMacTheme.safeEmerald)
                                Spacer()
                                Text("\(trashItems.count) 项 · \(formatBytes(trashBytes))")
                                    .font(.system(size: 12, weight: .semibold))
                                    .monospacedDigit()
                            }

                            Text("所有路径均经过 Rust SafetyGuard 校验并调用系统 FileManager.trashItem 移入废纸篓，随时可还原。")
                                .font(.system(size: 11.5))
                                .foregroundStyle(.secondary)

                            VStack(spacing: 4) {
                                ForEach(trashItems.prefix(4)) { item in
                                    compactItemRow(item)
                                }
                                if trashItems.count > 4 {
                                    Text("… 以及另外 \(trashItems.count - 4) 项待移入废纸篓")
                                        .font(.system(size: 11))
                                        .foregroundStyle(.secondary)
                                        .frame(maxWidth: .infinity, alignment: .leading)
                                        .padding(.top, 2)
                                }
                            }
                        }
                    }
                }

                if !cliItems.isEmpty {
                    GlassSurfaceCard(padding: 14, cornerRadius: 15, tint: OhMyMacTheme.dangerCoral) {
                        VStack(alignment: .leading, spacing: 8) {
                            HStack {
                                Label("Docker / Ollama 不可撤销清理", systemImage: "exclamationmark.triangle.fill")
                                    .font(.system(size: 13.5, weight: .semibold))
                                    .foregroundStyle(OhMyMacTheme.dangerCoral)
                                Spacer()
                                Text("\(cliItems.count) 项 · \(formatBytes(cliBytes))")
                                    .font(.system(size: 12, weight: .semibold))
                                    .monospacedDigit()
                            }

                            Text("注意：以下资源通过 Docker / Ollama CLI 直接移除，无法从废纸篓恢复。请尤其核对数据卷（Volume）中不包含未备份数据库。")
                                .font(.system(size: 11.5))
                                .foregroundStyle(.secondary)

                            VStack(spacing: 4) {
                                ForEach(cliItems) { item in
                                    compactItemRow(item)
                                }
                            }

                            Toggle("我已核对以上不可撤销资源，确认立即清理", isOn: $confirmedIrreversible)
                                .toggleStyle(.checkbox)
                                .font(.system(size: 12, weight: .medium))
                                .padding(.top, 4)
                        }
                    }
                }

                if store.isExecutingCleanup {
                    GlassSurfaceCard(padding: 12, cornerRadius: 13, tint: OhMyMacTheme.accentBlue) {
                        HStack(spacing: 10) {
                            ProgressView()
                                .controlSize(.small)
                            Text(store.executionStatusText ?? "正在执行清理...")
                                .font(.system(size: 12.5, weight: .medium))
                                .lineLimit(1)
                            Spacer()
                        }
                    }
                }
            }
            .padding(.horizontal, 20)
            .padding(.bottom, 14)
        }
    }

    private func resultContent(_ summary: CleanupExecutionSummary) -> some View {
        OhMyMacScrollView {
            VStack(alignment: .leading, spacing: 12) {
                GlassSurfaceCard(
                    padding: 14,
                    cornerRadius: 15,
                    tint: summary.failedCount == 0 ? OhMyMacTheme.safeEmerald : OhMyMacTheme.brewAmber
                ) {
                    HStack(spacing: 12) {
                        Image(systemName: summary.failedCount == 0 ? "checkmark.circle.fill" : "exclamationmark.circle.fill")
                            .font(.system(size: 26))
                            .foregroundStyle(summary.failedCount == 0 ? OhMyMacTheme.safeEmerald : OhMyMacTheme.brewAmber)
                        VStack(alignment: .leading, spacing: 3) {
                            Text("已释放约 \(formatBytes(summary.freedBytes))")
                                .font(.system(size: 16, weight: .semibold, design: .rounded))
                            Text("成功 \(summary.succeededCount) 项 · 失败 \(summary.failedCount) 项（废纸篓内文件可在 Finder 确认后清倒）")
                                .font(.system(size: 12))
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                    }
                }

                GlassSurfaceCard(padding: 12, cornerRadius: 14) {
                    VStack(spacing: 6) {
                        ForEach(summary.outcomes) { outcome in
                            HStack(spacing: 8) {
                                Image(systemName: outcome.succeeded ? "checkmark.circle.fill" : "xmark.octagon.fill")
                                    .font(.system(size: 12.5))
                                    .foregroundStyle(outcome.succeeded ? OhMyMacTheme.safeEmerald : OhMyMacTheme.dangerCoral)
                                TruncatedTooltipText(
                                    outcome.message,
                                    font: .system(size: 12),
                                    color: outcome.succeeded ? .primary : OhMyMacTheme.dangerCoral
                                )
                                Spacer()
                                if outcome.reclaimedBytes > 0 {
                                    Text(formatBytes(outcome.reclaimedBytes))
                                        .font(.system(size: 11, weight: .medium))
                                        .monospacedDigit()
                                        .foregroundStyle(.secondary)
                                }
                            }
                            .padding(.vertical, 3)
                        }
                    }
                }
            }
            .padding(.horizontal, 20)
            .padding(.bottom, 14)
        }
    }

    private var footerBar: some View {
        let needsIrreversibleAck = !store.selectedIrreversibleCLIItems.isEmpty
        let canConfirm = !store.isExecutingCleanup
            && store.selectedCount > 0
            && (!needsIrreversibleAck || confirmedIrreversible)

        return HStack(spacing: 10) {
            Spacer()
            if executionSummary != nil {
                GlassBubbleButton(
                    "完成",
                    systemImage: "checkmark",
                    tint: OhMyMacTheme.accentBlue,
                    isProminent: true,
                    action: onClose
                )
            } else {
                GlassBubbleButton(
                    "取消",
                    systemImage: "xmark",
                    isDisabled: store.isExecutingCleanup,
                    action: onClose
                )
                GlassBubbleButton(
                    store.isExecutingCleanup ? "清理中..." : "立即清理",
                    systemImage: "trash",
                    tint: OhMyMacTheme.dangerCoral,
                    isProminent: true,
                    isDisabled: !canConfirm
                ) {
                    Task {
                        let summary = await store.executeSelectedCleanup()
                        executionSummary = summary
                    }
                }
            }
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 14)
    }

    private func compactItemRow(_ item: CleanupItem) -> some View {
        HStack(spacing: 8) {
            Image(systemName: item.category.systemImage)
                .font(.system(size: 11))
                .foregroundStyle(cleanupCategoryTint(item.category))
                .frame(width: 16)
            TruncatedTooltipText(item.title, font: .system(size: 12, weight: .medium))
            Spacer(minLength: 6)
            Text(formatBytes(item.sizeBytes))
                .font(.system(size: 11.5, weight: .medium))
                .monospacedDigit()
                .foregroundStyle(.secondary)
                .fixedSize()
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 5)
        .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
    }
}
