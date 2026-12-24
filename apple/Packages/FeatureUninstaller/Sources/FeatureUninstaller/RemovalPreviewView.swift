import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// A standalone design preview. It has no engine, removal service or filesystem actions.
struct RemovalPreviewSelection {
    enum Example: String, CaseIterable {
        case application = "Xcode.app"
        case cache = "com.apple.dt.Xcode"
        case uncertain = "Xcode Archive Notes"

        var parent: String {
            switch self {
            case .application: "/Applications/"
            case .cache: "~/Library/Caches/"
            case .uncertain: "~/Library/Application Support/"
            }
        }

        var megabytes: Int {
            switch self {
            case .application: 12_800
            case .cache: 240
            case .uncertain: 16
            }
        }
    }

    var selected: Set<Example> = [.application, .cache]
    var megabytes: Int { selected.reduce(0) { $0 + $1.megabytes } }
    var total: String {
        (Double(megabytes) / 1000).formatted(.number.precision(.fractionLength(0...3))) + " GB"
    }
}

public struct RemovalPreviewView: View {
    @Environment(\.dismiss) private var dismiss
    @State private var selection = RemovalPreviewSelection()
    @State private var previewed = false

    public init() {}

    public var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 14) {
                Image(nsImage: AppIconCache.shared.icon(forPath: "/Applications/Xcode.app"))
                    .resizable().frame(width: 54, height: 54)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 5) {
                    Text("确认移入废纸篓").font(.system(size: 19, weight: .semibold))
                    Text("Xcode 与关联文件 · 规划预览，不会执行卸载").foregroundStyle(Theme.detail)
                }
                Spacer()
            }
            MacSectionTitle("已确认关联").padding(.top, 20).padding(.bottom, 10)
            MacGroup {
                option(.application)
                MacRule()
                option(.cache)
            }
            HStack {
                MacSectionTitle("可能相关")
                Text("需手动选择").font(.system(size: 12)).foregroundStyle(Theme.detail)
            }
            .padding(.top, 20).padding(.bottom, 10)
            MacGroup { option(.uncertain) }
            Label("已跳过受保护的系统文件", systemImage: "lock")
                .font(.system(size: 12)).foregroundStyle(Theme.detail)
                .padding(.vertical, 17)
            Spacer(minLength: 5)
            MacRule()
            HStack(spacing: 10) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("已选 \(selection.selected.count) 项 · \(selection.total)").monospacedDigit()
                    Text(previewed ? "演示完成，未移动任何文件。" : "可从废纸篓恢复。")
                        .font(.system(size: 12)).foregroundStyle(Theme.detail)
                }
                Spacer()
                MacControlGroup {
                    HStack(spacing: 10) {
                        Button("取消") { dismiss() }
                            .buttonStyle(MacButtonStyle())
                            .keyboardShortcut(.cancelAction)
                        Button("移入废纸篓") { previewed = true }
                            .buttonStyle(MacButtonStyle(.destructive))
                            .disabled(selection.selected.isEmpty)
                            .accessibilityHint("仅显示模拟结果，不会移动文件")
                    }
                }
            }
            .padding(.top, 15)
        }
        .padding(.horizontal, 26).padding(.top, 24).padding(.bottom, 20)
        .frame(width: 570, height: 484)
        .macSheetSurface()
        .overlay(alignment: .topTrailing) {
            MacIconButton("关闭预览", symbol: "xmark", style: .close) { dismiss() }.padding(14)
        }
    }

    private func option(_ example: RemovalPreviewSelection.Example) -> some View {
        Toggle(isOn: Binding(
            get: { selection.selected.contains(example) },
            set: { checked in
                if checked { selection.selected.insert(example) } else { selection.selected.remove(example) }
                previewed = false
            }
        )) {
            HStack {
                VStack(alignment: .leading, spacing: 4) {
                    Text(example.rawValue).fontWeight(.medium)
                    Text(example.parent).font(.system(size: 12, design: .monospaced)).foregroundStyle(Theme.detail)
                }
                Spacer()
                Text(example == .application ? "12.8 GB" : "\(example.megabytes) MB").monospacedDigit()
            }
            .padding(.leading, 7)
        }
        .toggleStyle(.checkbox)
        .frame(height: 59)
    }
}
