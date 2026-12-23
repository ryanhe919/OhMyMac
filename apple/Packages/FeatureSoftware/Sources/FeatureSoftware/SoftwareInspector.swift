import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

public struct FloatingSoftwareInspector: View {
    public let item: SoftwareItem
    public let onClose: () -> Void
    @Environment(\.colorScheme) private var scheme
    @Environment(\.macLayout) private var layout

    public init(item: SoftwareItem, onClose: @escaping () -> Void) {
        self.item = item
        self.onClose = onClose
    }

    public var body: some View {
        ZStack(alignment: .trailing) {
            Theme.veil.opacity(scheme == .dark ? 0.53 : 0.28)
                .contentShape(Rectangle())
                .onTapGesture(perform: onClose)
                .accessibilityHidden(true)
            SoftwareInspector(item: item, onClose: onClose)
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
    let onClose: () -> Void
    @Environment(\.macLayout) private var layout
    @Environment(\.colorScheme) private var scheme
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @State private var copied = false
    @FocusState private var closeFocused: Bool

    var body: some View {
        let dockedShape = RoundedRectangle(cornerRadius: 26, style: .continuous)
        VStack(spacing: 0) {
            OhMyMacScrollView(trailingInset: 0) {
                VStack(spacing: 0) {
                    identity
                    MacRule()
                    VStack(spacing: 0) {
                        pair("来源", item.sourceTitle)
                        pair("架构", item.architecture == .unknown ? "未知" : item.architecture.displayName)
                        pair("磁盘占用", item.sizeTitle)
                        if let identifier = item.bundleID {
                            pair("Bundle ID", identifier, technical: true)
                        }
                        pair("安全策略", item.isProtected ? "受系统保护" : "废纸篓优先", locked: item.isProtected)
                    }
                    .padding(.vertical, 11)
                    MacRule()
                    installationPath
                }
                .padding(.horizontal, 20)
            }
            .id(item.id)

            Button { MacOSHostServices.revealInFinder(path: item.installPath) } label: {
                HStack(spacing: 7) {
                    Image(systemName: "folder")
                    Text("在 Finder 中显示")
                }
            }
            .buttonStyle(MacButtonStyle(.primary, wide: true))
            .padding(.horizontal, 14)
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
        .task(id: copied) {
            guard copied else { return }
            try? await Task.sleep(for: .seconds(1.5))
            if !Task.isCancelled { copied = false }
        }
    }

    private var identity: some View {
        VStack(spacing: 0) {
            SoftwareIcon(item: item, size: layout.short ? 88 : 114)
                .shadow(color: .blue.opacity(0.18), radius: 12, y: 9)
                .padding(.bottom, 5)
            Text(item.name)
                .font(.system(size: 20, weight: .semibold))
                .tracking(-0.45).multilineTextAlignment(.center)
                .lineLimit(3).truncationMode(.tail)
                .frame(maxWidth: 224, minHeight: 28)
                .help(item.name)
            Text("版本 \(item.version ?? "未知")")
                .foregroundStyle(Theme.detail)
                .lineLimit(2).truncationMode(.middle)
                .help(item.version ?? "版本未知")
                .frame(minHeight: 19)
                .padding(.top, 3)
        }
        .padding(.top, layout.short ? 17 : 28)
        .padding(.bottom, layout.short ? 15 : 22)
        .frame(maxWidth: .infinity)
        .background {
            RadialGradient(colors: [.blue.opacity(0.17), .clear],
                           center: .init(x: 0.52, y: 0.33), startRadius: 0, endRadius: 146)
        }
    }

    private func pair(_ title: String, _ value: String, technical: Bool = false, locked: Bool = false) -> some View {
        let label = Text(title).foregroundStyle(Theme.detail).fixedSize()
        let detail = HStack(spacing: 4) {
            if locked { Image(systemName: "lock").font(.system(size: 11)) }
            Text(value).textSelection(.enabled).help(value)
                .font(technical ? .system(size: 12, design: .monospaced) : .system(size: 13, weight: .medium))
        }
        return ViewThatFits(in: .horizontal) {
            HStack(spacing: 10) {
                label
                Spacer(minLength: 0)
                detail.fixedSize()
            }
            VStack(alignment: .leading, spacing: 4) {
                label
                detail.fixedSize(horizontal: false, vertical: true)
            }
            .padding(.vertical, 6)
        }
        .frame(maxWidth: .infinity, minHeight: layout.short ? 31 : 35, alignment: .leading)
    }

    private var installationPath: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text("安装路径").foregroundStyle(Theme.detail)
                Spacer()
                MacIconButton(copied ? "已复制" : "复制路径", symbol: copied ? "checkmark" : "doc.on.doc", style: .accessory) {
                    item.copyPath()
                    copied = true
                }
            }
            Text(item.installPath)
                .font(.system(size: 12, design: .monospaced))
                .fixedSize(horizontal: false, vertical: true)
                .textSelection(.enabled)
                .help(item.installPath)
        }
        .padding(.top, 15)
        .padding(.bottom, 18)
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
