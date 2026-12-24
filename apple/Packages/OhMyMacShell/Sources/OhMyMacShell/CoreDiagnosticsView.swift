// 核心引擎诊断视图，展示运行环境指标与已注册探测提供方。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 展示核心引擎健康状态、运行环境指标与提供方清单的诊断视图。
public struct CoreDiagnosticsView: View {
  let engine: any OhMyMacEngineProtocol
  @Binding var health: CoreHealthInfo
  @Environment(\.macLayout) private var layout
  @State private var isRefreshing = false

  /// 初始化核心引擎诊断视图。
  public init(engine: any OhMyMacEngineProtocol, health: Binding<CoreHealthInfo>) {
    self.engine = engine
    self._health = health
  }

  public var body: some View {
    VStack(spacing: 0) {
      MacToolbar(L10n.tr("diagnostics.title")) {
        Spacer()
        Button {
          isRefreshing = true
          health = engine.health()
          Task {
            try? await Task.sleep(for: .milliseconds(300))
            isRefreshing = false
          }
        } label: {
          HStack(spacing: 6) {
            if isRefreshing {
              ProgressView().controlSize(.small)
            } else {
              Image(systemName: "arrow.clockwise")
            }
            Text(L10n.tr("common.refresh"))
          }
        }
        .buttonStyle(MacButtonStyle())
        .disabled(isRefreshing)
        .help(L10n.tr("diagnostics.refreshTooltip"))
      }
      OhMyMacScrollView {
        VStack(spacing: 0) {
          MacArtwork.processor.view(layout.short ? 66 : 86)
          Text("Rust Core \(health.engineVersion)")
            .font(.system(size: 21, weight: .semibold))
            .lineLimit(1).truncationMode(.middle).help(health.engineVersion)
            .padding(.top, 12)
          Label(L10n.tr("diagnostics.connected"), systemImage: "checkmark.circle")
            .foregroundStyle(Theme.safeEmerald)
            .padding(.top, 8)
          MacSectionTitle(L10n.tr("diagnostics.runtimeSection"))
            .frame(maxWidth: .infinity, minHeight: 32, alignment: .leading)
            .padding(.top, layout.short ? 15 : 25)
            .padding(.bottom, 7)
          MacGroup {
            MacInfoRow(L10n.tr("diagnostics.hostArch"), health.hostArch, technical: true)
            MacRule()
            MacInfoRow(L10n.tr("diagnostics.rustTarget"), health.rustTarget, technical: true)
            MacRule()
            MacInfoRow(L10n.tr("diagnostics.bridge"), "Mozilla UniFFI", technical: true)
            MacRule()
            MacInfoRow(
              L10n.tr("diagnostics.framework"), "OhMyMacCoreFFI.xcframework", technical: true)
            MacRule()
            MacInfoRow(
              L10n.tr("diagnostics.uptime"), "\(health.uptimeMs.formatted()) ms", technical: true)
          }
          HStack(spacing: 8) {
            MacSectionTitle(L10n.tr("diagnostics.providersSection"))
            Text(health.registeredProviders.count.formatted())
              .font(.system(size: 12)).foregroundStyle(Theme.detail)
            Spacer()
          }
          .frame(height: 32)
          .padding(.top, 18).padding(.bottom, 7)
          MacGroup {
            if health.registeredProviders.isEmpty {
              Label(L10n.tr("diagnostics.providersEmpty"), systemImage: "info.circle")
                .foregroundStyle(Theme.detail)
                .frame(maxWidth: .infinity, minHeight: 52, alignment: .leading)
            }
            ForEach(health.registeredProviders, id: \.self) { provider in
              if provider != health.registeredProviders.first { MacRule() }
              providerRow(provider)
            }
          }
        }
        .macPageContent()
      }
    }
  }

  /// 渲染单个探测提供方的展示行。
  private func providerRow(_ id: String) -> some View {
    let display: (String, String) =
      switch id {
      case "app_bundle": ("square.grid.2x2", L10n.tr("diagnostics.provider.appBundle"))
      case "homebrew": ("shippingbox", L10n.tr("diagnostics.provider.homebrew"))
      default: ("puzzlepiece.extension", L10n.tr("diagnostics.provider.extension"))
      }
    return HStack(spacing: 11) {
      Image(systemName: display.0).foregroundStyle(Theme.accentBlue).font(.system(size: 16))
      Text(display.1).fontWeight(.medium)
      Spacer()
      Text(id).font(.system(size: 12, design: .monospaced))
        .foregroundStyle(Theme.detail).textSelection(.enabled)
        .lineLimit(2).truncationMode(.middle).help(id)
    }
    .frame(minHeight: layout.short ? 45 : 52)
  }
}
