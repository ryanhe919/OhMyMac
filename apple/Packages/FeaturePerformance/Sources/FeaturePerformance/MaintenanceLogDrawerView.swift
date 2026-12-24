// 呈现可展开折叠的系统维护实时流式执行日志抽屉，支持一键复制与清空日志。

import AppKit
import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 展示实时系统维护流式执行日志的可折叠面板视图。
struct MaintenanceLogDrawerView: View {
  @Bindable var store: PerformanceStore

  var body: some View {
    GlassSurfaceCard(padding: 14, cornerRadius: 16) {
      VStack(alignment: .leading, spacing: 10) {
        headerBar
        if store.isLogDrawerExpanded {
          MacRule()
          logContent
        }
      }
    }
  }

  private var headerBar: some View {
    HStack(spacing: 8) {
      Button {
        withAnimation(.snappy(duration: 0.22)) {
          store.isLogDrawerExpanded.toggle()
        }
      } label: {
        HStack(spacing: 8) {
          Image(systemName: store.isLogDrawerExpanded ? "chevron.down" : "chevron.right")
            .font(.system(size: 11, weight: .semibold))
            .foregroundStyle(Theme.detail)
            .frame(width: 14)
          Image(systemName: "terminal")
            .font(.system(size: 12.5, weight: .semibold))
            .foregroundStyle(Theme.accentBlue)
          Text(L10n.tr("perf.logs.title"))
            .font(.system(size: 13.5, weight: .semibold))
            .foregroundStyle(Theme.ink)
          StatusBadge(
            L10n.tr("perf.logs.count", store.logEvents.count),
            tint: Theme.accentBlue
          )
        }
        .contentShape(Rectangle())
      }
      .buttonStyle(.plain)

      Spacer(minLength: 8)

      Button(L10n.tr("perf.logs.copy")) {
        copyLogsToPasteboard()
      }
      .buttonStyle(MacButtonStyle(.link))
      .disabled(store.logEvents.isEmpty)

      Button(L10n.tr("perf.logs.clear")) {
        store.clearLogs()
      }
      .buttonStyle(MacButtonStyle(.link))
      .disabled(store.logEvents.isEmpty || store.isRunning)
    }
  }

  @ViewBuilder
  private var logContent: some View {
    if store.logEvents.isEmpty {
      Text(L10n.tr("perf.logs.empty"))
        .font(.system(size: 12))
        .foregroundStyle(Theme.detail)
        .padding(.vertical, 8)
    } else {
      ScrollView {
        LazyVStack(alignment: .leading, spacing: 4) {
          ForEach(store.logEvents) { entry in
            HStack(alignment: .top, spacing: 8) {
              Text("[\(entry.taskID.rawValue)]")
                .font(.system(size: 11, weight: .semibold, design: .monospaced))
                .foregroundStyle(Theme.detail)
                .fixedSize()
              Text(entry.line)
                .font(.system(size: 11.5, design: .monospaced))
                .foregroundStyle(PerformanceFormatting.streamTint(entry.stream))
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
          }
        }
        .padding(10)
      }
      .frame(minHeight: 110, maxHeight: 220)
      .background(Theme.soft, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
    }
  }

  /// 将当前维护日志全文写入系统剪贴板。
  private func copyLogsToPasteboard() {
    let text = store.formattedLogsText()
    guard !text.isEmpty else { return }
    NSPasteboard.general.clearContents()
    NSPasteboard.general.setString(text, forType: .string)
  }
}
