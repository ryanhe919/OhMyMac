// 展示应用发行版本更新日志卡片，提供标题栏、版本徽章、复制操作与 Markdown 富文本渲染。

import AppKit
import OhMyMacCore
import OhMyMacUI
import SwiftUI

/// 以原生 Markdown 排版与浅深色玻璃卡片风格呈现发行版本更新日志。
struct AppUpdateReleaseNotesCard: View, Equatable {
  let tagName: String
  let releaseNotes: String
  let publishedAt: Date?

  @State private var copied = false
  @State private var resetTask: Task<Void, Never>?
  @Environment(\.colorScheme) private var colorScheme

  /// 从发布版本元数据初始化更新日志展示卡片。
  init(release: UpdateReleaseInfo) {
    self.tagName = release.tagName
    self.releaseNotes = release.releaseNotes
    self.publishedAt = release.publishedAt
  }

  /// 按标签名、正文与发布时间判定卡片输入是否等价以避免下载进度刷新重绘。
  nonisolated static func == (lhs: Self, rhs: Self) -> Bool {
    lhs.tagName == rhs.tagName
      && lhs.releaseNotes == rhs.releaseNotes
      && lhs.publishedAt == rhs.publishedAt
  }

  var body: some View {
    let trimmedNotes = releaseNotes.trimmingCharacters(in: .whitespacesAndNewlines)
    GlassSurfaceCard(padding: 16, cornerRadius: 16) {
      VStack(alignment: .leading, spacing: 11) {
        headerRow(hasCopyableNotes: !trimmedNotes.isEmpty)
        MacRule()
        if trimmedNotes.isEmpty {
          emptyNotesView
        } else {
          MarkdownContentView(markdown: trimmedNotes, style: .regular)
            .equatable()
        }
      }
      .frame(maxWidth: .infinity, alignment: .leading)
    }
    .onDisappear {
      resetTask?.cancel()
    }
  }

  /// 渲染更新日志卡片顶部的图标、标题、版本标签、发布日期与复制按钮。
  private func headerRow(hasCopyableNotes: Bool) -> some View {
    HStack(spacing: 8) {
      Image(systemName: "doc.text.fill")
        .font(.system(size: 12, weight: .semibold))
        .foregroundStyle(OhMyMacTheme.accentBlue)
        .frame(width: 24, height: 24)
        .background(
          OhMyMacTheme.accentBlue.opacity(colorScheme == .dark ? 0.18 : 0.12),
          in: RoundedRectangle(cornerRadius: 7, style: .continuous)
        )

      Text(L10n.tr("updater.notes.title"))
        .font(.system(size: 13.5, weight: .semibold))
        .foregroundStyle(OhMyMacTheme.ink)

      StatusBadge(tagName, tint: OhMyMacTheme.accentBlue, maxWidth: 120)

      Spacer(minLength: 8)

      if let publishedAt {
        HStack(spacing: 4) {
          Image(systemName: "calendar")
            .font(.system(size: 10.5))
          Text(ShellDateFormatting.formatLocalTimestamp(publishedAt))
            .font(.system(size: 11))
            .monospacedDigit()
        }
        .foregroundStyle(OhMyMacTheme.detail)
      }

      if hasCopyableNotes {
        copyButton
      }
    }
  }

  private var copyButton: some View {
    Button {
      copyReleaseNotes()
    } label: {
      Image(systemName: copied ? "checkmark" : "doc.on.doc")
        .font(.system(size: 11, weight: .semibold))
        .foregroundStyle(copied ? OhMyMacTheme.safeEmerald : OhMyMacTheme.detail)
        .frame(width: 24, height: 24)
        .background(
          (copied ? OhMyMacTheme.safeEmerald : Color.primary).opacity(
            colorScheme == .dark ? 0.12 : 0.06
          ),
          in: RoundedRectangle(cornerRadius: 7, style: .continuous)
        )
    }
    .buttonStyle(.plain)
    .help(copied ? L10n.tr("updater.notes.copied") : L10n.tr("updater.notes.copy"))
  }

  private var emptyNotesView: some View {
    HStack(spacing: 8) {
      Image(systemName: "text.page")
        .font(.system(size: 13))
        .foregroundStyle(OhMyMacTheme.detail)
      Text(L10n.tr("updater.notes.empty"))
        .font(.system(size: 12))
        .foregroundStyle(OhMyMacTheme.detail)
    }
    .padding(.vertical, 6)
  }

  /// 将原始 Markdown 更新日志写入剪贴板并短暂展示复制成功图标。
  private func copyReleaseNotes() {
    let trimmed = releaseNotes.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty else { return }
    NSPasteboard.general.clearContents()
    NSPasteboard.general.setString(trimmed, forType: .string)
    copied = true
    resetTask?.cancel()
    resetTask = Task {
      try? await Task.sleep(for: .seconds(1.5))
      guard !Task.isCancelled else { return }
      copied = false
    }
  }
}
