// 验证 Markdown 块级/行内解析、安全链接过滤、GitHub 发行日志语义与离屏渲染稳定性。

import AppKit
import Foundation
import SwiftUI
import Testing

@testable import OhMyMacUI

/// 覆盖 Markdown 解析器、安全链接校验、富文本样式构建与界面离屏渲染的单元测试套件。
@Suite("Unit: Markdown Release Notes Rendering")
struct MarkdownRenderingTests {
  /// 验证真实 GitHub 发行说明中的标题、粗体中文标点、行内代码、列表与自动缩写链接解析。
  @Test("MarkdownParser parses real OhMyMac GitHub Release notes accurately")
  func parsesRealGitHubReleaseNotes() throws {
    let raw = """
      ### 安装包信息 (Apple Silicon `arm64`)

      - **文件**：`OhMyMac-1.1.4-arm64.dmg`
      - **SHA-256**：`ce19c2e6e33bf5e96f2bde4f0881e9bee236f91c857e9113584aeb1d5d2d9258`
      - **签名模式**：`apple-development`

      ### 安装与更新说明
      1. 在 **OhMyMac** 内可直接检测并下载本版本 `.dmg`。
      2. 执行 `xattr -dr com.apple.quarantine /Applications/OhMyMac.app` 完成授权。

      ## What's Changed
      * fix(core): close stale-data gap by @ryanhe919 in https://github.com/ryanhe919/OhMyMac/pull/88

      **Full Changelog**: https://github.com/ryanhe919/OhMyMac/compare/v1.1.3...v1.1.4
      """

    let doc = MarkdownParser.parse(raw)
    #expect(doc.blocks.count == 7)

    if case .heading(let level, let inlines) = doc.blocks[0] {
      #expect(level == 3)
      #expect(inlines.contains(.code("arm64")))
    } else {
      Issue.record("Expected H3 heading for package info")
    }

    if case .bulletList(let items) = doc.blocks[1] {
      #expect(items.count == 3)
      #expect(items[0].inlines.contains(.strong([.text("文件")])))
      #expect(items[0].inlines.contains(.code("OhMyMac-1.1.4-arm64.dmg")))
      #expect(items[2].inlines.contains(.code("apple-development")))
    } else {
      Issue.record("Expected bullet list for package metadata")
    }

    if case .orderedList(let start, let items) = doc.blocks[3] {
      #expect(start == 1)
      #expect(items.count == 2)
      #expect(items[0].inlines.contains(.strong([.text("OhMyMac")])))
      #expect(
        items[1].inlines.contains(
          .code("xattr -dr com.apple.quarantine /Applications/OhMyMac.app")
        )
      )
    } else {
      Issue.record("Expected ordered list for install instructions")
    }

    let prURL = try #require(URL(string: "https://github.com/ryanhe919/OhMyMac/pull/88"))
    if case .bulletList(let items) = doc.blocks[5] {
      #expect(items.count == 1)
      #expect(items[0].inlines.contains(.mention("@ryanhe919")))
      #expect(items[0].inlines.contains(.link(label: [.text("#88")], url: prURL)))
    } else {
      Issue.record("Expected bullet list for What's Changed")
    }

    let compareURL = try #require(
      URL(string: "https://github.com/ryanhe919/OhMyMac/compare/v1.1.3...v1.1.4")
    )
    if case .paragraph(let inlines) = doc.blocks[6] {
      #expect(inlines.contains(.strong([.text("Full Changelog")])))
      #expect(inlines.contains(.link(label: [.text("v1.1.3...v1.1.4")], url: compareURL)))
    } else {
      Issue.record("Expected paragraph for Full Changelog")
    }
  }

  /// 验证代码块、任务清单、嵌套列表、语义提示框、对齐表格、分割线与注释剥离。
  @Test("MarkdownParser supports code blocks, callouts, task lists, nested lists, and tables")
  func parsesRichBlockConstructs() {
    let raw = """
      <!-- hidden comment -->
      # 发布概览

      > [!TIP]
      > 支持自动校验 `SHA-256` 摘要。

      - [x] 完成 Markdown 渲染
      - [ ] 待补充主题皮肤
        - 嵌套子项说明

      ```bash
      brew upgrade --cask ohmymac
      ```

      | 项目 | 状态 | 耗时 |
      | :--- | :---: | ---: |
      | 解析器 | **完成** | `1ms` |

      ---
      """

    let doc = MarkdownParser.parse(raw)
    #expect(doc.blocks.count == 6)

    if case .heading(let level, let inlines) = doc.blocks[0] {
      #expect(level == 1)
      #expect(inlines == [.text("发布概览")])
    } else {
      Issue.record("Expected H1 heading")
    }

    if case .blockquote(let callout, let nested) = doc.blocks[1] {
      #expect(callout == .tip)
      #expect(nested.count == 1)
    } else {
      Issue.record("Expected TIP callout blockquote")
    }

    if case .bulletList(let items) = doc.blocks[2] {
      #expect(items.count == 2)
      #expect(items[0].checked == true)
      #expect(items[1].checked == false)
      #expect(items[1].children.count == 1)
    } else {
      Issue.record("Expected task list with nested child")
    }

    if case .codeBlock(let language, let code) = doc.blocks[3] {
      #expect(language == "bash")
      #expect(code == "brew upgrade --cask ohmymac")
    } else {
      Issue.record("Expected fenced bash code block")
    }

    if case .table(let headers, let alignments, let rows) = doc.blocks[4] {
      #expect(headers.count == 3)
      #expect(alignments == [.leading, .center, .trailing])
      #expect(rows.count == 1)
      #expect(rows[0][1] == [.strong([.text("完成")])])
      #expect(rows[0][2] == [.code("1ms")])
    } else {
      Issue.record("Expected GFM table")
    }

    #expect(doc.blocks[5] == .thematicBreak)
  }

  /// 验证行内解析保护蛇形命名与邮箱，并拦截所有非安全协议或携带凭证的链接地址。
  @Test("MarkdownInlineParser protects snake_case/emails and strips unsafe URL schemes")
  func inlineSafetyAndEdgeCases() {
    let inlines = MarkdownInlineParser.parse(
      "使用 `snake_case_code` 和 normal_snake_var 与 dev@example.com，含 ~~旧特性~~ 与 *斜体*。"
    )
    #expect(inlines.contains(.code("snake_case_code")))
    #expect(inlines.contains(.strikethrough([.text("旧特性")])))
    #expect(inlines.contains(.emphasis([.text("斜体")])))
    let flattenedText = inlines.compactMap { node -> String? in
      if case .text(let value) = node { return value }
      return nil
    }.joined()
    #expect(flattenedText.contains("normal_snake_var"))
    #expect(flattenedText.contains("dev@example.com"))
    #expect(
      !inlines.contains(where: {
        if case .mention = $0 { return true }
        return false
      }))

    let malicious = """
      [js](javascript:alert(1)) \
      [local](file:///System/Applications/Calculator.app) \
      [cred](https://user:secret@example.com/path) \
      [ok](https://github.com/ryanhe919/OhMyMac)
      """
    let parsedMalicious = MarkdownInlineParser.parse(malicious)
    let links = parsedMalicious.compactMap { node -> URL? in
      if case .link(_, let url) = node { return url }
      return nil
    }
    #expect(links.count == 1)
    #expect(links.first?.absoluteString == "https://github.com/ryanhe919/OhMyMac")

    let attributed = MarkdownAttributedBuilder.build(
      from: parsedMalicious,
      metrics: MarkdownAttributedBuilder.RenderMetrics(fontSize: 12.5, colorScheme: .light)
    )
    let attributedLinks = attributed.runs.compactMap(\.link)
    #expect(attributedLinks.count == 1)
    #expect(attributedLinks.first?.host == "github.com")
  }

  /// 验证 Unicode 圆点列表、缓存复用以及裸链接尾部标点剥离和提交短哈希缩写。
  @Test("MarkdownParser handles Unicode bullet lists, caching, and trailing punctuation on URLs")
  func unicodeBulletsCachingAndBareURLTrimming() throws {
    let unicodeNotes = """
      • 优化 Apple Silicon 内存回收
      • 参见 https://github.com/ryanhe919/OhMyMac/commit/abcdef1234567890。
      """
    let first = MarkdownParser.cachedDocument(for: unicodeNotes)
    let second = MarkdownParser.cachedDocument(for: unicodeNotes)
    #expect(first == second)

    let commitURL = try #require(
      URL(string: "https://github.com/ryanhe919/OhMyMac/commit/abcdef1234567890")
    )
    if case .bulletList(let items) = first.blocks.first {
      #expect(items.count == 2)
      #expect(items[1].inlines.contains(.link(label: [.text("abcdef1")], url: commitURL)))
    } else {
      Issue.record("Expected bullet list from Unicode bullet markers")
    }
  }

  /// 验证 MarkdownContentView 在浅深色模式与常规/紧凑样式下均可稳定完成离屏布局渲染。
  @MainActor
  @Test("MarkdownContentView renders cleanly offscreen in light/dark and regular/compact modes")
  func offscreenSwiftUIRenderingStability() throws {
    _ = NSApplication.shared
    let sample = """
      ## 更新亮点
      - **性能提升**：支持 `arm64` 原生加速
      1. 下载新版 `.dmg`
      2. 自动完成校验与重启

      > [!NOTE]
      > 所有本地配置均会自动保留。

      ```zsh
      xattr -dr com.apple.quarantine /Applications/OhMyMac.app
      ```
      """

    for dark in [false, true] {
      for style in [MarkdownStyle.regular, MarkdownStyle.compact] {
        let view = MarkdownContentView(markdown: sample, style: style)
          .padding(16)
          .frame(width: 520, alignment: .leading)
          .background(OhMyMacTheme.panel)
          .environment(\.colorScheme, dark ? .dark : .light)
          .environment(\.locale, Locale(identifier: "zh-Hans"))

        let hosting = NSHostingView(rootView: view)
        hosting.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
        let fitting = hosting.fittingSize
        #expect(fitting.width > 0)
        #expect(fitting.height > 120)
        hosting.frame = CGRect(origin: .zero, size: CGSize(width: 520, height: fitting.height))
        hosting.layoutSubtreeIfNeeded()

        let rep = try #require(hosting.bitmapImageRepForCachingDisplay(in: hosting.bounds))
        hosting.cacheDisplay(in: hosting.bounds, to: rep)
        let png = try #require(rep.representation(using: .png, properties: [:]))
        #expect(png.count > 1_000)
      }
    }
  }
}
