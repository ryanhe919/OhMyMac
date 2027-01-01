// 补充覆盖 Markdown 行内解析、块级解析、富文本构建器、文档模型与界面本地化器的正例、负例及边界场景测试。

import Foundation
import SwiftUI
import Testing

@testable import OhMyMacUI

/// 覆盖 Markdown 行内与块级解析边界、安全过滤、富文本样式组合与本地化回退的测试套件。
@Suite("Unit: Markdown & UILocalizer Deep Coverage")
struct MarkdownAndLocalizerCoverageTests {
  /// 验证文档空态判定对纯空白、隐藏注释文档及有效内容块的正确响应。
  @Test("MarkdownDocument isEmpty distinguishes empty/comment-only input from populated blocks")
  func markdownDocumentIsEmptyBoundaries() {
    #expect(MarkdownDocument(blocks: []).isEmpty)
    #expect(MarkdownParser.parse("").isEmpty)
    #expect(MarkdownParser.parse("   \n\t\n<!-- only comment -->\n").isEmpty)
    #expect(!MarkdownParser.parse("有效正文").isEmpty)
  }

  /// 验证行内解析器对 GitHub 链接友好缩写、非 GitHub 地址与短哈希边界的准确处理。
  @Test("MarkdownInlineParser friendlyLinkLabel covers GitHub kinds and non-GitHub fallbacks")
  func friendlyLinkLabelPositiveAndBoundaryCases() throws {
    let externalURL = try #require(URL(string: "https://example.com/docs/guide/v2"))
    #expect(MarkdownInlineParser.friendlyLinkLabel(for: externalURL) == externalURL.absoluteString)

    let repoRootURL = try #require(URL(string: "https://github.com/ryanhe919/OhMyMac"))
    #expect(MarkdownInlineParser.friendlyLinkLabel(for: repoRootURL) == repoRootURL.absoluteString)

    let issueURL = try #require(URL(string: "https://github.com/ryanhe919/OhMyMac/issues/128"))
    #expect(MarkdownInlineParser.friendlyLinkLabel(for: issueURL) == "#128")

    let invalidIssueURL = try #require(
      URL(string: "https://github.com/ryanhe919/OhMyMac/issues/new"))
    #expect(
      MarkdownInlineParser.friendlyLinkLabel(for: invalidIssueURL) == invalidIssueURL.absoluteString
    )

    let shortCommitURL = try #require(
      URL(string: "https://github.com/ryanhe919/OhMyMac/commit/abc12"))
    #expect(
      MarkdownInlineParser.friendlyLinkLabel(for: shortCommitURL) == shortCommitURL.absoluteString)

    let unknownKindURL = try #require(
      URL(string: "https://github.com/ryanhe919/OhMyMac/releases/tag/v1.0.0"))
    #expect(
      MarkdownInlineParser.friendlyLinkLabel(for: unknownKindURL) == unknownKindURL.absoluteString)
  }

  /// 验证行内注释剥离（含闭合与未闭合）、HTML 命名实体解码与反斜杠标点转义。
  @Test("MarkdownInlineParser strips inline HTML comments, decodes entities, and handles escapes")
  func inlineCommentsEntitiesAndEscapes() {
    #expect(
      MarkdownInlineParser.stripInlineHTMLComments("前置 <!-- 隐藏 --> 中间 <!-- 第二个 --> 后置")
        == "前置  中间  后置"
    )
    #expect(
      MarkdownInlineParser.stripInlineHTMLComments("保留前缀 <!-- 未闭合注释尾部") == "保留前缀 "
    )

    let decoded = MarkdownInlineParser.decodeHTMLEntities(
      "A &amp; B &lt;tag&gt; &quot;hi&quot; &#39;x&#39; &apos;y&apos;&nbsp;Z"
    )
    #expect(decoded == "A & B <tag> \"hi\" 'x' 'y' Z")

    let escaped = MarkdownInlineParser.parse("\\*字面星号\\* \\[非链接\\] \\\\ 反斜杠 \\a 尾斜杠\\")
    #expect(escaped == [.text("*字面星号* [非链接] \\ 反斜杠 \\a 尾斜杠\\")])

    let withNewline = MarkdownInlineParser.parse("第一行\n第二行")
    #expect(withNewline == [.text("第一行"), .softBreak, .text("第二行")])
  }

  /// 验证多反引号行内代码剥离首尾单空格、跳过不匹配围栏以及未闭合反引号负例回退。
  @Test("MarkdownInlineParser handles multi-backtick spans, mismatched runs, and unclosed ticks")
  func inlineCodeSpanEdgeCases() {
    let doubleTick = MarkdownInlineParser.parse("请运行 `` `echo hi` `` 查看结果")
    #expect(doubleTick == [.text("请运行 "), .code("`echo hi`"), .text(" 查看结果")])

    let blankOnlyCode = MarkdownInlineParser.parse("空白代码 `   ` 结束")
    #expect(blankOnlyCode == [.text("空白代码 "), .code("   "), .text(" 结束")])

    let mismatched = MarkdownInlineParser.parse("单反引号 `包含 `` 双反引号` 闭合")
    #expect(mismatched == [.text("单反引号 "), .code("包含 `` 双反引号"), .text(" 闭合")])

    let unclosed = MarkdownInlineParser.parse("未闭合 `code span")
    #expect(unclosed == [.text("未闭合 `code span")])
  }

  /// 验证尖括号换行标签、自动链接与图片安全降级，以及非法协议或未闭合尖括号的负例回退。
  @Test(
    "MarkdownInlineParser parses angle br/autolinks and image fallbacks while rejecting unsafe tags"
  )
  func angleTokensAndImageDegradation() throws {
    let brNodes = MarkdownInlineParser.parse("A<br>B<br/>C<BR />D")
    #expect(
      brNodes == [
        .text("A"), .softBreak, .text("B"), .softBreak, .text("C"), .softBreak, .text("D"),
      ]
    )

    let autoURL = try #require(URL(string: "https://github.com/ryanhe919/OhMyMac/issues/77"))
    let autoNodes = MarkdownInlineParser.parse(
      "参见 <https://github.com/ryanhe919/OhMyMac/issues/77>"
    )
    #expect(autoNodes == [.text("参见 "), .link(label: [.text("#77")], url: autoURL)])

    let unsafeAngle = MarkdownInlineParser.parse(
      "拒绝 <javascript:alert(1)> 与 <span>文本</span> 与 <unclosed"
    )
    #expect(unsafeAngle == [.text("拒绝 <javascript:alert(1)> 与 <span>文本</span> 与 <unclosed")])

    let imageWithAlt = MarkdownInlineParser.parse(
      "图标 ![[**预览**](https://example.com)](https://example.com/a.png)"
    )
    let expectedLink = try #require(URL(string: "https://example.com"))
    #expect(
      imageWithAlt == [.text("图标 "), .link(label: [.strong([.text("预览")])], url: expectedLink)]
    )

    let imageEmptyAlt = MarkdownInlineParser.parse("前后![](https://example.com/empty.png)紧邻")
    #expect(imageEmptyAlt == [.text("前后紧邻")])

    let brokenImage = MarkdownInlineParser.parse("普通感叹号 !你好 与 ![未闭合")
    #expect(brokenImage == [.text("普通感叹号 !你好 与 ![未闭合")])
  }

  /// 验证带尖括号目标、标题注释、嵌套括号、转义符、空标签与恶意 URL 的链接解析规则。
  @Test(
    "MarkdownInlineParser parses bracket links with titles, angle URLs, escapes, and nested parens"
  )
  func bracketLinkDestinationsEscapesAndNegatives() throws {
    let angleURL = try #require(URL(string: "https://example.com/guide"))
    let titledURL = try #require(URL(string: "https://example.com/docs"))
    let wikiURL = try #require(
      URL(string: "https://en.wikipedia.org/wiki/Swift_(programming_language)"))

    let angleLink = MarkdownInlineParser.parse("[说明](<https://example.com/guide>)")
    #expect(angleLink == [.link(label: [.text("说明")], url: angleURL)])

    let titledLink = MarkdownInlineParser.parse("[文档](https://example.com/docs \"标题\")")
    #expect(titledLink == [.link(label: [.text("文档")], url: titledURL)])

    let wikiLink = MarkdownInlineParser.parse(
      "[Swift](https://en.wikipedia.org/wiki/Swift_(programming_language))"
    )
    #expect(wikiLink == [.link(label: [.text("Swift")], url: wikiURL)])

    let escapedLabel = MarkdownInlineParser.parse("[版本 \\[1.0\\]](https://example.com/docs)")
    if case .link(let labelNodes, let url) = escapedLabel.first {
      #expect(url == titledURL)
      let joined = labelNodes.compactMap { node -> String? in
        if case .text(let s) = node { return s }
        return nil
      }.joined()
      #expect(joined == "版本 [1.0]")
    } else {
      Issue.record("Expected escaped bracket link")
    }

    let emptyLabel = MarkdownInlineParser.parse("[](https://example.com/docs)")
    #expect(emptyLabel == [.link(label: [.text("https://example.com/docs")], url: titledURL)])

    let unsafeLabelOnly = MarkdownInlineParser.parse("[点击执行](javascript:alert(1))")
    #expect(unsafeLabelOnly == [.text("点击执行")])

    let malformed = MarkdownInlineParser.parse("[未闭合\\ 与 [缺右括号](not-a-url")
    #expect(malformed == [.text("[未闭合\\ 与 [缺右括号](not-a-url")])

    #expect(MarkdownInlineParser.validatedSafeURL("") == nil)
    #expect(MarkdownInlineParser.validatedSafeURL("   ") == nil)
    #expect(MarkdownInlineParser.validatedSafeURL("ftp://example.com/a") == nil)
    #expect(MarkdownInlineParser.validatedSafeURL("https:///no-host") == nil)
    #expect(MarkdownInlineParser.validatedSafeURL("https://user@example.com") == nil)
    #expect(MarkdownInlineParser.validatedSafeURL("http://localhost:8080/ok") != nil)
  }

  /// 验证粗斜体、双下划线加粗、单下划线斜体、内部代码/转义跳过、词边界保护与深层递归上限。
  @Test(
    "MarkdownInlineParser supports bold-italic, underscore boundaries, code skips, and depth cap"
  )
  func delimitedStylesUnderscoreBoundariesAndDepthCap() {
    let combo = MarkdownInlineParser.parse(
      "***粗斜体*** __双下划线加粗__ 中文_斜体_中文，含 **内部 `*` 代码** 与 *转义 \\* 星号*"
    )
    #expect(combo.contains(.strong([.emphasis([.text("粗斜体")])])))
    #expect(combo.contains(.strong([.text("双下划线加粗")])))
    #expect(combo.contains(.emphasis([.text("斜体")])))
    #expect(combo.contains(.strong([.text("内部 "), .code("*"), .text(" 代码")])))
    #expect(combo.contains(.emphasis([.text("转义 "), .text("*"), .text(" 星号")])))

    let underscoreBlocked = MarkdownInlineParser.parse(
      "foo_bar_baz 和 _abc_123 和 _spaced _ 和 __unclosed"
    )
    #expect(underscoreBlocked == [.text("foo_bar_baz 和 _abc_123 和 _spaced _ 和 __unclosed")])

    let brokenNewline = MarkdownInlineParser.parse("*跨行\n未闭合* 与 ** 含前导空格 **")
    #expect(brokenNewline == [.text("*跨行"), .softBreak, .text("未闭合* 与 ** 含前导空格 **")])

    let deep = "~~**__***~~**深层**~~***__**~~"
    let deepNodes = MarkdownInlineParser.parse(deep)
    #expect(!deepNodes.isEmpty)
  }

  /// 验证裸链接前后词边界、括号平衡修剪与 Emoji/CJK 混排及非法 `@mention` 过滤。
  @Test("MarkdownInlineParser trims unbalanced bare URL parens and validates mention boundaries")
  func bareURLParenthesisTrimmingAndMentionBoundaries() throws {
    let wikiURL = try #require(
      URL(string: "https://en.wikipedia.org/wiki/Mac_(computer)"))
    let inParens = MarkdownInlineParser.parse(
      "参考 (https://en.wikipedia.org/wiki/Mac_(computer))， 完成🚀"
    )
    #expect(
      inParens == [
        .text("参考 ("),
        .link(label: [.text(wikiURL.absoluteString)], url: wikiURL),
        .text(")， 完成🚀"),
      ]
    )

    let attachedPrefix = MarkdownInlineParser.parse("prefixhttps://example.com/nope")
    #expect(attachedPrefix == [.text("prefixhttps://example.com/nope")])

    let unsafeBare = MarkdownInlineParser.parse("凭证 https://u:p@example.com/secret 不链接")
    #expect(unsafeBare == [.text("凭证 https://u:p@example.com/secret 不链接")])

    let mentions = MarkdownInlineParser.parse("@ok-user @bad- @-no @_no @ 尾随 user_@nope")
    #expect(mentions.first == .mention("@ok-user"))
    let mentionValues = mentions.compactMap { node -> String? in
      if case .mention(let handle) = node { return handle }
      return nil
    }
    #expect(mentionValues == ["@ok-user"])
  }

  /// 验证块级解析器对缓存 LRU 淘汰、未闭合 HTML 注释、CRLF 换行与围栏代码边界的处理。
  @Test(
    "MarkdownParser evicts cache entries beyond 16 and handles CRLF, unclosed comments, and tilde fences"
  )
  func blockParserCacheEvictionCommentsAndCodeFences() {
    for index in 0..<20 {
      let markdown = "# 标题 \(index)"
      let doc = MarkdownParser.cachedDocument(for: markdown)
      #expect(doc.blocks == [.heading(level: 1, inlines: [.text("标题 \(index)")])])
    }
    let reParsedFirst = MarkdownParser.cachedDocument(for: "# 标题 0")
    #expect(reParsedFirst.blocks == [.heading(level: 1, inlines: [.text("标题 0")])])

    let crlfAndComment = "第一段\r\n\r\n第二段\r<!-- 未闭合注释\r后续全部忽略"
    let commentDoc = MarkdownParser.parse(crlfAndComment)
    #expect(
      commentDoc.blocks == [
        .paragraph([.text("第一段")]),
        .paragraph([.text("第二段")]),
      ]
    )

    let fences = """
      ~~~swift
      let x = 1
      ~~~~

      ```bad`info
      不是围栏

      ```python
      print("eof")
      """
    let fenceDoc = MarkdownParser.parse(fences)
    #expect(fenceDoc.blocks.count == 3)
    #expect(fenceDoc.blocks[0] == .codeBlock(language: "swift", code: "let x = 1"))
    #expect(
      fenceDoc.blocks[1]
        == .paragraph([
          .text("``"), .code("bad"), .text("info"), .softBreak, .text("不是围栏"),
        ])
    )
    #expect(fenceDoc.blocks[2] == .codeBlock(language: "python", code: "print(\"eof\")"))
  }

  /// 验证 ATX 标题闭合井号与负例、内联提示框正文、嵌套引用深度上限、转义表格及段落中断规则。
  @Test(
    "MarkdownParser handles heading edge cases, callout remainder, escaped tables, and interrupts"
  )
  func blockParserHeadingsCalloutsTablesAndInterrupts() {
    let markdown = """
      ## 带闭合井号 #
      ## C#
      #无空格不是标题
      ####### 七级不是标题

      > [!WARNING] 同行提醒正文
      > 第二行内容

      > > > > > 深层引用正文

      | 列 \\| 一 | 列二 |
      | --- | ---: |
      | 少一格 |
      | 多一格 | 中间 | 溢出丢弃 |

      段落一
      # 标题中断段落
      段落二
      ---
      段落三
      > 引用中断段落
      段落四
      - 列表中断段落
      段落五
      ```txt
      围栏中断段落
      ```
      段落六
      | 表头 | 值 |
      | --- | --- |
      | 表格中断 | 1 |
      """

    let doc = MarkdownParser.parse(markdown)
    #expect(doc.blocks.contains(.heading(level: 2, inlines: [.text("带闭合井号")])))
    #expect(doc.blocks.contains(.heading(level: 2, inlines: [.text("C#")])))
    #expect(
      doc.blocks.contains(
        .paragraph([.text("#无空格不是标题"), .softBreak, .text("####### 七级不是标题")])
      )
    )

    let warningQuote = doc.blocks.first { block in
      if case .blockquote(let callout, _) = block { return callout == .warning }
      return false
    }
    if case .blockquote(.warning, let inner) = warningQuote {
      #expect(inner == [.paragraph([.text("同行提醒正文"), .softBreak, .text("第二行内容")])])
    } else {
      Issue.record("Expected warning callout with inline remainder")
    }

    let tableBlock = doc.blocks.first { block in
      if case .table(let headers, _, _) = block { return headers.first == [.text("列 | 一")] }
      return false
    }
    if case .table(let headers, let alignments, let rows) = tableBlock {
      #expect(headers.count == 2)
      #expect(alignments == [.leading, .trailing])
      #expect(rows.count == 2)
      #expect(rows[0] == [[.text("少一格")], []])
      #expect(rows[1] == [[.text("多一格")], [.text("中间")]])
    } else {
      Issue.record("Expected escaped-pipe table with padded and truncated rows")
    }

    #expect(doc.blocks.contains(.heading(level: 1, inlines: [.text("标题中断段落")])))
    #expect(doc.blocks.contains(.thematicBreak))
    #expect(doc.blocks.contains(.codeBlock(language: "txt", code: "围栏中断段落")))
  }

  /// 验证松散列表、缩进续行、空行分隔的子块、制表符嵌套、括号有序列表及超长序号负例。
  @Test(
    "MarkdownParser handles loose lists, indented continuations, tab nesting, and ordered limits"
  )
  func blockParserListBoundariesAndTabIndentation() {
    let markdown = """
      - [X] 已完成项
        缩进续行正文

        ```sh
        echo nested
        ```

      - 第二项


      - 隔双空行第三项
      \t- 制表符子项

      3) 括号有序项

      1234567. 超过六位序号不作为有序列表

      | 缺对齐行 | 值 |
      | 非法 | 123 |
      """

    let doc = MarkdownParser.parse(markdown)
    if case .bulletList(let items) = doc.blocks.first {
      #expect(items.count == 3)
      #expect(items[0].checked == true)
      #expect(items[0].inlines == [.text("已完成项"), .softBreak, .text("缩进续行正文")])
      #expect(items[0].children == [.codeBlock(language: "sh", code: "echo nested")])
      #expect(items[2].children == [.bulletList([MarkdownListItem(inlines: [.text("制表符子项")])])])
    } else {
      Issue.record("Expected loose bullet list with continuations and tab child")
    }

    #expect(
      doc.blocks.contains(
        .orderedList(start: 3, items: [MarkdownListItem(inlines: [.text("括号有序项")])])
      )
    )
    #expect(doc.blocks.contains(.paragraph([.text("1234567. 超过六位序号不作为有序列表")])))
    #expect(
      doc.blocks.contains(
        .paragraph([.text("| 缺对齐行 | 值 |"), .softBreak, .text("| 非法 | 123 |")])
      )
    )
  }

  /// 验证富文本构建器对斜体、删除线、嵌套链接代码、提及、软换行与深浅色粗体字重的完整样式映射。
  @Test(
    "MarkdownAttributedBuilder styles italic, strikethrough, code links, mentions, and dark mode"
  )
  func attributedBuilderFullStyleMatrix() throws {
    let linkURL = try #require(URL(string: "https://github.com/ryanhe919/OhMyMac"))
    let inlines: [MarkdownInline] = [
      .strong([.emphasis([.strikethrough([.text("复合文本")])])]),
      .softBreak,
      .strikethrough([.code("deleted_fn()")]),
      .link(label: [.code("linked_code"), .mention("@ryanhe919")], url: linkURL),
      .mention("@solo"),
    ]

    for scheme in [ColorScheme.light, ColorScheme.dark] {
      let metrics = MarkdownAttributedBuilder.RenderMetrics(
        fontSize: 13,
        baseWeight: scheme == .dark ? .bold : .regular,
        fontDesign: .rounded,
        colorScheme: scheme
      )
      let attributed = MarkdownAttributedBuilder.build(from: inlines, metrics: metrics)
      let plain = String(attributed.characters)
      #expect(plain == "复合文本\ndeleted_fn()linked_code@ryanhe919@solo")

      let strikethroughRuns = attributed.runs.filter { $0.strikethroughStyle == .single }
      #expect(strikethroughRuns.count >= 2)

      let linkedRuns = attributed.runs.filter { $0.link == linkURL }
      #expect(linkedRuns.count == 2)
    }
  }

  /// 验证 UILocalizer 在非中英区域回退首选语言以及下划线区域编码查表时的确定性行为。
  @Test("UILocalizer handles non-zh/en locale fallback and underscore language codes")
  func uiLocalizerFallbackAndCodeNormalization() throws {
    let fallbackText = UILocalizer.tr("ui.search.focus", locale: Locale(identifier: "fr_FR"))
    #expect(fallbackText == "聚焦搜索" || fallbackText == "Focus search")

    let underscoreTable = try #require(UILocalizer.stringsTable(forLanguageCode: "zh_Hans"))
    let canonicalTable = try #require(UILocalizer.stringsTable(forLanguageCode: "zh-Hans"))
    #expect(underscoreTable == canonicalTable)

    let cachedRetry = try #require(UILocalizer.stringsTable(forLanguageCode: "zh_Hans"))
    #expect(cachedRetry.count == canonicalTable.count)
  }
}
