// 提供支持行内代码、强调、安全链接、GitHub 引用缩写与实体解码的行内 Markdown 解析器。

import Foundation

/// 解析单段 Markdown 文本中的行内样式、代码片段、安全超链接与用户提及。
public enum MarkdownInlineParser {
  private static let maxRecursionDepth = 6  // 防止恶意嵌套语法导致栈溢出的最大递归层数
  private static let escapablePunctuation = Set("\\`*_{}[]()#+-.!~|<>")  // 允许反斜杠转义的标点字符集
  private static let urlTrailingTrim = Set(".,;:!?\"'。，；：！？、》」』】）")  // 裸链接尾部自动剥离的标点集合
  private static let commitShortHashLength = 7  // GitHub 提交哈希链接展示的短摘要长度

  /// 将原始行内文本解析为结构化行内片段列表。
  public static func parse(_ raw: String) -> [MarkdownInline] {
    let cleaned = decodeHTMLEntities(stripInlineHTMLComments(raw))
    return mergeAdjacentText(parseSegment(cleaned, depth: 0))
  }

  /// 校验链接地址仅使用安全的 HTTP/HTTPS 协议且不含内嵌凭证。
  public static func validatedSafeURL(_ raw: String) -> URL? {
    let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty, let url = URL(string: trimmed) else { return nil }
    guard let scheme = url.scheme?.lowercased(), scheme == "https" || scheme == "http" else {
      return nil
    }
    guard let host = url.host, !host.isEmpty else { return nil }
    guard url.user == nil, url.password == nil else { return nil }
    return url
  }

  /// 为 GitHub PR、Issue、版本对比与提交链接生成简洁易读的展示文案。
  public static func friendlyLinkLabel(for url: URL) -> String {
    guard url.host?.lowercased() == "github.com" else {
      return url.absoluteString
    }
    let parts = url.pathComponents.filter { $0 != "/" }
    guard parts.count >= 4 else { return url.absoluteString }
    let kind = parts[2].lowercased()
    let target = parts[3]
    if kind == "pull" || kind == "issues", target.allSatisfy(\.isNumber) {
      return "#\(target)"
    }
    if kind == "compare", !target.isEmpty {
      return target
    }
    if kind == "commit", target.count >= commitShortHashLength {
      return String(target.prefix(commitShortHashLength))
    }
    return url.absoluteString
  }

  /// 移除行内隐藏 HTML 注释片段以免干扰正文展示。
  static func stripInlineHTMLComments(_ text: String) -> String {
    guard text.contains("<!--") else { return text }
    var result = ""
    var cursor = text.startIndex
    while let start = text[cursor...].range(of: "<!--") {
      result.append(contentsOf: text[cursor..<start.lowerBound])
      if let end = text[start.upperBound...].range(of: "-->") {
        cursor = end.upperBound
      } else {
        cursor = text.endIndex
        break
      }
    }
    result.append(contentsOf: text[cursor...])
    return result
  }

  /// 解码更新日志中常见的 HTML 命名字符实体。
  static func decodeHTMLEntities(_ text: String) -> String {
    guard text.contains("&") else { return text }
    return
      text
      .replacingOccurrences(of: "&amp;", with: "&")
      .replacingOccurrences(of: "&lt;", with: "<")
      .replacingOccurrences(of: "&gt;", with: ">")
      .replacingOccurrences(of: "&quot;", with: "\"")
      .replacingOccurrences(of: "&#39;", with: "'")
      .replacingOccurrences(of: "&apos;", with: "'")
      .replacingOccurrences(of: "&nbsp;", with: " ")
  }

  /// 递归扫描当前文本片段并按优先级提取行内语法节点。
  private static func parseSegment(_ text: String, depth: Int) -> [MarkdownInline] {
    guard !text.isEmpty else { return [] }
    guard depth < maxRecursionDepth else { return [.text(text)] }

    var nodes: [MarkdownInline] = []
    var buffer = ""
    var index = text.startIndex

    while index < text.endIndex {
      if let consumed = tryConsumeInlineToken(in: text, at: index, depth: depth) {
        flushBuffer(&buffer, into: &nodes)
        nodes.append(contentsOf: consumed.nodes)
        index = consumed.nextIndex
      } else {
        buffer.append(text[index])
        index = text.index(after: index)
      }
    }

    flushBuffer(&buffer, into: &nodes)
    return nodes
  }

  /// 尝试在当前游标处匹配并消费一个行内 Markdown 语法单元。
  private static func tryConsumeInlineToken(
    in text: String,
    at index: String.Index,
    depth: Int
  ) -> (nodes: [MarkdownInline], nextIndex: String.Index)? {
    let ch = text[index]
    if ch == "\n" {
      return ([.softBreak], text.index(after: index))
    }
    if ch == "\\" {
      return consumeEscape(in: text, at: index)
    }
    if ch == "`" {
      return consumeCodeSpan(in: text, at: index)
    }
    if ch == "<" {
      return consumeAngleToken(in: text, at: index)
    }
    if ch == "!" {
      return consumeImage(in: text, at: index, depth: depth)
    }
    if ch == "[" {
      return consumeLink(in: text, at: index, depth: depth)
    }
    if ch == "*" || ch == "_" || ch == "~" {
      return consumeDelimitedStyle(in: text, at: index, depth: depth)
    }
    if ch == "h" || ch == "H" {
      return consumeBareURL(in: text, at: index)
    }
    if ch == "@" {
      return consumeMention(in: text, at: index)
    }
    return nil
  }

  /// 消费反斜杠转义后的字面标点字符。
  private static func consumeEscape(
    in text: String,
    at index: String.Index
  ) -> (nodes: [MarkdownInline], nextIndex: String.Index)? {
    let next = text.index(after: index)
    guard next < text.endIndex, escapablePunctuation.contains(text[next]) else { return nil }
    return ([.text(String(text[next]))], text.index(after: next))
  }

  /// 消费单反引号或多反引号包裹的行内代码片段。
  private static func consumeCodeSpan(
    in text: String,
    at index: String.Index
  ) -> (nodes: [MarkdownInline], nextIndex: String.Index)? {
    var fenceEnd = index
    while fenceEnd < text.endIndex, text[fenceEnd] == "`" {
      fenceEnd = text.index(after: fenceEnd)
    }
    let fence = String(text[index..<fenceEnd])
    guard let closeRange = findClosingCodeFence(fence, in: text, from: fenceEnd) else {
      return nil
    }
    var rawCode = String(text[fenceEnd..<closeRange.lowerBound])
    if rawCode.count >= 2, rawCode.hasPrefix(" "), rawCode.hasSuffix(" "),
      rawCode.contains(where: { $0 != " " })
    {
      rawCode = String(rawCode.dropFirst().dropLast())
    }
    return ([.code(rawCode)], closeRange.upperBound)
  }

  /// 在指定位置之后查找与起始反引号数量完全一致的闭合围栏。
  private static func findClosingCodeFence(
    _ fence: String,
    in text: String,
    from start: String.Index
  ) -> Range<String.Index>? {
    let count = fence.count
    var cursor = start
    while cursor < text.endIndex {
      if text[cursor] == "`" {
        var runEnd = cursor
        while runEnd < text.endIndex, text[runEnd] == "`" {
          runEnd = text.index(after: runEnd)
        }
        if text.distance(from: cursor, to: runEnd) == count {
          return cursor..<runEnd
        }
        cursor = runEnd
      } else {
        cursor = text.index(after: cursor)
      }
    }
    return nil
  }

  /// 消费尖括号自动链接或行内换行标签。
  private static func consumeAngleToken(
    in text: String,
    at index: String.Index
  ) -> (nodes: [MarkdownInline], nextIndex: String.Index)? {
    guard let close = text[index...].firstIndex(of: ">") else { return nil }
    let inner = String(text[text.index(after: index)..<close])
    let lower = inner.trimmingCharacters(in: .whitespaces).lowercased()
    if lower == "br" || lower == "br/" || lower == "br /" {
      return ([.softBreak], text.index(after: close))
    }
    if let url = validatedSafeURL(inner) {
      let label = friendlyLinkLabel(for: url)
      return ([.link(label: [.text(label)], url: url)], text.index(after: close))
    }
    return nil
  }

  /// 消费图片语法并安全降级展示其替代文字描述。
  private static func consumeImage(
    in text: String,
    at index: String.Index,
    depth: Int
  ) -> (nodes: [MarkdownInline], nextIndex: String.Index)? {
    let bracketStart = text.index(after: index)
    guard bracketStart < text.endIndex, text[bracketStart] == "[" else { return nil }
    guard let parsed = parseBracketLinkParts(in: text, at: bracketStart) else { return nil }
    let alt = parsed.label.trimmingCharacters(in: .whitespacesAndNewlines)
    if alt.isEmpty {
      return ([], parsed.nextIndex)
    }
    return (parseSegment(alt, depth: depth + 1), parsed.nextIndex)
  }

  /// 消费标准中括号链接语法并对目标地址执行协议安全校验。
  private static func consumeLink(
    in text: String,
    at index: String.Index,
    depth: Int
  ) -> (nodes: [MarkdownInline], nextIndex: String.Index)? {
    guard let parsed = parseBracketLinkParts(in: text, at: index) else { return nil }
    let labelNodes = parseSegment(parsed.label, depth: depth + 1)
    let resolvedLabel = labelNodes.isEmpty ? [.text(parsed.rawURL)] : labelNodes
    if let safeURL = validatedSafeURL(parsed.rawURL) {
      return ([.link(label: resolvedLabel, url: safeURL)], parsed.nextIndex)
    }
    return (resolvedLabel, parsed.nextIndex)
  }

  /// 解析形如 `[label](url)` 的成对括号边界与目标地址文本。
  private static func parseBracketLinkParts(
    in text: String,
    at bracketStart: String.Index
  ) -> (label: String, rawURL: String, nextIndex: String.Index)? {
    guard
      let closeBracket = findMatchingDelimiter(open: "[", close: "]", in: text, at: bracketStart)
    else { return nil }
    let openParen = text.index(after: closeBracket)
    guard openParen < text.endIndex, text[openParen] == "(" else { return nil }
    guard let closeParen = findMatchingDelimiter(open: "(", close: ")", in: text, at: openParen)
    else { return nil }
    let label = String(text[text.index(after: bracketStart)..<closeBracket])
    let rawDestination = String(text[text.index(after: openParen)..<closeParen])
      .trimmingCharacters(in: .whitespacesAndNewlines)
    let rawURL = extractDestinationURL(from: rawDestination)
    return (label, rawURL, text.index(after: closeParen))
  }

  /// 从 Markdown 链接目标中剥离可选尖括号及尾部标题说明。
  private static func extractDestinationURL(from destination: String) -> String {
    if destination.hasPrefix("<"), let end = destination.firstIndex(of: ">") {
      return String(destination[destination.index(after: destination.startIndex)..<end])
    }
    if let space = destination.firstIndex(where: \.isWhitespace) {
      return String(destination[..<space])
    }
    return destination
  }

  /// 查找支持转义与嵌套平衡的配对括号闭合位置。
  private static func findMatchingDelimiter(
    open: Character,
    close: Character,
    in text: String,
    at start: String.Index
  ) -> String.Index? {
    var depth = 0
    var cursor = start
    while cursor < text.endIndex {
      let ch = text[cursor]
      if ch == "\\" {
        let next = text.index(after: cursor)
        cursor = next < text.endIndex ? text.index(after: next) : next
        continue
      }
      if ch == open {
        depth += 1
      } else if ch == close {
        depth -= 1
        if depth == 0 { return cursor }
      }
      cursor = text.index(after: cursor)
    }
    return nil
  }

  /// 消费粗斜体、加粗、删除线与斜体定界符包裹的富文本片段。
  private static func consumeDelimitedStyle(
    in text: String,
    at index: String.Index,
    depth: Int
  ) -> (nodes: [MarkdownInline], nextIndex: String.Index)? {
    let slice = text[index...]
    if slice.hasPrefix("***") {
      return consumeSymmetricDelimiter("***", in: text, at: index, depth: depth) {
        [.strong([.emphasis($0)])]
      }
    }
    if slice.hasPrefix("**") {
      return consumeSymmetricDelimiter("**", in: text, at: index, depth: depth) { [.strong($0)] }
    }
    if slice.hasPrefix("__"), isUnderscoreOpenBoundary(in: text, at: index) {
      return consumeSymmetricDelimiter("__", in: text, at: index, depth: depth, checkWordEnd: true)
      {
        [.strong($0)]
      }
    }
    if slice.hasPrefix("~~") {
      return consumeSymmetricDelimiter("~~", in: text, at: index, depth: depth) {
        [.strikethrough($0)]
      }
    }
    if slice.hasPrefix("*") {
      return consumeSymmetricDelimiter("*", in: text, at: index, depth: depth) { [.emphasis($0)] }
    }
    if slice.hasPrefix("_"), isUnderscoreOpenBoundary(in: text, at: index) {
      return consumeSymmetricDelimiter("_", in: text, at: index, depth: depth, checkWordEnd: true) {
        [.emphasis($0)]
      }
    }
    return nil
  }

  /// 查找并消费对称样式定界符之间的行内子节点。
  private static func consumeSymmetricDelimiter(
    _ delimiter: String,
    in text: String,
    at start: String.Index,
    depth: Int,
    checkWordEnd: Bool = false,
    wrap: ([MarkdownInline]) -> [MarkdownInline]
  ) -> (nodes: [MarkdownInline], nextIndex: String.Index)? {
    guard let contentStart = text.index(start, offsetBy: delimiter.count, limitedBy: text.endIndex)
    else { return nil }
    guard contentStart < text.endIndex, !text[contentStart].isWhitespace else { return nil }
    guard
      let closeRange = findClosingDelimiter(
        delimiter,
        in: text,
        from: contentStart,
        checkWordEnd: checkWordEnd
      )
    else { return nil }
    let inner = String(text[contentStart..<closeRange.lowerBound])
    guard !inner.isEmpty, let last = inner.last, !last.isWhitespace else { return nil }
    let children = parseSegment(inner, depth: depth + 1)
    return (wrap(children), closeRange.upperBound)
  }

  /// 跳过行内代码并定位合法的闭合样式定界符范围。
  private static func findClosingDelimiter(
    _ delimiter: String,
    in text: String,
    from start: String.Index,
    checkWordEnd: Bool
  ) -> Range<String.Index>? {
    var cursor = start
    while cursor < text.endIndex {
      let ch = text[cursor]
      if ch == "\n" { return nil }
      if ch == "\\" {
        let next = text.index(after: cursor)
        cursor = next < text.endIndex ? text.index(after: next) : next
        continue
      }
      if ch == "`", let code = consumeCodeSpan(in: text, at: cursor) {
        cursor = code.nextIndex
        continue
      }
      if text[cursor...].hasPrefix(delimiter) {
        let end = text.index(cursor, offsetBy: delimiter.count)
        let boundaryOK = !checkWordEnd || isUnderscoreCloseBoundary(in: text, after: end)
        let prev = text.index(before: cursor)
        if boundaryOK, !text[prev].isWhitespace {
          return cursor..<end
        }
      }
      cursor = text.index(after: cursor)
    }
    return nil
  }

  /// 判断下划线强调起始符前是否处于词边界以保护蛇形命名标识符。
  private static func isUnderscoreOpenBoundary(in text: String, at index: String.Index) -> Bool {
    guard index > text.startIndex else { return true }
    let prev = text[text.index(before: index)]
    return !(prev.isASCII && (prev.isLetter || prev.isNumber))
  }

  /// 判断下划线强调闭合符后是否处于词边界以保护蛇形命名标识符。
  private static func isUnderscoreCloseBoundary(in text: String, after end: String.Index) -> Bool {
    guard end < text.endIndex else { return true }
    let next = text[end]
    return !(next.isASCII && (next.isLetter || next.isNumber))
  }

  /// 消费正文中的裸 HTTP/HTTPS 链接并自动修剪尾部标点。
  private static func consumeBareURL(
    in text: String,
    at index: String.Index
  ) -> (nodes: [MarkdownInline], nextIndex: String.Index)? {
    let slice = text[index...]
    let lowerPrefix = slice.prefix(8).lowercased()
    guard lowerPrefix.hasPrefix("https://") || lowerPrefix.hasPrefix("http://") else { return nil }
    if index > text.startIndex {
      let prev = text[text.index(before: index)]
      if prev.isASCII && (prev.isLetter || prev.isNumber) {
        return nil
      }
    }
    var end = index
    while end < text.endIndex, !text[end].isWhitespace, text[end] != "<", text[end] != ">" {
      end = text.index(after: end)
    }
    var candidate = String(text[index..<end])
    candidate = trimTrailingURLPunctuation(candidate)
    guard !candidate.isEmpty, let safeURL = validatedSafeURL(candidate) else { return nil }
    let consumedEnd = text.index(index, offsetBy: candidate.count)
    let label = friendlyLinkLabel(for: safeURL)
    return ([.link(label: [.text(label)], url: safeURL)], consumedEnd)
  }

  /// 剥离紧贴在裸链接末尾的非 URL 句末标点与未配对右括号。
  private static func trimTrailingURLPunctuation(_ raw: String) -> String {
    var value = raw
    while let last = value.last {
      if urlTrailingTrim.contains(last) {
        value.removeLast()
        continue
      }
      if last == ")" {
        let opens = value.count { $0 == "(" }
        let closes = value.count { $0 == ")" }
        if closes > opens {
          value.removeLast()
          continue
        }
      }
      break
    }
    return value
  }

  /// 消费符合 GitHub 用户名规范的 `@mention` 引用片段。
  private static func consumeMention(
    in text: String,
    at index: String.Index
  ) -> (nodes: [MarkdownInline], nextIndex: String.Index)? {
    if index > text.startIndex {
      let prev = text[text.index(before: index)]
      if prev.isASCII && (prev.isLetter || prev.isNumber || prev == "." || prev == "_") {
        return nil
      }
    }
    let handleStart = text.index(after: index)
    guard handleStart < text.endIndex else { return nil }
    let first = text[handleStart]
    guard first.isASCII && (first.isLetter || first.isNumber) else { return nil }
    var cursor = handleStart
    while cursor < text.endIndex {
      let ch = text[cursor]
      if ch.isASCII && (ch.isLetter || ch.isNumber || ch == "-") {
        cursor = text.index(after: cursor)
      } else {
        break
      }
    }
    let handle = String(text[handleStart..<cursor])
    guard !handle.isEmpty, !handle.hasSuffix("-") else { return nil }
    return ([.mention("@\(handle)")], cursor)
  }

  /// 将累积的纯文本缓冲区刷新为文本节点并清空缓存。
  private static func flushBuffer(_ buffer: inout String, into nodes: inout [MarkdownInline]) {
    guard !buffer.isEmpty else { return }
    nodes.append(.text(buffer))
    buffer.removeAll(keepingCapacity: true)
  }

  /// 合并相邻的纯文本节点以减少富文本构建开销。
  private static func mergeAdjacentText(_ nodes: [MarkdownInline]) -> [MarkdownInline] {
    var merged: [MarkdownInline] = []
    for node in nodes {
      if case .text(let next) = node, case .text(let prev) = merged.last {
        merged[merged.count - 1] = .text(prev + next)
      } else {
        merged.append(node)
      }
    }
    return merged
  }
}
