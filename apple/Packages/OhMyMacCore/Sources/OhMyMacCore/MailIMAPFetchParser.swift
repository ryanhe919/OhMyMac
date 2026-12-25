// 提供支持多字面量识别、引号与括号深度感知的 IMAP FETCH 顶层属性解析器。

import Foundation

/// 解析单条 IMAP `UID FETCH` 响应的行尾字面量、邮件头前缀与顶层属性，避免误匹配引号内伪造字段。
enum IMAPFetchResponseParser {
  /// 拆解行尾 `{<n>}` 字面量标记，返回去除 `{<n>}` 后的前缀与正整数/零字节长度。
  static func splitTrailingLiteral(in line: String) -> (prefix: String, byteCount: Int)? {
    guard line.hasSuffix("}"), let open = line.lastIndex(of: "{") else { return nil }
    let digits = line[line.index(after: open)..<line.index(before: line.endIndex)]
    guard !digits.isEmpty, digits.allSatisfy({ $0.isASCII && $0.isNumber }),
      let count = Int(digits)
    else {
      return nil
    }
    return (String(line[..<open]), count)
  }

  /// 判断当前行尾字面量前缀是否紧接在 `BODY[HEADER.FIELDS ...]` 之后（区别于 BODYSTRUCTURE 字面量）。
  static func isHeaderFieldsLiteralPrefix(_ prefix: String) -> Bool {
    let trimmed = prefix.trimmingCharacters(in: .whitespaces)
    guard !trimmed.isEmpty else { return false }
    let upper = trimmed.uppercased()
    guard let bodyRange = upper.range(of: "BODY[HEADER.FIELDS", options: .backwards) else {
      return false
    }
    let tail = upper[bodyRange.lowerBound...]
    guard !tail.contains("\"") else { return false }
    guard let closeBracket = tail.firstIndex(of: "]") else { return false }
    let afterBracket = tail[tail.index(after: closeBracket)...]
    if afterBracket.isEmpty {
      return true
    }
    guard afterBracket.first == "<", afterBracket.last == ">" else { return false }
    let originDigits = afterBracket.dropFirst().dropLast()
    return !originDigits.isEmpty && originDigits.allSatisfy { $0.isASCII && $0.isNumber }
  }

  /// 从组装后的完整 FETCH 响应行按顶层键值提取 UID、FLAGS、RFC822.SIZE 与 BODYSTRUCTURE。
  static func buildFetchJSONItem(
    metaLine: String,
    rawHeaders: String,
    mailbox: String
  ) -> [String: Any]? {
    let attrs = extractTopLevelAttributes(from: metaLine)
    guard let uidRaw = attrs["UID"], let uid = UInt32(uidRaw), uid > 0 else {
      return nil
    }
    let sizeBytes = attrs["RFC822.SIZE"].flatMap(UInt64.init) ?? 0
    var dto: [String: Any] = [
      "uid": uid,
      "mailbox": mailbox,
      "size_bytes": sizeBytes,
      "raw_headers": rawHeaders,
    ]
    if let flagsRaw = attrs["FLAGS"] {
      dto["flags_raw"] = flagsRaw
    }
    if let bodyStructure = attrs["BODYSTRUCTURE"] {
      dto["bodystructure"] = bodyStructure
    }
    return dto
  }

  /// 在外层 `FETCH (...)` 括号内部按顶层成对扫描属性名与值，严格跳过引号字符串与 `{len}\r\n` 字面量。
  static func extractTopLevelAttributes(from metaLine: String) -> [String: String] {
    guard let fetchRange = metaLine.range(of: " FETCH ", options: .caseInsensitive) else {
      return [:]
    }
    let bytes = Array(metaLine[fetchRange.upperBound...].utf8)
    var pos = 0
    skipSpaces(bytes, &pos)
    guard pos < bytes.count, bytes[pos] == 0x28 else { return [:] }
    pos += 1
    var attributes: [String: String] = [:]
    while pos < bytes.count {
      skipSpaces(bytes, &pos)
      if pos >= bytes.count || bytes[pos] == 0x29 {
        break
      }
      let key = readAttributeKey(bytes, &pos).uppercased()
      skipSpaces(bytes, &pos)
      guard !key.isEmpty, pos < bytes.count, bytes[pos] != 0x29 else { break }
      let value = readAttributeValue(bytes, &pos)
      if attributes[key] == nil {
        attributes[key] = value
      }
    }
    return attributes
  }

  /// 跳过 ASCII 空白字符（空格、制表符与回车换行）。
  private static func skipSpaces(_ bytes: [UInt8], _ pos: inout Int) {
    while pos < bytes.count {
      let b = bytes[pos]
      if b == 0x20 || b == 0x09 || b == 0x0D || b == 0x0A {
        pos += 1
      } else {
        break
      }
    }
  }

  /// 读取单个顶层 FETCH 属性键名（完整保留 `BODY[HEADER.FIELDS (...)]<0>` 方括号区间）。
  private static func readAttributeKey(_ bytes: [UInt8], _ pos: inout Int) -> String {
    let start = pos
    var bracketDepth = 0
    while pos < bytes.count {
      let b = bytes[pos]
      if b == 0x5B {
        bracketDepth += 1
        pos += 1
      } else if b == 0x5D {
        bracketDepth = max(0, bracketDepth - 1)
        pos += 1
      } else if bracketDepth == 0 && (b == 0x20 || b == 0x09 || b == 0x28 || b == 0x29) {
        break
      } else {
        pos += 1
      }
    }
    return String(decoding: bytes[start..<pos], as: UTF8.self)
  }

  /// 读取紧跟属性键后的平衡括号表达式、引号字符串、字节字面量或普通原子值。
  private static func readAttributeValue(_ bytes: [UInt8], _ pos: inout Int) -> String {
    let start = pos
    let first = bytes[pos]
    if first == 0x28 {
      consumeBalancedParens(bytes, &pos)
    } else if first == 0x22 {
      consumeQuotedString(bytes, &pos)
    } else if first == 0x7B {
      consumeLiteral(bytes, &pos)
    } else {
      while pos < bytes.count {
        let b = bytes[pos]
        if b == 0x20 || b == 0x09 || b == 0x0D || b == 0x0A || b == 0x29 {
          break
        }
        pos += 1
      }
    }
    return String(decoding: bytes[start..<pos], as: UTF8.self)
  }

  /// 完整推进经过一对平衡括号，内部自动跳过引号转义与 `{len}\r\n<len bytes>` 字面量。
  private static func consumeBalancedParens(_ bytes: [UInt8], _ pos: inout Int) {
    var depth = 0
    while pos < bytes.count {
      let b = bytes[pos]
      if b == 0x22 {
        consumeQuotedString(bytes, &pos)
      } else if b == 0x7B {
        consumeLiteral(bytes, &pos)
      } else if b == 0x28 {
        depth += 1
        pos += 1
      } else if b == 0x29 {
        depth -= 1
        pos += 1
        if depth == 0 {
          return
        }
      } else {
        pos += 1
      }
    }
  }

  /// 完整推进经过双引号字符串并正确处理 `\"` 与 `\\` 转义序列。
  private static func consumeQuotedString(_ bytes: [UInt8], _ pos: inout Int) {
    guard pos < bytes.count, bytes[pos] == 0x22 else { return }
    pos += 1
    while pos < bytes.count {
      let b = bytes[pos]
      if b == 0x5C {
        pos = min(pos + 2, bytes.count)
      } else if b == 0x22 {
        pos += 1
        return
      } else {
        pos += 1
      }
    }
  }

  /// 完整推进经过 `{len}\r\n<len bytes>` 形式的 IMAP 字节字面量。
  private static func consumeLiteral(_ bytes: [UInt8], _ pos: inout Int) {
    guard pos < bytes.count, bytes[pos] == 0x7B else { return }
    var cursor = pos + 1
    let digitStart = cursor
    while cursor < bytes.count, bytes[cursor] >= 0x30, bytes[cursor] <= 0x39 {
      cursor += 1
    }
    guard cursor > digitStart, cursor < bytes.count, bytes[cursor] == 0x7D else {
      pos += 1
      return
    }
    let digitSlice = bytes[digitStart..<cursor]
    let length = Int(String(decoding: digitSlice, as: UTF8.self)) ?? 0
    cursor += 1
    if cursor < bytes.count && bytes[cursor] == 0x0D {
      cursor += 1
    }
    if cursor < bytes.count && bytes[cursor] == 0x0A {
      cursor += 1
    }
    pos = min(cursor + max(0, length), bytes.count)
  }
}
