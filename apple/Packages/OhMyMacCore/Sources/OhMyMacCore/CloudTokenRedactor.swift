// 对第三方云盘 OAuth 令牌、认证头、查询参数、片段与错误日志执行强制脱敏，防止凭证明文外泄。

import Foundation

/// 提供无状态 OAuth 令牌、JWT、凭证字段与回调链接敏感参数的统一脱敏工具。
public enum CloudTokenRedactor {
  private static let redactedMarker = "[REDACTED]"  // 敏感令牌与凭证脱敏占位文本
  private static let sensitiveQueryNames: Set<String> = [  // URL 查询与片段参数中必须脱敏的 OAuth 键集合
    "access_token",
    "refresh_token",
    "id_token",
    "client_secret",
    "code_verifier",
    "code",
    "state",
    "token",
  ]
  private static let bearerRegex = compileRegex(  // 预编译 Bearer 认证头脱敏正则
    #"(?i)(Bearer\s+)[^\s"',;&\}\]\)\>#]+"#
  )
  private static let jsonSecretRegex = compileRegex(  // 预编译 JSON 敏感凭证键值脱敏正则
    #"(?i)("(?:access_token|refresh_token|id_token|client_secret|code_verifier|authorization|code|token)"\s*:\s*")([^"\\]*(?:\\.[^"\\]*)*)(")"#
  )
  private static let formSecretRegex = compileRegex(  // 预编译查询字符串与片段键值对脱敏正则
    #"(?i)((?:^|[?&#;\s"'])(?:access_token|refresh_token|id_token|client_secret|code_verifier|code|state|token)=)[^\s"',;&\}\]\)\>#]+"#
  )
  private static let jwtRegex = compileRegex(  // 预编译三段式 JWT 令牌明文脱敏正则
    #"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"#
  )
  private static let tokenPrefixRegex = compileRegex(  // 预编译常见云盘令牌明文前缀脱敏正则
    #"(?:ya29\.|1//0|sl\.)[^\s"',;&\}\]\)\>#]{4,}"#
  )

  /// 全面擦除文本中的调用方指定密钥、Bearer 头、JSON 凭证、查询/片段参数、JWT 与令牌前缀。
  public static func redact(_ text: String, extraSecrets: [String] = []) -> String {
    var result = text
    let orderedSecrets =
      extraSecrets
      .filter { !$0.isEmpty }
      .sorted { $0.count > $1.count }
    for secret in orderedSecrets {
      result = result.replacingOccurrences(of: secret, with: redactedMarker)
    }
    result = applyRegex(bearerRegex, to: result, template: "$1[REDACTED]")
    result = applyRegex(jsonSecretRegex, to: result, template: "$1[REDACTED]$3")
    result = applyRegex(formSecretRegex, to: result, template: "$1[REDACTED]")
    result = applyRegex(jwtRegex, to: result, template: redactedMarker)
    result = applyRegex(tokenPrefixRegex, to: result, template: redactedMarker)
    return result
  }

  /// 对 URL 中携带的 OAuth 授权码、令牌、凭据段与片段敏感参数脱敏并返回安全日志字符串。
  public static func redactedURL(_ url: URL) -> String {
    guard var components = URLComponents(url: url, resolvingAgainstBaseURL: false) else {
      return redact(url.absoluteString)
    }
    if components.user != nil {
      components.user = redactedMarker
    }
    if components.password != nil {
      components.password = redactedMarker
    }
    if let items = components.queryItems, !items.isEmpty {
      components.queryItems = items.map { item in
        if sensitiveQueryNames.contains(item.name.lowercased()) {
          return URLQueryItem(name: item.name, value: redactedMarker)
        }
        return item
      }
    }
    if let fragment = components.fragment, !fragment.isEmpty {
      components.fragment = redactFragment(fragment)
    }
    return redact(components.string ?? url.absoluteString)
  }

  /// 提取错误描述并强制执行 OAuth 敏感令牌脱敏后再交由界面或日志展示。
  public static func redactedError(_ error: any Error, extraSecrets: [String] = []) -> String {
    redact(error.localizedDescription, extraSecrets: extraSecrets)
  }

  /// 对 URL `#fragment` 内的敏感键值对或令牌片段执行脱敏。
  private static func redactFragment(_ fragment: String) -> String {
    let parts = fragment.split(separator: "&", omittingEmptySubsequences: false)
    let scrubbed = parts.map { part -> String in
      let raw = String(part)
      guard let eqIdx = raw.firstIndex(of: "=") else {
        return redact(raw)
      }
      let key = String(raw[..<eqIdx])
      if sensitiveQueryNames.contains(key.lowercased()) {
        return "\(key)=\(redactedMarker)"
      }
      return redact(raw)
    }
    return scrubbed.joined(separator: "&")
  }

  /// 预编译静态正则表达式，若模式异常则返回 nil 避免崩溃。
  private static func compileRegex(_ pattern: String) -> NSRegularExpression? {
    try? NSRegularExpression(pattern: pattern)
  }

  /// 使用预编译正则执行敏感文本替换。
  private static func applyRegex(
    _ regex: NSRegularExpression?,
    to text: String,
    template: String
  ) -> String {
    guard let regex else { return text }
    let range = NSRange(text.startIndex..<text.endIndex, in: text)
    return regex.stringByReplacingMatches(in: text, range: range, withTemplate: template)
  }
}
