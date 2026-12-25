// 对第三方云盘 OAuth 令牌、认证头、查询参数与错误日志执行强制脱敏，防止凭证明文外泄。

import Foundation

/// 提供无状态 OAuth 令牌、凭证字段与回调链接敏感参数的统一脱敏工具。
public enum CloudTokenRedactor {
  private static let redactedMarker = "[REDACTED]"  // 敏感令牌与凭证脱敏占位文本
  private static let sensitiveQueryNames: Set<String> = [  // URL 查询参数中必须脱敏的 OAuth 键集合
    "access_token",
    "refresh_token",
    "id_token",
    "client_secret",
    "code_verifier",
    "code",
    "state",
    "token",
  ]
  private static let sensitiveJSONKeys: [String] = [  // JSON 载荷中必须脱敏的凭证字段键名集合
    "access_token",
    "refresh_token",
    "id_token",
    "client_secret",
    "code_verifier",
    "authorization",
  ]
  private static let sensitiveFormKeys: [String] = [  // 表单与查询字符串中必须脱敏的键值键名集合
    "access_token",
    "refresh_token",
    "id_token",
    "client_secret",
    "code_verifier",
    "code",
  ]
  private static let tokenPrefixes: [String] = [  // 常见第三方云盘访问与刷新令牌明文前缀
    "ya29.",
    "1//0",
    "sl.",
  ]

  /// 全面擦除文本中的调用方指定密钥、Bearer 头、JSON 凭证字段、查询参数与常见令牌前缀。
  public static func redact(_ text: String, extraSecrets: [String] = []) -> String {
    var result = text
    let orderedSecrets =
      extraSecrets
      .filter { !$0.isEmpty }
      .sorted { $0.count > $1.count }
    for secret in orderedSecrets {
      result = result.replacingOccurrences(of: secret, with: redactedMarker)
    }
    result = replaceRegex(
      in: result,
      pattern: #"(?i)(Bearer\s+)[^\s"',;&\}\]\)\>#]+"#,
      template: "$1[REDACTED]"
    )
    for key in sensitiveJSONKeys {
      result = replaceRegex(
        in: result,
        pattern: #"(?i)("\#(key)"\s*:\s*")([^"\\]*(?:\\.[^"\\]*)*)(")"#,
        template: "$1[REDACTED]$3"
      )
    }
    for key in sensitiveFormKeys {
      result = replaceRegex(
        in: result,
        pattern: #"(?i)((?:^|[?&;\s"'])\#(key)=)[^\s"',;&\}\]\)\>#]+"#,
        template: "$1[REDACTED]"
      )
    }
    for prefix in tokenPrefixes {
      let escaped = NSRegularExpression.escapedPattern(for: prefix)
      result = replaceRegex(
        in: result,
        pattern: #"\#(escaped)[^\s"',;&\}\]\)\>#]{4,}"#,
        template: redactedMarker
      )
    }
    return result
  }

  /// 对 URL 中携带的 OAuth 授权码、令牌与状态参数进行脱敏并返回可安全记录的字符串。
  public static func redactedURL(_ url: URL) -> String {
    guard var components = URLComponents(url: url, resolvingAgainstBaseURL: false) else {
      return redact(url.absoluteString)
    }
    if let items = components.queryItems, !items.isEmpty {
      components.queryItems = items.map { item in
        if sensitiveQueryNames.contains(item.name.lowercased()) {
          return URLQueryItem(name: item.name, value: redactedMarker)
        }
        return item
      }
    }
    return redact(components.string ?? url.absoluteString)
  }

  /// 提取错误描述并强制执行 OAuth 敏感令牌脱敏后再交由界面或日志展示。
  public static func redactedError(_ error: any Error, extraSecrets: [String] = []) -> String {
    redact(error.localizedDescription, extraSecrets: extraSecrets)
  }

  /// 使用正则表达式安全替换敏感片段，若正则构造失败则原样返回以杜绝崩溃。
  private static func replaceRegex(
    in text: String,
    pattern: String,
    template: String
  ) -> String {
    guard let regex = try? NSRegularExpression(pattern: pattern) else {
      return text
    }
    let range = NSRange(text.startIndex..<text.endIndex, in: text)
    return regex.stringByReplacingMatches(in: text, range: range, withTemplate: template)
  }
}
