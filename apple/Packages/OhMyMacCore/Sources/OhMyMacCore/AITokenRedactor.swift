// 对大模型 API 密钥、OAuth 令牌、认证头、查询参数、JWT 与错误文本执行强制脱敏。

import Foundation

/// 提供无状态的大模型 API 密钥、OAuth 令牌、JWT 与 URL 敏感参数的统一脱敏工具。
public enum AITokenRedactor {
  private static let redactedMarker = "[REDACTED]"  // 敏感凭证明文统一脱敏占位文案
  private static let sensitiveQueryNames: Set<String> = [  // URL 查询与片段参数中必须脱敏的键名集合
    "key",
    "api_key",
    "apikey",
    "x-goog-api-key",
    "access_token",
    "refresh_token",
    "id_token",
    "client_secret",
    "code_verifier",
    "code",
    "state",
    "token",
  ]
  private static let anthropicKeyRegex = compileRegex(  // 预编译 Anthropic API 密钥明文脱敏正则
    "sk-ant-[A-Za-z0-9_-]{20,}"
  )
  private static let openAIProjKeyRegex = compileRegex(  // 预编译 OpenAI 项目级密钥明文脱敏正则
    "sk-proj-[A-Za-z0-9_-]{10,}"
  )
  private static let openAIKeyRegex = compileRegex(  // 预编译 OpenAI 通用密钥明文脱敏正则
    "sk-[A-Za-z0-9_-]{10,}"
  )
  private static let googleAPIKeyRegex = compileRegex(  // 预编译 Google AI Studio 密钥明文脱敏正则
    "AIza[0-9A-Za-z_-]{20,}"
  )
  private static let githubTokenRegex = compileRegex(  // 预编译 GitHub 经典与细粒度 PAT 令牌脱敏正则
    "(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})"
  )
  private static let awsAccessKeyRegex = compileRegex(  // 预编译 AWS 访问密钥 ID 脱敏正则
    "\\b(?:AKIA|ASIA)[0-9A-Z]{16}\\b"
  )
  private static let slackTokenRegex = compileRegex(  // 预编译 Slack API 令牌明文脱敏正则
    "xox[baprs]-[0-9A-Za-z-]{20,}"
  )
  private static let bearerRegex = compileRegex(  // 预编译 Bearer 认证头令牌脱敏正则
    "(?i)(Bearer\\s+)[^\\s\"',;&\\}\\]\\)>#]+"
  )
  private static let googleHeaderRegex = compileRegex(  // 预编译 x-goog-api-key 请求头明文脱敏正则
    "(?i)(x-goog-api-key\\s*[:=]\\s*\"?)[^\\s\"',;&\\}\\]\\)>#]+"
  )
  private static let jsonSecretRegex = compileRegex(  // 预编译 JSON 敏感凭证键值脱敏正则
    "(?i)(\"(?:api_key|apikey|x-goog-api-key|access_token|refresh_token|id_token|client_secret|code_verifier|authorization|code|token)\"\\s*:\\s*\")([^\"\\\\]*(?:\\\\.[^\"\\\\]*)*)(\")"
  )
  private static let formSecretRegex = compileRegex(  // 预编译查询字符串与表单敏感键值对脱敏正则
    "(?i)((?:^|[?&#;\\s\"'])(?:key|api_key|apikey|x-goog-api-key|access_token|refresh_token|id_token|client_secret|code_verifier|code|state|token)=)[^\\s\"',;&\\}\\]\\)>#]+"
  )
  private static let jwtRegex = compileRegex(  // 预编译三段式 JWT 令牌明文脱敏正则
    "\\beyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\b"
  )

  /// 全面擦除文本中的调用方指定密钥、OpenAI/Google API Key、Bearer 头、JWT 与查询/JSON 凭证。
  public static func redact(_ text: String, extraSecrets: [String] = []) -> String {
    var result = text
    let orderedSecrets =
      extraSecrets
      .filter { !$0.isEmpty }
      .sorted { $0.count > $1.count }
    for secret in orderedSecrets {
      result = result.replacingOccurrences(of: secret, with: redactedMarker)
    }
    result = applyRegex(anthropicKeyRegex, to: result, template: redactedMarker)
    result = applyRegex(openAIProjKeyRegex, to: result, template: redactedMarker)
    result = applyRegex(openAIKeyRegex, to: result, template: redactedMarker)
    result = applyRegex(googleAPIKeyRegex, to: result, template: redactedMarker)
    result = applyRegex(githubTokenRegex, to: result, template: redactedMarker)
    result = applyRegex(awsAccessKeyRegex, to: result, template: redactedMarker)
    result = applyRegex(slackTokenRegex, to: result, template: redactedMarker)
    result = applyRegex(bearerRegex, to: result, template: "$1[REDACTED]")
    result = applyRegex(googleHeaderRegex, to: result, template: "$1[REDACTED]")
    result = applyRegex(jsonSecretRegex, to: result, template: "$1[REDACTED]$3")
    result = applyRegex(formSecretRegex, to: result, template: "$1[REDACTED]")
    result = applyRegex(jwtRegex, to: result, template: redactedMarker)
    return result
  }

  /// 对 URL 中的凭据段、敏感查询参数与片段执行脱敏并返回安全日志字符串。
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

  /// 提取错误描述并强制执行密钥与令牌脱敏后再交由界面或日志展示。
  public static func redactedError(_ error: any Error, extraSecrets: [String] = []) -> String {
    redact(error.localizedDescription, extraSecrets: extraSecrets)
  }

  /// 对 URL 片段中的键值对与疑似令牌片段逐段脱敏。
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

  /// 预编译静态正则表达式并在模式异常时安全返回 nil。
  private static func compileRegex(_ pattern: String) -> NSRegularExpression? {
    try? NSRegularExpression(pattern: pattern)
  }

  /// 使用预编译正则对目标文本执行敏感内容替换。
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
