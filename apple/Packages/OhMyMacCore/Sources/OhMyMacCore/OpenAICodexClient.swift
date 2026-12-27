// 实现 OpenAI Codex OAuth 订阅后端 SSE 流式解析、结构化批量复核与 401 单次刷新重试。

import Foundation

/// 解析 OpenAI Codex Responses 接口返回的 SSE 事件流或纯 JSON 兜底载荷。
public enum AICodexSSEParser {
  /// 从 SSE 流数据（含 delta/done/completed 事件）或纯 JSON 响应中提取完整输出文本。
  public static func extractText(from data: Data) throws -> String {
    guard let rawText = String(data: data, encoding: .utf8) else {
      throw AIReviewError.invalidResponse("Codex response is not valid UTF-8")
    }
    let trimmed = rawText.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty else {
      throw AIReviewError.invalidResponse("Codex response body was empty")
    }
    if trimmed.hasPrefix("{") {
      return try OpenAIAPIClient.extractResponseText(from: data)
    }
    return try parseSSELines(trimmed)
  }

  /// 逐行解析 SSE `data:` 事件载荷并汇总文本分片、完成文本或服务端错误事件。
  private static func parseSSELines(_ text: String) throws -> String {
    var deltaBuffer = ""
    var doneText: String?
    var completedText: String?
    for rawLine in text.components(separatedBy: .newlines) {
      let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
      guard line.hasPrefix("data:") else { continue }
      let payload = String(line.dropFirst(5)).trimmingCharacters(in: .whitespaces)
      if payload.isEmpty || payload == "[DONE]" { continue }
      guard let jsonData = payload.data(using: .utf8),
        let event = try? JSONSerialization.jsonObject(with: jsonData) as? [String: Any]
      else {
        continue
      }
      try processSSEEvent(
        event,
        deltaBuffer: &deltaBuffer,
        doneText: &doneText,
        completedText: &completedText
      )
    }
    if !deltaBuffer.isEmpty { return deltaBuffer }
    if let doneText, !doneText.isEmpty { return doneText }
    if let completedText, !completedText.isEmpty { return completedText }
    throw AIReviewError.invalidResponse("Codex SSE stream did not contain output text")
  }

  /// 按事件类型提取单条 SSE JSON 事件的增量文本、终态文本或错误详情。
  private static func processSSEEvent(
    _ event: [String: Any],
    deltaBuffer: inout String,
    doneText: inout String?,
    completedText: inout String?
  ) throws {
    let eventType = (event["type"] as? String) ?? ""
    if eventType == "error" || eventType == "response.failed" {
      let message = extractSSEErrorMessage(from: event)
      throw AIReviewError.invalidResponse(AITokenRedactor.redact(message))
    }
    if eventType == "response.output_text.delta", let delta = event["delta"] as? String {
      deltaBuffer.append(delta)
      return
    }
    if eventType == "response.output_text.done", let text = event["text"] as? String {
      doneText = text
      return
    }
    if eventType == "response.completed",
      let responseDict = event["response"] as? [String: Any],
      let responseData = try? JSONSerialization.data(withJSONObject: responseDict),
      let extracted = try? OpenAIAPIClient.extractResponseText(from: responseData)
    {
      completedText = extracted
    }
  }

  /// 从 SSE 错误或失败事件中提取脱敏前错误消息。
  private static func extractSSEErrorMessage(from event: [String: Any]) -> String {
    if let errorObj = event["error"] as? [String: Any],
      let msg = errorObj["message"] as? String,
      !msg.isEmpty
    {
      return msg
    }
    if let responseObj = event["response"] as? [String: Any],
      let errorObj = responseObj["error"] as? [String: Any],
      let msg = errorObj["message"] as? String,
      !msg.isEmpty
    {
      return msg
    }
    return "Codex stream reported failure"
  }
}

/// 负责经由 OpenAI Codex OAuth 凭证调用 `chatgpt.com/backend-api/codex/responses` 后端。
public final class OpenAICodexClient: Sendable {
  public static let responsesEndpoint =  // OpenAI Codex Responses 端点地址
    "https://chatgpt.com/backend-api/codex/responses"
  private static let originatorValue = "codex_cli_rs"  // Codex 后端要求的来源请求头标识
  private static let maxThumbnailsPerRequest = 12  // 单次请求最多附加的相似图片缩略图数量

  private let oauthClient: OpenAICodexOAuthClient
  private let transport: any AIHTTPTransporting
  private let nowProvider: @Sendable () -> Int64

  /// 初始化 OpenAI Codex 客户端并注入 OAuth 客户端与安全 HTTP 传输层。
  public init(
    oauthClient: OpenAICodexOAuthClient = OpenAICodexOAuthClient(),
    transport: any AIHTTPTransporting = RedirectBlockingAIHTTPTransport(),
    nowProvider: @escaping @Sendable () -> Int64 = { Int64(Date().timeIntervalSince1970) }
  ) {
    self.oauthClient = oauthClient
    self.transport = transport
    self.nowProvider = nowProvider
  }

  /// 使用 Codex OAuth 凭证发起流式结构化批量复核，遇到 401 时强制刷新令牌并重试一次。
  public func review(
    domain: AIReviewDomain,
    items: [AIReviewItemInput],
    config: AIProviderConfig,
    contextHint: String? = nil
  ) async throws -> AIReviewBatchResult {
    let normalized = config.normalized()
    let modelID = normalized.selectedModel(for: .openAICodexOAuth)
    let attachThumbnails = AIReviewPromptBuilder.shouldAttachThumbnails(
      domain: domain,
      config: normalized,
      items: items
    )
    let instructions = AIReviewPromptBuilder.systemInstructions(
      for: domain,
      languageMode: normalized.responseLanguageMode,
      includeThumbnails: attachThumbnails
    )
    let encodedPrompt = try AIReviewPromptBuilder.buildAliasedPrompt(
      domain: domain,
      items: items,
      contextHint: contextHint
    )
    let contentParts = buildInputContentParts(
      promptJSON: encodedPrompt.promptJSON,
      items: items,
      realIDToAlias: encodedPrompt.realIDToAlias,
      includeThumbnails: attachThumbnails
    )
    let bodyDict: [String: Any] = [
      "model": modelID,
      "instructions": instructions,
      "input": [
        [
          "role": "user",
          "content": contentParts,
        ]
      ],
      "store": false,
      "stream": true,
      "text": [
        "format": AIReviewPromptBuilder.openAIResponseFormat()
      ],
    ]
    let data = try await sendWithSingleAuthRetry(body: bodyDict)
    let extractedText = try AICodexSSEParser.extractText(from: data)
    let now = nowProvider()
    let parsed = try AIReviewPromptBuilder.parseStructuredVerdicts(
      jsonText: extractedText,
      requestedItemIDs: items.map(\.id),
      provider: .openAICodexOAuth,
      modelID: modelID,
      nowEpochSecs: now,
      aliasToRealID: encodedPrompt.aliasToRealID
    )
    return AIReviewBatchResult(
      domain: domain,
      verdicts: parsed.verdicts,
      batchSummary: parsed.batchSummary,
      provider: .openAICodexOAuth,
      modelID: modelID,
      usedThumbnails: attachThumbnails,
      reviewedAtEpochSecs: now
    )
  }

  /// 向 Codex 后端发送极简流式连通探针（含 401 自动刷新重试）并统计响应延迟。
  public func testConnection(config: AIProviderConfig) async -> AIConnectionTestResult {
    let normalized = config.normalized()
    let modelID = normalized.selectedModel(for: .openAICodexOAuth)
    let start = ContinuousClock.now
    do {
      let bodyDict: [String: Any] = [
        "model": modelID,
        "instructions": "Reply with OK.",
        "input": [
          [
            "role": "user",
            "content": [
              ["type": "input_text", "text": "ping"]
            ],
          ]
        ],
        "store": false,
        "stream": true,
      ]
      let data = try await sendWithSingleAuthRetry(body: bodyDict)
      _ = try AICodexSSEParser.extractText(from: data)
      let millis = Self.elapsedMillis(since: start)
      return AIConnectionTestResult(
        provider: .openAICodexOAuth,
        modelID: modelID,
        succeeded: true,
        latencyMillis: millis,
        message: AIReviewLabels.connectionTestSucceeded(modelID: modelID, latencyMillis: millis),
        testedAtEpochSecs: nowProvider()
      )
    } catch {
      let millis = Self.elapsedMillis(since: start)
      return AIConnectionTestResult(
        provider: .openAICodexOAuth,
        modelID: modelID,
        succeeded: false,
        latencyMillis: millis,
        message: AIReviewLabels.connectionTestFailed(reason: AITokenRedactor.redactedError(error)),
        testedAtEpochSecs: nowProvider()
      )
    }
  }

  /// 发送 Codex 请求并在首次返回 HTTP 401 时强制刷新 OAuth 凭证后精确重试一次。
  private func sendWithSingleAuthRetry(body: [String: Any]) async throws -> Data {
    let endpointURL = try AIEndpointValidator.validateHTTPSURL(
      Self.responsesEndpoint,
      allowedHosts: [AIEndpointValidator.openAICodexHost]
    )
    let bodyData = try JSONSerialization.data(
      withJSONObject: body,
      options: [.withoutEscapingSlashes]
    )
    let credential = try await oauthClient.validCredential(forceRefresh: false)
    let (data, http) = try await performRequest(
      url: endpointURL,
      bodyData: bodyData,
      credential: credential
    )
    if http.statusCode == 401 {
      let refreshed = try await oauthClient.validCredential(forceRefresh: true)
      let (retryData, retryHTTP) = try await performRequest(
        url: endpointURL,
        bodyData: bodyData,
        credential: refreshed
      )
      try validateHTTPStatus(http: retryHTTP, data: retryData, credential: refreshed)
      return retryData
    }
    try validateHTTPStatus(http: http, data: data, credential: credential)
    return data
  }

  /// 构造携带 Bearer 令牌、账号 ID 与 `codex_cli_rs` 标识的 SSE 请求并发送。
  private func performRequest(
    url: URL,
    bodyData: Data,
    credential: AICodexOAuthCredential
  ) async throws -> (Data, HTTPURLResponse) {
    var request = URLRequest(url: url)
    request.httpMethod = "POST"
    request.setValue("Bearer \(credential.accessToken)", forHTTPHeaderField: "Authorization")
    if let accountID = credential.accountID, !accountID.isEmpty {
      request.setValue(accountID, forHTTPHeaderField: "ChatGPT-Account-ID")
    }
    request.setValue(Self.originatorValue, forHTTPHeaderField: "originator")
    request.setValue("text/event-stream", forHTTPHeaderField: "Accept")
    request.setValue("application/json", forHTTPHeaderField: "Content-Type")
    request.httpBody = bodyData
    return try await transport.send(request)
  }

  /// 校验 Codex 后端 HTTP 状态码并在异常时强制脱敏访问与刷新令牌。
  private func validateHTTPStatus(
    http: HTTPURLResponse,
    data: Data,
    credential: AICodexOAuthCredential
  ) throws {
    guard !(200..<300).contains(http.statusCode) else { return }
    let rawBody = String(data: data, encoding: .utf8) ?? ""
    let secrets = [credential.accessToken, credential.refreshToken, credential.idToken ?? ""]
    let safeMessage = AITokenRedactor.redact(rawBody, extraSecrets: secrets)
    if http.statusCode == 401 {
      throw AIReviewError.oauthFailed("Codex authorization rejected (HTTP 401): \(safeMessage)")
    }
    if http.statusCode == 429 {
      throw AIReviewError.rateLimited(safeMessage)
    }
    throw AIReviewError.httpError(statusCode: http.statusCode, message: safeMessage)
  }

  /// 构造包含脱敏 JSON 载荷及可选相似图片缩略图的输入分片数组。
  private func buildInputContentParts(
    promptJSON: String,
    items: [AIReviewItemInput],
    realIDToAlias: [String: String],
    includeThumbnails: Bool
  ) -> [[String: Any]] {
    var parts: [[String: Any]] = [
      ["type": "input_text", "text": promptJSON]
    ]
    guard includeThumbnails else { return parts }
    var attachedCount = 0
    for item in items {
      guard attachedCount < Self.maxThumbnailsPerRequest,
        let jpegData = item.thumbnailJPEGData,
        !jpegData.isEmpty
      else {
        continue
      }
      attachedCount += 1
      let b64 = jpegData.base64EncodedString()
      let alias = realIDToAlias[item.id] ?? "item-\(attachedCount)"
      parts.append(["type": "input_text", "text": "Thumbnail for itemID: \(alias)"])
      parts.append([
        "type": "input_image",
        "image_url": "data:image/jpeg;base64,\(b64)",
      ])
    }
    return parts
  }

  /// 计算自单调时钟起点至今经过的毫秒数。
  private static func elapsedMillis(since start: ContinuousClock.Instant) -> Int {
    let duration = start.duration(to: .now)
    let ms =
      duration.components.seconds * 1000
      + duration.components.attoseconds / 1_000_000_000_000_000
    return max(0, Int(ms))
  }
}
