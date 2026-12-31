// 实现基于 Google AI Studio Gemini v1beta REST API（仅通过请求头传 Key）的复核、模型列表与连通测试。

import Foundation

/// 负责与 Google AI Studio（Gemini API）通信，严格经由 `x-goog-api-key` 请求头鉴权。
public final class GoogleAIStudioClient: Sendable {
  public static let apiBaseURL =  // Gemini v1beta 官方基础地址
    "https://generativelanguage.googleapis.com/v1beta"
  private static let apiKeyHeaderName = "x-goog-api-key"  // Google AI Studio 专用鉴权请求头名称
  private static let maxThumbnailsPerRequest = 12  // 单次请求最多附加的相似图片缩略图数量
  private static let connectionTestMaxTokens = 16  // 连通性测试的最大输出 Token 限制

  private let credentialStore: any AICredentialStoring
  private let transport: any AIHTTPTransporting
  private let nowProvider: @Sendable () -> Int64

  /// 初始化 Google AI Studio 客户端并注入凭证存储与安全 HTTP 传输层。
  public init(
    credentialStore: any AICredentialStoring = KeychainAICredentialStore(),
    transport: any AIHTTPTransporting = RedirectBlockingAIHTTPTransport(),
    nowProvider: @escaping @Sendable () -> Int64 = { Int64(Date().timeIntervalSince1970) }
  ) {
    self.credentialStore = credentialStore
    self.transport = transport
    self.nowProvider = nowProvider
  }

  /// 调用 Gemini `:generateContent` 接口执行强制 JSON Schema 约束的结构化批量复核。
  public func review(
    domain: AIReviewDomain,
    items: [AIReviewItemInput],
    config: AIProviderConfig,
    contextHint: String? = nil
  ) async throws -> AIReviewBatchResult {
    let normalized = config.normalized()
    let apiKey = try requireAPIKey()
    let modelID = normalized.selectedModel(for: .googleAIStudio)
    let endpointURL = try buildGenerateContentURL(modelID: modelID)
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
    let contentParts = buildContentParts(
      promptJSON: encodedPrompt.promptJSON,
      items: items,
      realIDToAlias: encodedPrompt.realIDToAlias,
      includeThumbnails: attachThumbnails
    )
    let bodyDict: [String: Any] = [
      "systemInstruction": [
        "parts": [
          ["text": instructions]
        ]
      ],
      "contents": [
        [
          "role": "user",
          "parts": contentParts,
        ]
      ],
      "generationConfig": [
        "responseMimeType": "application/json",
        "responseSchema": AIReviewPromptBuilder.geminiResponseSchema(),
      ],
    ]
    var request = URLRequest(url: endpointURL)
    request.httpMethod = "POST"
    request.setValue(apiKey, forHTTPHeaderField: Self.apiKeyHeaderName)
    request.setValue("application/json", forHTTPHeaderField: "Content-Type")
    request.setValue("application/json", forHTTPHeaderField: "Accept")
    request.httpBody = try JSONSerialization.data(
      withJSONObject: bodyDict,
      options: [.withoutEscapingSlashes]
    )

    let (data, http) = try await transport.send(request)
    try validateHTTPStatus(http: http, data: data, secret: apiKey)
    let responseText = try Self.extractResponseText(from: data)
    let now = nowProvider()
    let parsed = try AIReviewPromptBuilder.parseStructuredVerdicts(
      jsonText: responseText,
      requestedItemIDs: items.map(\.id),
      provider: .googleAIStudio,
      modelID: modelID,
      nowEpochSecs: now,
      aliasToRealID: encodedPrompt.aliasToRealID
    )
    return AIReviewBatchResult(
      domain: domain,
      verdicts: parsed.verdicts,
      batchSummary: parsed.batchSummary,
      provider: .googleAIStudio,
      modelID: modelID,
      usedThumbnails: attachThumbnails,
      reviewedAtEpochSecs: now
    )
  }

  /// 拉取支持 `generateContent` 的可用 Gemini 模型列表并去除 `models/` 前缀。
  public func fetchModels() async throws -> [String] {
    let apiKey = try requireAPIKey()
    let endpointURL = try AIEndpointValidator.validateHTTPSURL(
      "\(Self.apiBaseURL)/models",
      allowedHosts: [AIEndpointValidator.googleAIStudioHost]
    )
    var request = URLRequest(url: endpointURL)
    request.httpMethod = "GET"
    request.setValue(apiKey, forHTTPHeaderField: Self.apiKeyHeaderName)
    request.setValue("application/json", forHTTPHeaderField: "Accept")

    let (data, http) = try await transport.send(request)
    try validateHTTPStatus(http: http, data: data, secret: apiKey)
    let payload: GeminiModelsListResponse
    do {
      payload = try JSONDecoder().decode(GeminiModelsListResponse.self, from: data)
    } catch {
      throw AIReviewError.invalidResponse(
        AITokenRedactor.redactedError(error, extraSecrets: [apiKey])
      )
    }
    let supported = payload.models.compactMap { entry -> String? in
      let methods = entry.supportedGenerationMethods ?? []
      guard methods.contains("generateContent") else { return nil }
      if entry.name.hasPrefix("models/") {
        return String(entry.name.dropFirst(7))
      }
      return entry.name
    }
    return Self.prioritizePresets(models: supported)
  }

  /// 向当前选中的 Gemini 模型发起轻量连通性探针并统计响应耗时。
  public func testConnection(config: AIProviderConfig) async -> AIConnectionTestResult {
    let normalized = config.normalized()
    let modelID = normalized.selectedModel(for: .googleAIStudio)
    let start = ContinuousClock.now
    do {
      let apiKey = try requireAPIKey()
      let endpointURL = try buildGenerateContentURL(modelID: modelID)
      let bodyDict: [String: Any] = [
        "contents": [
          [
            "role": "user",
            "parts": [
              ["text": "Reply with OK."]
            ],
          ]
        ],
        "generationConfig": [
          "maxOutputTokens": Self.connectionTestMaxTokens
        ],
      ]
      var request = URLRequest(url: endpointURL)
      request.httpMethod = "POST"
      request.setValue(apiKey, forHTTPHeaderField: Self.apiKeyHeaderName)
      request.setValue("application/json", forHTTPHeaderField: "Content-Type")
      request.setValue("application/json", forHTTPHeaderField: "Accept")
      request.httpBody = try JSONSerialization.data(
        withJSONObject: bodyDict,
        options: [.withoutEscapingSlashes]
      )

      let (data, http) = try await transport.send(request)
      try validateHTTPStatus(http: http, data: data, secret: apiKey)
      let millis = Self.elapsedMillis(since: start)
      return AIConnectionTestResult(
        provider: .googleAIStudio,
        modelID: modelID,
        succeeded: true,
        latencyMillis: millis,
        message: AIReviewLabels.connectionTestSucceeded(modelID: modelID, latencyMillis: millis),
        testedAtEpochSecs: nowProvider()
      )
    } catch {
      let millis = Self.elapsedMillis(since: start)
      return AIConnectionTestResult(
        provider: .googleAIStudio,
        modelID: modelID,
        succeeded: false,
        latencyMillis: millis,
        message: AIReviewLabels.connectionTestFailed(reason: AITokenRedactor.redactedError(error)),
        testedAtEpochSecs: nowProvider()
      )
    }
  }

  /// 从 Gemini `generateContent` JSON 响应中提取首个候选内容文本（自动过滤 Gemini 2.5 thinking 思考分片）。
  static func extractResponseText(from data: Data) throws -> String {
    guard let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
      let candidates = root["candidates"] as? [[String: Any]],
      let first = candidates.first,
      let content = first["content"] as? [String: Any],
      let parts = content["parts"] as? [[String: Any]]
    else {
      throw AIReviewError.invalidResponse("Gemini response missing candidates text payload")
    }
    let answerParts = parts.filter { ($0["thought"] as? Bool) != true }
    let combined = answerParts.compactMap { $0["text"] as? String }.joined()
    guard !combined.isEmpty else {
      throw AIReviewError.invalidResponse("Gemini candidate text payload was empty")
    }
    return combined
  }

  /// 严格校验模型路径段并构造绝不携带查询密钥参数的 `:generateContent` 官方地址。
  private func buildGenerateContentURL(modelID: String) throws -> URL {
    let stripped =
      modelID.hasPrefix("models/")
      ? String(modelID.dropFirst(7))
      : modelID
    let trimmed = stripped.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty,
      !trimmed.contains("/"),
      !trimmed.contains(".."),
      !trimmed.contains("?"),
      !trimmed.contains("#"),
      !trimmed.contains("&"),
      !trimmed.contains(where: { $0.isWhitespace || $0.isNewline })
    else {
      throw AIReviewError.invalidEndpoint("Invalid Gemini model identifier")
    }
    var allowed = CharacterSet.alphanumerics
    allowed.insert(charactersIn: "-._")
    guard let encoded = trimmed.addingPercentEncoding(withAllowedCharacters: allowed) else {
      throw AIReviewError.invalidEndpoint("Failed to percent-encode Gemini model identifier")
    }
    return try AIEndpointValidator.validateHTTPSURL(
      "\(Self.apiBaseURL)/models/\(encoded):generateContent",
      allowedHosts: [AIEndpointValidator.googleAIStudioHost]
    )
  }

  /// 构造包含脱敏 JSON 载荷及可选已授权内联 JPEG 缩略图的内容分片数组。
  private func buildContentParts(
    promptJSON: String,
    items: [AIReviewItemInput],
    realIDToAlias: [String: String],
    includeThumbnails: Bool
  ) -> [[String: Any]] {
    var parts: [[String: Any]] = [
      ["text": promptJSON]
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
      let alias = realIDToAlias[item.id] ?? "item-\(attachedCount)"
      parts.append(["text": "Thumbnail for itemID: \(alias)"])
      parts.append([
        "inlineData": [
          "mimeType": "image/jpeg",
          "data": jpegData.base64EncodedString(),
        ]
      ])
    }
    return parts
  }

  /// 从凭证存储读取 Google AI Studio API Key 并在缺失时抛出未配置错误。
  private func requireAPIKey() throws -> String {
    guard let cred = try credentialStore.loadAPIKey(for: .googleAIStudio) else {
      throw AIReviewError.notConfigured(.googleAIStudio)
    }
    let trimmed = cred.apiKey.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty else {
      throw AIReviewError.invalidAPIKey
    }
    return trimmed
  }

  /// 校验 Gemini API HTTP 状态码并将认证与限流错误脱敏映射为领域错误。
  private func validateHTTPStatus(http: HTTPURLResponse, data: Data, secret: String) throws {
    guard !(200..<300).contains(http.statusCode) else { return }
    let rawBody = String(data: data, encoding: .utf8) ?? ""
    let safeMessage = AITokenRedactor.redact(rawBody, extraSecrets: [secret])
    if http.statusCode == 401 || http.statusCode == 403 {
      throw AIReviewError.invalidAPIKey
    }
    if http.statusCode == 429 {
      throw AIReviewError.rateLimited(safeMessage)
    }
    throw AIReviewError.httpError(statusCode: http.statusCode, message: safeMessage)
  }

  /// 优先排列官方预置 Gemini 模型并对其余可用模型降序去重。
  private static func prioritizePresets(models: [String]) -> [String] {
    let unique = Set(models)
    let presetIDs = AIProviderKind.googleAIStudio.presetModels.map(\.id)
    var ordered: [String] = []
    for preset in presetIDs where unique.contains(preset) {
      ordered.append(preset)
    }
    let remaining = unique.subtracting(ordered).sorted(by: >)
    ordered.append(contentsOf: remaining)
    return ordered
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

/// 解码 Gemini `/v1beta/models` 接口返回的模型列表结构。
private struct GeminiModelsListResponse: Decodable {
  let models: [GeminiModelEntry]
}

/// 解码单个 Gemini 模型元数据条目。
private struct GeminiModelEntry: Decodable {
  let name: String
  let supportedGenerationMethods: [String]?
}
