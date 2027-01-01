// 实现基于 OpenAI Responses API（含自定义兼容端点）的批量结构化复核、模型列表拉取与连通测试。

import Foundation

/// 负责向 OpenAI API 或兼容 HTTPS 端点发起无存储结构化复核与模型发现请求。
public final class OpenAIAPIClient: Sendable {
  private static let maxThumbnailsPerRequest = 12  // 单次请求最多附加的相似图片缩略图数量
  private static let connectionTestMaxTokens = 16  // 连通性轻量探针的最大输出 Token 数
  private static let excludedModelSubstrings = [  // 模型列表过滤时排除的非对话/非推理模型子串
    "embedding",
    "whisper",
    "tts",
    "dall-e",
    "moderation",
    "realtime",
    "audio",
    "transcribe",
    "babbage",
    "davinci",
    "image",
    "sora",
  ]

  private let credentialStore: any AICredentialStoring
  private let transport: any AIHTTPTransporting
  private let dnsResolver: (any MailDNSResolving)?
  private let nowProvider: @Sendable () -> Int64

  /// 初始化 OpenAI API 客户端并注入凭证存储、安全 HTTP 传输层及可选异步 DNS 公网校验器。
  public init(
    credentialStore: any AICredentialStoring = KeychainAICredentialStore(),
    transport: any AIHTTPTransporting = RedirectBlockingAIHTTPTransport(),
    dnsResolver: (any MailDNSResolving)? = nil,
    nowProvider: @escaping @Sendable () -> Int64 = { Int64(Date().timeIntervalSince1970) }
  ) {
    self.credentialStore = credentialStore
    self.transport = transport
    self.dnsResolver = dnsResolver
    self.nowProvider = nowProvider
  }

  /// 调用 OpenAI `/v1/responses` 接口执行单批结构化 AI 复核（强制 `store: false`）。
  public func review(
    domain: AIReviewDomain,
    items: [AIReviewItemInput],
    config: AIProviderConfig,
    contextHint: String? = nil
  ) async throws -> AIReviewBatchResult {
    let normalized = config.normalized()
    let apiKey = try requireAPIKey()
    let endpointURL = try await resolveEndpointURL(
      baseURL: normalized.openAIAPIBaseURL,
      endpointPath: "/v1/responses"
    )
    let modelID = normalized.selectedModel(for: .openAIAPI)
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
      "store": false,
      "instructions": instructions,
      "input": [
        [
          "role": "user",
          "content": contentParts,
        ]
      ],
      "text": [
        "format": AIReviewPromptBuilder.openAIResponseFormat()
      ],
    ]
    let request = try makeJSONRequest(url: endpointURL, apiKey: apiKey, body: bodyDict)
    let (data, http) = try await transport.send(request)
    try validateHTTPStatus(http: http, data: data, secret: apiKey)
    let responseText = try Self.extractResponseText(from: data)
    let now = nowProvider()
    let parsed = try AIReviewPromptBuilder.parseStructuredVerdicts(
      jsonText: responseText,
      requestedItemIDs: items.map(\.id),
      provider: .openAIAPI,
      modelID: modelID,
      nowEpochSecs: now,
      aliasToRealID: encodedPrompt.aliasToRealID
    )
    return AIReviewBatchResult(
      domain: domain,
      verdicts: parsed.verdicts,
      batchSummary: parsed.batchSummary,
      provider: .openAIAPI,
      modelID: modelID,
      usedThumbnails: attachThumbnails,
      reviewedAtEpochSecs: now
    )
  }

  /// 调用 `/v1/models` 拉取并筛选可用于复核的对话/推理/Codex 模型列表。
  public func fetchModels(
    baseURL: String = AIProviderConfig.defaultOpenAIAPIBaseURL
  ) async throws -> [String] {
    let apiKey = try requireAPIKey()
    let endpointURL = try await resolveEndpointURL(
      baseURL: baseURL,
      endpointPath: "/v1/models"
    )
    var request = URLRequest(url: endpointURL)
    request.httpMethod = "GET"
    request.setValue("Bearer \(apiKey)", forHTTPHeaderField: "Authorization")
    request.setValue("application/json", forHTTPHeaderField: "Accept")
    let (data, http) = try await transport.send(request)
    try validateHTTPStatus(http: http, data: data, secret: apiKey)
    let payload: OpenAIModelsListResponse
    do {
      payload = try JSONDecoder().decode(OpenAIModelsListResponse.self, from: data)
    } catch {
      throw AIReviewError.invalidResponse(
        AITokenRedactor.redactedError(error, extraSecrets: [apiKey])
      )
    }
    let filtered = payload.data.map(\.id).filter(Self.isReviewCapableModel)
    return Self.prioritizePresets(models: filtered)
  }

  /// 发送轻量 Responses 探针校验 API 密钥与所选模型连通性并返回延迟统计。
  public func testConnection(config: AIProviderConfig) async -> AIConnectionTestResult {
    let normalized = config.normalized()
    let modelID = normalized.selectedModel(for: .openAIAPI)
    let start = ContinuousClock.now
    do {
      let apiKey = try requireAPIKey()
      let endpointURL = try await resolveEndpointURL(
        baseURL: normalized.openAIAPIBaseURL,
        endpointPath: "/v1/responses"
      )
      let bodyDict: [String: Any] = [
        "model": modelID,
        "store": false,
        "max_output_tokens": Self.connectionTestMaxTokens,
        "input": "Reply with OK.",
      ]
      let request = try makeJSONRequest(url: endpointURL, apiKey: apiKey, body: bodyDict)
      let (data, http) = try await transport.send(request)
      try validateHTTPStatus(http: http, data: data, secret: apiKey)
      let millis = Self.elapsedMillis(since: start)
      return AIConnectionTestResult(
        provider: .openAIAPI,
        modelID: modelID,
        succeeded: true,
        latencyMillis: millis,
        message: AIReviewLabels.connectionTestSucceeded(modelID: modelID, latencyMillis: millis),
        testedAtEpochSecs: nowProvider()
      )
    } catch {
      let millis = Self.elapsedMillis(since: start)
      return AIConnectionTestResult(
        provider: .openAIAPI,
        modelID: modelID,
        succeeded: false,
        latencyMillis: millis,
        message: AIReviewLabels.connectionTestFailed(reason: AITokenRedactor.redactedError(error)),
        testedAtEpochSecs: nowProvider()
      )
    }
  }

  /// 从 OpenAI Responses API JSON 响应体中提取最终文本内容。
  static func extractResponseText(from data: Data) throws -> String {
    guard let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
      throw AIReviewError.invalidResponse("OpenAI response is not valid JSON")
    }
    if let direct = root["output_text"] as? String, !direct.isEmpty {
      return direct
    }
    if let outputs = root["output"] as? [[String: Any]] {
      var chunks: [String] = []
      for item in outputs {
        guard let contents = item["content"] as? [[String: Any]] else { continue }
        for part in contents {
          let type = (part["type"] as? String) ?? ""
          if type == "output_text" || type == "text", let text = part["text"] as? String {
            chunks.append(text)
          }
        }
      }
      let combined = chunks.joined()
      if !combined.isEmpty {
        return combined
      }
    }
    throw AIReviewError.invalidResponse("OpenAI response did not contain output text")
  }

  /// 构造包含脱敏 JSON 文本及可选已授权 JPEG 缩略图的多模态输入分片数组。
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

  /// 静态校验并拼接目标接口 URL，并在显式注入 DNS 校验器时对非内置官方主机提前执行异步公网 IP 预解析。
  private func resolveEndpointURL(baseURL: String, endpointPath: String) async throws -> URL {
    let endpointURL = try AIEndpointValidator.buildOpenAIAPIURL(
      baseURL: baseURL,
      endpointPath: endpointPath
    )
    if let dnsResolver, !AIEndpointValidator.isOfficialAIHTTPSURL(endpointURL) {
      try await AIEndpointValidator.verifyResolvedIPsArePublic(
        for: endpointURL,
        resolver: dnsResolver
      )
    }
    return endpointURL
  }

  /// 从凭证存储读取 OpenAI API Key 并在缺失或为空时抛出未配置错误。
  private func requireAPIKey() throws -> String {
    guard let cred = try credentialStore.loadAPIKey(for: .openAIAPI) else {
      throw AIReviewError.notConfigured(.openAIAPI)
    }
    let trimmed = cred.apiKey.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty else {
      throw AIReviewError.invalidAPIKey
    }
    return trimmed
  }

  /// 组装携带 Bearer 授权头的 JSON POST 请求对象。
  private func makeJSONRequest(
    url: URL,
    apiKey: String,
    body: [String: Any]
  ) throws -> URLRequest {
    var request = URLRequest(url: url)
    request.httpMethod = "POST"
    request.setValue("Bearer \(apiKey)", forHTTPHeaderField: "Authorization")
    request.setValue("application/json", forHTTPHeaderField: "Content-Type")
    request.setValue("application/json", forHTTPHeaderField: "Accept")
    request.httpBody = try JSONSerialization.data(
      withJSONObject: body,
      options: [.withoutEscapingSlashes]
    )
    return request
  }

  /// 校验 HTTP 响应状态码并将 401/403/429 及其他异常转换为脱敏的领域错误。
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

  /// 过滤适合文本/结构化复核任务的对话、推理与 Codex 模型标识。
  private static func isReviewCapableModel(_ id: String) -> Bool {
    let lower = id.lowercased()
    for blocked in excludedModelSubstrings where lower.contains(blocked) {
      return false
    }
    return lower.hasPrefix("gpt-")
      || lower.hasPrefix("o1")
      || lower.hasPrefix("o3")
      || lower.hasPrefix("o4")
      || lower.contains("codex")
      || lower.contains("chat")
  }

  /// 将官方推荐预置模型排在列表前部，其余模型去重并按名称降序排列。
  private static func prioritizePresets(models: [String]) -> [String] {
    let unique = Set(models)
    let presetIDs = AIProviderKind.openAIAPI.presetModels.map(\.id)
    var ordered: [String] = []
    for preset in presetIDs where unique.contains(preset) {
      ordered.append(preset)
    }
    let remaining = unique.subtracting(ordered).sorted(by: >)
    ordered.append(contentsOf: remaining)
    return ordered
  }

  /// 计算自单调时钟起点至今的毫秒数。
  private static func elapsedMillis(since start: ContinuousClock.Instant) -> Int {
    let duration = start.duration(to: .now)
    let ms =
      duration.components.seconds * 1000
      + duration.components.attoseconds / 1_000_000_000_000_000
    return max(0, Int(ms))
  }
}

/// 解码 OpenAI `/v1/models` 接口返回的模型列表载荷。
private struct OpenAIModelsListResponse: Decodable {
  let data: [OpenAIModelEntry]
}

/// 解码模型列表中的单个模型条目。
private struct OpenAIModelEntry: Decodable {
  let id: String
}
