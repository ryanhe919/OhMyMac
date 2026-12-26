// 实现 OpenAI Codex OAuth 2.0 PKCE S256 授权、单飞刷新合并、JWT 声明解析与本地 auth.json 显式导入。

import CryptoKit
import Foundation
import Security

/// 保存从 OpenAI JWT 中提取的非敏感账号与到期声明信息。
public struct AIJWTClaims: Equatable, Sendable {
  public let email: String?
  public let expiresAtEpochSecs: Int64?
  public let accountID: String?

  /// 初始化解析后的 JWT 声明结构。
  public init(email: String? = nil, expiresAtEpochSecs: Int64? = nil, accountID: String? = nil) {
    self.email = email
    self.expiresAtEpochSecs = expiresAtEpochSecs
    self.accountID = accountID
  }
}

/// 合并并发执行的 OpenAI Codex 令牌刷新任务，防止轮换型 refresh_token 竞争失效。
private actor AICodexTokenRefreshCoalescer {
  private var inFlight: Task<AICodexOAuthCredential, any Error>?

  /// 复用已在途的令牌刷新任务或启动单次刷新并共享结果。
  func coalesce(
    operation: @escaping @Sendable () async throws -> AICodexOAuthCredential
  ) async throws -> AICodexOAuthCredential {
    if let existing = inFlight {
      return try await existing.value
    }
    let task = Task { try await operation() }
    inFlight = task
    defer {
      inFlight = nil
    }
    return try await task.value
  }
}

/// 编排 OpenAI Codex OAuth 2.0 PKCE 登录、单飞令牌刷新、JWT 账号提取与本地 CLI 凭证显式导入。
public final class OpenAICodexOAuthClient: Sendable {
  public static let authorizeEndpoint =  // OpenAI OAuth 授权地址
    "https://auth.openai.com/oauth/authorize"
  public static let tokenEndpoint =  // OpenAI OAuth 令牌兑换与刷新地址
    "https://auth.openai.com/oauth/token"
  public static let clientID = "app_EMoamEEZ73f0CkXaXp7hrann"  // Codex 桌面端公开 OAuth Client ID
  public static let callbackPort: UInt16 = 1455  // Codex OAuth 本地回环固定回调端口
  public static let callbackPath = "/auth/callback"  // Codex OAuth 本地回环固定回调路径
  public static let scope = "openid profile email offline_access"  // Codex OAuth 最小授权作用域
  public static let defaultRedirectURI = "http://localhost:1455/auth/callback"  // 默认本地回环回调地址

  private static let pkceRandomByteCount = 32  // PKCE verifier 与 state 的随机熵字节数
  private static let tokenExpiryMarginSecs: Int64 = 60  // 访问令牌提前触发静默刷新的余量秒数
  private static let minTokenTTLSecs: Int64 = 1  // 令牌有效期的最小允许秒数
  private static let maxTokenTTLSecs: Int64 = 31_536_000  // 令牌有效期的最大允许秒数（365 天）
  private static let defaultTokenTTLSecs: Int64 = 3600  // 响应缺少 expires_in 时的默认有效期秒数
  private static let loopbackTimeoutSeconds: TimeInterval = 180  // 等待浏览器回调的默认超时秒数
  private static let maxLocalAuthFileBytes = 1_048_576  // 允许读取的本地 auth.json 最大体积（1 MiB）
  private static let authClaimNamespace = "https://api.openai.com/auth"  // JWT 账号 ID 所在命名空间键名
  private static let originatorValue = "codex_cli_rs"  // Codex OAuth 请求来源标识

  private let credentialStore: any AICredentialStoring
  private let transport: any AIHTTPTransporting
  private let loopbackListener: any AILoopbackOAuthListening
  private let externalURLOpener: any AIExternalURLOpening
  private let nowProvider: @Sendable () -> Int64
  private let refreshCoalescer = AICodexTokenRefreshCoalescer()

  /// 初始化 OpenAI Codex OAuth 客户端，支持注入存储、HTTP 传输与回环监听替身。
  public init(
    credentialStore: any AICredentialStoring = KeychainAICredentialStore(),
    transport: any AIHTTPTransporting = RedirectBlockingAIHTTPTransport(),
    loopbackListener: any AILoopbackOAuthListening = AILoopbackOAuthListener(),
    externalURLOpener: any AIExternalURLOpening = AIWorkspaceExternalURLOpener(),
    nowProvider: @escaping @Sendable () -> Int64 = { Int64(Date().timeIntervalSince1970) }
  ) {
    self.credentialStore = credentialStore
    self.transport = transport
    self.loopbackListener = loopbackListener
    self.externalURLOpener = externalURLOpener
    self.nowProvider = nowProvider
  }

  /// 生成 256 位密码学随机 base64url PKCE code_verifier。
  public static func generateCodeVerifier() throws -> String {
    try randomBase64URLString(byteCount: pkceRandomByteCount)
  }

  /// 计算指定 PKCE code_verifier 对应的 SHA-256 base64url code_challenge。
  public static func codeChallengeS256(for verifier: String) -> String {
    let digest = SHA256.hash(data: Data(verifier.utf8))
    return base64URLEncode(Data(digest))
  }

  /// 生成 256 位防 CSRF 随机 state 令牌。
  public static func generateState() throws -> String {
    try randomBase64URLString(byteCount: pkceRandomByteCount)
  }

  /// 以常数时间逐字节比对两个 OAuth state 字符串，防止时序侧信道攻击。
  public static func constantTimeEquals(_ lhs: String, _ rhs: String) -> Bool {
    let leftBytes = Array(lhs.utf8)
    let rightBytes = Array(rhs.utf8)
    guard leftBytes.count == rightBytes.count, !leftBytes.isEmpty else {
      return false
    }
    var diff: UInt8 = 0
    for idx in 0..<leftBytes.count {
      diff |= leftBytes[idx] ^ rightBytes[idx]
    }
    return diff == 0
  }

  /// 解析 OpenAI JWT 载荷并提取邮箱、过期时间与 `chatgpt_account_id` 声明。
  public static func parseJWTClaims(_ token: String) -> AIJWTClaims {
    let segments = token.split(separator: ".", omittingEmptySubsequences: false)
    guard segments.count == 3,
      let payloadData = decodeBase64URL(String(segments[1])),
      let object = try? JSONSerialization.jsonObject(with: payloadData) as? [String: Any]
    else {
      return AIJWTClaims()
    }
    let email = (object["email"] as? String).flatMap { $0.isEmpty ? nil : $0 }
    let expNumber = object["exp"] as? NSNumber
    let expiresAt = expNumber?.int64Value
    let authDict = object[authClaimNamespace] as? [String: Any]
    let nestedAccountID = (authDict?["chatgpt_account_id"] as? String).flatMap {
      $0.isEmpty ? nil : $0
    }
    let directAccountID = (object["chatgpt_account_id"] as? String).flatMap {
      $0.isEmpty ? nil : $0
    }
    return AIJWTClaims(
      email: email,
      expiresAtEpochSecs: expiresAt,
      accountID: nestedAccountID ?? directAccountID
    )
  }

  /// 构造并通过严格主机白名单校验的 OpenAI Codex OAuth 2.0 PKCE 授权 URL。
  public func buildAuthorizationURL(
    codeChallenge: String,
    state: String,
    redirectURI: String = defaultRedirectURI
  ) throws -> URL {
    guard var components = URLComponents(string: Self.authorizeEndpoint) else {
      throw AIReviewError.invalidEndpoint("Invalid Codex OAuth authorize endpoint")
    }
    components.queryItems = [
      URLQueryItem(name: "response_type", value: "code"),
      URLQueryItem(name: "client_id", value: Self.clientID),
      URLQueryItem(name: "redirect_uri", value: redirectURI),
      URLQueryItem(name: "scope", value: Self.scope),
      URLQueryItem(name: "code_challenge", value: codeChallenge),
      URLQueryItem(name: "code_challenge_method", value: "S256"),
      URLQueryItem(name: "state", value: state),
      URLQueryItem(name: "id_token_add_organizations", value: "true"),
      URLQueryItem(name: "codex_cli_simplified_flow", value: "true"),
      URLQueryItem(name: "originator", value: Self.originatorValue),
    ]
    guard let assembled = components.url?.absoluteString else {
      throw AIReviewError.invalidEndpoint("Failed to assemble Codex OAuth URL")
    }
    return try AIEndpointValidator.validateHTTPSURL(
      assembled,
      allowedHosts: [AIEndpointValidator.openAIAuthHost]
    )
  }

  /// 严格校验回调 URL（拒绝 userinfo/fragment/重复参数/state 不匹配）并提取授权码。
  public func extractValidatedAuthorizationCode(
    from callbackURL: URL,
    expectedState: String,
    expectedRedirectURI: String = defaultRedirectURI
  ) throws -> String {
    guard
      let actual = URLComponents(url: callbackURL, resolvingAgainstBaseURL: false),
      let expected = URLComponents(string: expectedRedirectURI),
      actual.user == nil,
      actual.password == nil,
      (actual.fragment ?? "").isEmpty,
      actual.scheme?.lowercased() == expected.scheme?.lowercased(),
      actual.host?.lowercased() == expected.host?.lowercased(),
      actual.port == expected.port,
      actual.path == expected.path
    else {
      throw AIReviewError.oauthFailed("Callback URL did not match expected loopback URI")
    }
    let items = actual.queryItems ?? []
    let stateValues = items.filter { $0.name == "state" }.compactMap(\.value)
    guard stateValues.count == 1, Self.constantTimeEquals(stateValues[0], expectedState) else {
      throw AIReviewError.oauthFailed("OAuth callback state validation failed")
    }
    if let oauthError = items.first(where: { $0.name == "error" })?.value, !oauthError.isEmpty {
      let desc = items.first(where: { $0.name == "error_description" })?.value
      let combined = desc.map { "\(oauthError): \($0)" } ?? oauthError
      throw AIReviewError.oauthFailed(AITokenRedactor.redact(combined))
    }
    let codeValues = items.filter { $0.name == "code" }.compactMap(\.value)
    guard codeValues.count == 1, !codeValues[0].isEmpty else {
      throw AIReviewError.oauthFailed("Missing or duplicate authorization code")
    }
    return codeValues[0]
  }

  /// 启动本地回环监听、打开系统浏览器完成 Codex PKCE 登录并将凭证持久化到 Keychain。
  public func signIn() async throws -> AICodexOAuthCredential {
    let verifier = try Self.generateCodeVerifier()
    let challenge = Self.codeChallengeS256(for: verifier)
    let state = try Self.generateState()
    let session = try loopbackListener.startSession(
      port: Self.callbackPort,
      callbackPath: Self.callbackPath,
      timeoutSeconds: Self.loopbackTimeoutSeconds
    )
    defer { session.close() }
    let redirectURI = session.redirectURI
    let authURL = try buildAuthorizationURL(
      codeChallenge: challenge,
      state: state,
      redirectURI: redirectURI
    )
    let opened = await MainActor.run { externalURLOpener.open(authURL) }
    guard opened else {
      throw AIReviewError.oauthFailed("Unable to launch default browser for Codex sign-in")
    }
    let callbackURL = try await session.waitForCallbackURL()
    let authCode = try extractValidatedAuthorizationCode(
      from: callbackURL,
      expectedState: state,
      expectedRedirectURI: redirectURI
    )
    let credential = try await exchangeAuthorizationCode(
      code: authCode,
      codeVerifier: verifier,
      redirectURI: redirectURI
    )
    try credentialStore.saveCodexOAuth(credential)
    return credential
  }

  /// 返回有效 Codex OAuth 凭证；临近过期或强制刷新时单飞合并刷新并原子写回 Keychain。
  public func validCredential(forceRefresh: Bool = false) async throws -> AICodexOAuthCredential {
    guard let stored = try credentialStore.loadCodexOAuth() else {
      throw AIReviewError.notConfigured(.openAICodexOAuth)
    }
    if !forceRefresh, stored.expiresAtEpochSecs > nowProvider() + Self.tokenExpiryMarginSecs {
      return stored
    }
    let priorAccessToken = stored.accessToken
    return try await refreshCoalescer.coalesce { [self] in
      guard let latest = try credentialStore.loadCodexOAuth() else {
        throw AIReviewError.notConfigured(.openAICodexOAuth)
      }
      let stillFresh = latest.expiresAtEpochSecs > nowProvider() + Self.tokenExpiryMarginSecs
      if (!forceRefresh && stillFresh)
        || (forceRefresh && latest.accessToken != priorAccessToken && stillFresh)
      {
        return latest
      }
      guard !latest.refreshToken.isEmpty else {
        throw AIReviewError.oauthFailed("Missing refresh token; please sign in again")
      }
      let refreshed = try await refreshCredential(existing: latest)
      try credentialStore.saveCodexOAuth(refreshed)
      return refreshed
    }
  }

  /// 仅在用户显式触发时从 `~/.codex/auth.json` 导入现有 Codex CLI 令牌并写入 Keychain。
  public func importFromLocalCodexAuth(fileURL: URL? = nil) throws -> AICodexOAuthCredential {
    let targetURL =
      fileURL
      ?? FileManager.default.homeDirectoryForCurrentUser
      .appendingPathComponent(".codex", isDirectory: true)
      .appendingPathComponent("auth.json", isDirectory: false)
    let resourceValues = try? targetURL.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
    guard resourceValues?.isRegularFile == true else {
      throw AIReviewError.codexAuthImportFailed("Codex auth.json file not found")
    }
    if let size = resourceValues?.fileSize, size > Self.maxLocalAuthFileBytes {
      throw AIReviewError.codexAuthImportFailed("Codex auth.json exceeds safe size limit")
    }
    let data: Data
    do {
      data = try Data(contentsOf: targetURL)
    } catch {
      throw AIReviewError.codexAuthImportFailed(AITokenRedactor.redactedError(error))
    }
    let parsed: LocalCodexAuthFile
    do {
      parsed = try JSONDecoder().decode(LocalCodexAuthFile.self, from: data)
    } catch {
      throw AIReviewError.codexAuthImportFailed("Failed to decode Codex auth.json payload")
    }
    guard let tokens = parsed.tokens else {
      throw AIReviewError.codexAuthImportFailed("Missing tokens section in Codex auth.json")
    }
    let accessToken = tokens.accessToken.trimmingCharacters(in: .whitespacesAndNewlines)
    let refreshToken = tokens.refreshToken.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !accessToken.isEmpty, !refreshToken.isEmpty else {
      throw AIReviewError.codexAuthImportFailed("Missing access_token or refresh_token")
    }
    let idToken = tokens.idToken?.trimmingCharacters(in: .whitespacesAndNewlines)
    let idClaims = idToken.map(Self.parseJWTClaims) ?? AIJWTClaims()
    let accessClaims = Self.parseJWTClaims(accessToken)
    let accountID =
      tokens.accountID.flatMap { $0.isEmpty ? nil : $0 }
      ?? idClaims.accountID
      ?? accessClaims.accountID
    let accountEmail = idClaims.email ?? accessClaims.email
    let now = nowProvider()
    let expiresAt =
      accessClaims.expiresAtEpochSecs
      ?? idClaims.expiresAtEpochSecs
      ?? (now + Self.defaultTokenTTLSecs)
    let credential = AICodexOAuthCredential(
      accessToken: accessToken,
      refreshToken: refreshToken,
      idToken: idToken.flatMap { $0.isEmpty ? nil : $0 },
      accountID: accountID,
      accountEmail: accountEmail,
      expiresAtEpochSecs: expiresAt,
      updatedAtEpochSecs: now
    )
    try credentialStore.saveCodexOAuth(credential)
    return credential
  }

  /// 使用授权码与 PKCE verifier 向 OpenAI 官方令牌端点换取 OAuth 凭证。
  private func exchangeAuthorizationCode(
    code: String,
    codeVerifier: String,
    redirectURI: String
  ) async throws -> AICodexOAuthCredential {
    let endpointURL = try AIEndpointValidator.validateHTTPSURL(
      Self.tokenEndpoint,
      allowedHosts: [AIEndpointValidator.openAIAuthHost]
    )
    let payload = try await sendTokenRequest(
      url: endpointURL,
      params: [
        ("grant_type", "authorization_code"),
        ("client_id", Self.clientID),
        ("code", code),
        ("code_verifier", codeVerifier),
        ("redirect_uri", redirectURI),
      ],
      secrets: [code, codeVerifier]
    )
    return buildCredential(from: payload, fallback: nil)
  }

  /// 使用已保存的 refresh_token 向 OpenAI 官方令牌端点刷新并保留或轮换新令牌。
  private func refreshCredential(
    existing: AICodexOAuthCredential
  ) async throws -> AICodexOAuthCredential {
    let endpointURL = try AIEndpointValidator.validateHTTPSURL(
      Self.tokenEndpoint,
      allowedHosts: [AIEndpointValidator.openAIAuthHost]
    )
    let payload = try await sendTokenRequest(
      url: endpointURL,
      params: [
        ("grant_type", "refresh_token"),
        ("client_id", Self.clientID),
        ("refresh_token", existing.refreshToken),
      ],
      secrets: [existing.refreshToken, existing.accessToken]
    )
    return buildCredential(from: payload, fallback: existing)
  }

  /// 根据令牌端点响应与旧凭证元数据构造规范化的 Codex OAuth 凭证对象。
  private func buildCredential(
    from payload: CodexOAuthTokenResponse,
    fallback: AICodexOAuthCredential?
  ) -> AICodexOAuthCredential {
    let now = nowProvider()
    let ttlRaw = Int64(payload.expiresIn ?? Int(Self.defaultTokenTTLSecs))
    let clampedTTL = min(max(ttlRaw, Self.minTokenTTLSecs), Self.maxTokenTTLSecs)
    let idToken = payload.idToken.flatMap { $0.isEmpty ? nil : $0 } ?? fallback?.idToken
    let refreshToken =
      payload.refreshToken.flatMap { $0.isEmpty ? nil : $0 } ?? fallback?.refreshToken ?? ""
    let idClaims = idToken.map(Self.parseJWTClaims) ?? AIJWTClaims()
    let accessClaims = Self.parseJWTClaims(payload.accessToken)
    let accountID = idClaims.accountID ?? accessClaims.accountID ?? fallback?.accountID
    let accountEmail = idClaims.email ?? accessClaims.email ?? fallback?.accountEmail
    return AICodexOAuthCredential(
      accessToken: payload.accessToken,
      refreshToken: refreshToken,
      idToken: idToken,
      accountID: accountID,
      accountEmail: accountEmail,
      expiresAtEpochSecs: now + clampedTTL,
      updatedAtEpochSecs: now
    )
  }

  /// 发送表单编码的 OAuth 令牌请求并在失败时严格脱敏所有凭据片段。
  private func sendTokenRequest(
    url: URL,
    params: [(String, String)],
    secrets: [String]
  ) async throws -> CodexOAuthTokenResponse {
    var request = URLRequest(url: url)
    request.httpMethod = "POST"
    request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
    request.setValue("application/json", forHTTPHeaderField: "Accept")
    request.httpBody = formEncodedBody(params)
    let (data, http) = try await transport.send(request)
    guard (200..<300).contains(http.statusCode) else {
      let body = String(data: data, encoding: .utf8) ?? ""
      let safeMessage = AITokenRedactor.redact(body, extraSecrets: secrets)
      if http.statusCode == 429 {
        throw AIReviewError.rateLimited(safeMessage)
      }
      throw AIReviewError.oauthFailed("HTTP \(http.statusCode): \(safeMessage)")
    }
    do {
      let decoded = try JSONDecoder().decode(CodexOAuthTokenResponse.self, from: data)
      guard !decoded.accessToken.isEmpty else {
        throw AIReviewError.oauthFailed("OAuth token response missing access_token")
      }
      return decoded
    } catch let error as AIReviewError {
      throw error
    } catch {
      throw AIReviewError.oauthFailed(AITokenRedactor.redactedError(error, extraSecrets: secrets))
    }
  }

  /// 将表单参数按 RFC 3986 编码为 `application/x-www-form-urlencoded` 字节流。
  private func formEncodedBody(_ params: [(String, String)]) -> Data {
    var allowed = CharacterSet.alphanumerics
    allowed.insert(charactersIn: "-._~")
    let encoded = params.map { key, value -> String in
      let k = key.addingPercentEncoding(withAllowedCharacters: allowed) ?? key
      let v = value.addingPercentEncoding(withAllowedCharacters: allowed) ?? value
      return "\(k)=\(v)"
    }.joined(separator: "&")
    return Data(encoded.utf8)
  }

  /// 使用系统密码学随机数生成器生成无填充 base64url 字符串。
  private static func randomBase64URLString(byteCount: Int) throws -> String {
    var bytes = [UInt8](repeating: 0, count: byteCount)
    let status = SecRandomCopyBytes(kSecRandomDefault, byteCount, &bytes)
    guard status == errSecSuccess else {
      throw AIReviewError.oauthFailed("Secure random generation failed (OSStatus \(status))")
    }
    return base64URLEncode(Data(bytes))
  }

  /// 将二进制字节编码为 URL 安全无填充 base64url 字符串。
  private static func base64URLEncode(_ data: Data) -> String {
    data.base64EncodedString()
      .replacingOccurrences(of: "+", with: "-")
      .replacingOccurrences(of: "/", with: "_")
      .replacingOccurrences(of: "=", with: "")
  }

  /// 解码无填充 base64url 字符串为原始字节流。
  private static func decodeBase64URL(_ input: String) -> Data? {
    var base64 =
      input
      .replacingOccurrences(of: "-", with: "+")
      .replacingOccurrences(of: "_", with: "/")
    let remainder = base64.count % 4
    if remainder > 0 {
      base64.append(String(repeating: "=", count: 4 - remainder))
    }
    return Data(base64Encoded: base64)
  }
}

/// 解析 OpenAI OAuth 令牌端点返回的 JSON 令牌结构。
private struct CodexOAuthTokenResponse: Decodable {
  let accessToken: String
  let refreshToken: String?
  let idToken: String?
  let expiresIn: Int?

  /// 映射 OAuth 令牌接口的蛇形字段名。
  private enum CodingKeys: String, CodingKey {
    case accessToken = "access_token"
    case refreshToken = "refresh_token"
    case idToken = "id_token"
    case expiresIn = "expires_in"
  }
}

/// 解析本地 `~/.codex/auth.json` 文件顶层结构。
private struct LocalCodexAuthFile: Decodable {
  let tokens: LocalCodexAuthTokens?
}

/// 解析本地 `~/.codex/auth.json` 中 `tokens` 字段的令牌明细。
private struct LocalCodexAuthTokens: Decodable {
  let accessToken: String
  let refreshToken: String
  let idToken: String?
  let accountID: String?

  /// 映射本地 Codex 认证文件中的蛇形令牌键名。
  private enum CodingKeys: String, CodingKey {
    case accessToken = "access_token"
    case refreshToken = "refresh_token"
    case idToken = "id_token"
    case accountID = "account_id"
  }
}
