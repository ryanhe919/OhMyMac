// 实现纯客户端 OAuth 2.0 PKCE (S256) 授权、回调强校验、刷新合并、吊销与 Keychain 持久化。

import CryptoKit
import Foundation
import Security

/// 按云盘提供方合并并发刷新请求，避免多个并行接口同时使用轮换型 refresh_token 导致令牌失效。
private actor TokenRefreshCoalescer {
  private var inFlight: [RemoteCloudProvider: Task<String, any Error>] = [:]

  /// 复用同提供方已在途的令牌刷新任务，若无在途任务则发起单次刷新并共享结果。
  func coalesce(
    for provider: RemoteCloudProvider,
    operation: @escaping @Sendable () async throws -> String
  ) async throws -> String {
    if let existing = inFlight[provider] {
      return try await existing.value
    }
    let task = Task { try await operation() }
    inFlight[provider] = task
    defer {
      inFlight.removeValue(forKey: provider)
    }
    return try await task.value
  }
}

/// 编排第三方云盘纯客户端 OAuth 2.0 PKCE S256 授权、令牌刷新合并、吊销与 Keychain 独占持久化。
public final class CloudOAuthPKCEClient: Sendable {
  private static let pkceRandomByteCount = 32  // PKCE verifier 与 CSRF state 随机熵字节数
  private static let tokenExpiryMarginSecs: Int64 = 60  // 访问令牌提前触发静默刷新的到期安全余量（秒）
  private static let defaultTokenTTLSecs: Int64 = 3600  // 提供方未返回 expires_in 时的默认有效期（秒）
  private static let loopbackTimeoutSeconds: TimeInterval = 120  // Google 本地回环回调监听超时秒数
  private static let customCallbackScheme = "ohmymac"  // OneDrive 与 Dropbox 自定义 OAuth 回调协议头

  private let engine: any OhMyMacEngineProtocol
  private let credentialStore: any CloudOAuthCredentialStoring
  private let configStore: CloudOAuthClientConfigStore
  private let transport: any CloudHTTPTransporting
  private let webAuthenticator: any CloudOAuthWebAuthenticating
  private let loopbackListener: any CloudOAuthLoopbackListening
  private let externalURLOpener: any CloudOAuthExternalURLOpening
  private let nowProvider: @Sendable () -> Int64
  private let refreshCoalescer = TokenRefreshCoalescer()

  /// 初始化 OAuth 2.0 PKCE 客户端，支持注入引擎、Keychain、HTTP 传输与回环/浏览器替身。
  public init(
    engine: any OhMyMacEngineProtocol,
    credentialStore: any CloudOAuthCredentialStoring = KeychainCloudOAuthStore(),
    configStore: CloudOAuthClientConfigStore? = nil,
    transport: any CloudHTTPTransporting = RedirectBlockingCloudHTTPTransport(),
    webAuthenticator: any CloudOAuthWebAuthenticating = ASWebAuthenticationSessionLauncher(),
    loopbackListener: any CloudOAuthLoopbackListening = POSIXLoopbackOAuthListener(),
    externalURLOpener: any CloudOAuthExternalURLOpening = WorkspaceExternalURLOpener(),
    nowProvider: @escaping @Sendable () -> Int64 = { Int64(Date().timeIntervalSince1970) }
  ) {
    self.engine = engine
    self.credentialStore = credentialStore
    self.configStore = configStore ?? CloudOAuthClientConfigStore(engine: engine)
    self.transport = transport
    self.webAuthenticator = webAuthenticator
    self.loopbackListener = loopbackListener
    self.externalURLOpener = externalURLOpener
    self.nowProvider = nowProvider
  }

  /// 使用密码学安全随机数生成符合 RFC 7636 的 43 字符 base64url PKCE code_verifier。
  public static func generateCodeVerifier() throws -> String {
    try randomBase64URLString(byteCount: pkceRandomByteCount)
  }

  /// 计算指定 PKCE code_verifier 对应的 SHA-256 base64url S256 code_challenge。
  public static func codeChallengeS256(for verifier: String) -> String {
    let digest = SHA256.hash(data: Data(verifier.utf8))
    return base64URLEncode(Data(digest))
  }

  /// 生成用于防 CSRF 攻击的 256 位密码学随机 state 令牌。
  public static func generateState() throws -> String {
    try randomBase64URLString(byteCount: pkceRandomByteCount)
  }

  /// 以常数时间按字节逐位比对两个 OAuth state 字符串，防止时序侧信道探测。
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

  /// 构造并通过 Rust SSRF 白名单与回调地址约束校验的 OAuth 2.0 PKCE S256 授权地址。
  public func buildAuthorizationURL(
    provider: RemoteCloudProvider,
    clientID: String,
    codeChallenge: String,
    state: String,
    redirectURI: String? = nil
  ) throws -> URL {
    let descriptor = engine.remoteCloudOAuthDescriptor(provider: provider)
    let validatedRedirect = try validateRedirectURI(
      provider: provider,
      rawURI: redirectURI ?? descriptor.redirectURI
    )
    guard var components = URLComponents(string: descriptor.authorizeEndpoint) else {
      throw RemoteCloudError.invalidEndpointURL("Invalid authorize endpoint")
    }
    var queryItems: [URLQueryItem] = [
      URLQueryItem(name: "client_id", value: clientID),
      URLQueryItem(name: "redirect_uri", value: validatedRedirect),
      URLQueryItem(name: "response_type", value: "code"),
      URLQueryItem(name: "scope", value: descriptor.defaultScopes.joined(separator: " ")),
      URLQueryItem(name: "code_challenge", value: codeChallenge),
      URLQueryItem(name: "code_challenge_method", value: "S256"),
      URLQueryItem(name: "state", value: state),
    ]
    if provider == .googleDrive {
      queryItems.append(URLQueryItem(name: "access_type", value: "offline"))
      queryItems.append(URLQueryItem(name: "prompt", value: "consent"))
    } else if provider == .dropbox {
      queryItems.append(URLQueryItem(name: "token_access_type", value: "offline"))
    }
    components.queryItems = queryItems
    guard let rawURL = components.url?.absoluteString else {
      throw RemoteCloudError.invalidEndpointURL("Failed to assemble OAuth authorize URL")
    }
    let validated = try validateEndpoint(provider: provider, rawURL: rawURL)
    guard let finalURL = URL(string: validated) else {
      throw RemoteCloudError.invalidEndpointURL("Validated authorize URL could not be parsed")
    }
    return finalURL
  }

  /// 发起完整 OAuth 2.0 PKCE 授权（Google 使用 RFC 8252 本地回环，OneDrive/Dropbox 使用系统会话）。
  public func connect(provider: RemoteCloudProvider) async throws -> CloudOAuthCredentialRecord {
    let status = configStore.status(for: provider)
    guard let clientID = status.effectiveClientID, status.effectiveMode != .unconfigured else {
      throw RemoteCloudError.clientIDNotConfigured(provider)
    }
    let verifier = try Self.generateCodeVerifier()
    try validatePKCEVerifier(verifier)
    let challenge = Self.codeChallengeS256(for: verifier)
    let state = try Self.generateState()

    let (callbackURL, redirectURI) = try await acquireCallbackURL(
      provider: provider,
      clientID: clientID,
      codeChallenge: challenge,
      state: state
    )
    let authCode = try extractValidatedAuthorizationCode(
      from: callbackURL,
      expectedState: state,
      expectedRedirectURI: redirectURI
    )
    let exchangeInput = TokenExchangeInput(
      provider: provider,
      clientID: clientID,
      authMode: status.effectiveMode,
      code: authCode,
      codeVerifier: verifier,
      redirectURI: redirectURI
    )
    let record = try await exchangeAuthorizationCode(exchangeInput)
    try credentialStore.save(record, for: provider)
    return record
  }

  /// 返回有效访问令牌；临近过期时通过按提供方合并的协程单次刷新并原子轮换写回 Keychain。
  public func validAccessToken(for provider: RemoteCloudProvider) async throws -> String {
    guard let record = try credentialStore.load(for: provider) else {
      throw RemoteCloudError.notConnected(provider)
    }
    if record.expiresAtEpochSecs > nowProvider() + Self.tokenExpiryMarginSecs {
      return record.accessToken
    }
    return try await refreshCoalescer.coalesce(for: provider) { [self] in
      guard let latest = try credentialStore.load(for: provider) else {
        throw RemoteCloudError.notConnected(provider)
      }
      if latest.expiresAtEpochSecs > nowProvider() + Self.tokenExpiryMarginSecs {
        return latest.accessToken
      }
      guard let refreshToken = latest.refreshToken, !refreshToken.isEmpty else {
        throw RemoteCloudError.tokenRefreshUnavailable(provider)
      }
      let refreshed = try await refreshAccessToken(
        provider: provider,
        existing: latest,
        refreshToken: refreshToken
      )
      try credentialStore.save(refreshed, for: provider)
      return refreshed.accessToken
    }
  }

  /// 尽力向提供方官方端点发起令牌吊销，并在任何网络或错误场景下无条件立即删除本地 Keychain 凭证。
  public func disconnectAndRevoke(provider: RemoteCloudProvider) async throws {
    let existing = try? credentialStore.load(for: provider)
    if let existing {
      await bestEffortRevoke(provider: provider, record: existing)
    }
    try credentialStore.delete(for: provider)
  }

  /// 根据提供方类型选择本地回环监听器或系统隐私浏览器会话完成交互授权并返回回调链接与绑定 URI。
  private func acquireCallbackURL(
    provider: RemoteCloudProvider,
    clientID: String,
    codeChallenge: String,
    state: String
  ) async throws -> (URL, String) {
    if provider == .googleDrive {
      let session = try loopbackListener.startSession(timeoutSeconds: Self.loopbackTimeoutSeconds)
      defer { session.close() }
      let redirectURI = try validateRedirectURI(provider: provider, rawURI: session.redirectURI)
      let authURL = try buildAuthorizationURL(
        provider: provider,
        clientID: clientID,
        codeChallenge: codeChallenge,
        state: state,
        redirectURI: redirectURI
      )
      let opened = await MainActor.run { externalURLOpener.open(authURL) }
      guard opened else {
        throw RemoteCloudError.authorizationDenied(
          "Failed to open default browser for Google OAuth"
        )
      }
      let callbackURL = try await session.waitForCallbackURL()
      return (callbackURL, redirectURI)
    }

    let descriptor = engine.remoteCloudOAuthDescriptor(provider: provider)
    let redirectURI = try validateRedirectURI(provider: provider, rawURI: descriptor.redirectURI)
    let authURL = try buildAuthorizationURL(
      provider: provider,
      clientID: clientID,
      codeChallenge: codeChallenge,
      state: state,
      redirectURI: redirectURI
    )
    let callbackURL = try await webAuthenticator.authenticate(
      url: authURL,
      callbackScheme: Self.customCallbackScheme
    )
    return (callbackURL, redirectURI)
  }

  /// 严格比对回调 URI 的 scheme/host/port/path、拒绝重复 state/code 并提取一次性授权码。
  func extractValidatedAuthorizationCode(
    from callbackURL: URL,
    expectedState: String,
    expectedRedirectURI: String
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
      throw RemoteCloudError.invalidCallbackState
    }

    let items = actual.queryItems ?? []
    let stateValues = items.filter { $0.name == "state" }.compactMap(\.value)
    guard stateValues.count == 1, Self.constantTimeEquals(stateValues[0], expectedState) else {
      throw RemoteCloudError.invalidCallbackState
    }

    if let oauthError = items.first(where: { $0.name == "error" })?.value, !oauthError.isEmpty {
      let desc = items.first(where: { $0.name == "error_description" })?.value
      let combined = desc.map { "\(oauthError): \($0)" } ?? oauthError
      throw RemoteCloudError.authorizationDenied(CloudTokenRedactor.redact(combined))
    }

    let codeValues = items.filter { $0.name == "code" }.compactMap(\.value)
    guard codeValues.count == 1, !codeValues[0].isEmpty else {
      throw RemoteCloudError.authorizationDenied("Missing or duplicate OAuth authorization code")
    }
    return codeValues[0]
  }

  /// 向官方令牌端点提交授权码、PKCE code_verifier 与完全一致的 redirect_uri 换取访问与刷新令牌。
  private func exchangeAuthorizationCode(
    _ input: TokenExchangeInput
  ) async throws -> CloudOAuthCredentialRecord {
    let descriptor = engine.remoteCloudOAuthDescriptor(provider: input.provider)
    let validatedURL = try validateEndpoint(
      provider: input.provider, rawURL: descriptor.tokenEndpoint)
    guard let endpointURL = URL(string: validatedURL) else {
      throw RemoteCloudError.invalidEndpointURL("Invalid token endpoint")
    }
    let bodyParams: [(String, String)] = [
      ("grant_type", "authorization_code"),
      ("client_id", input.clientID),
      ("code", input.code),
      ("code_verifier", input.codeVerifier),
      ("redirect_uri", input.redirectURI),
    ]
    let response = try await sendTokenFormRequest(
      url: endpointURL,
      params: bodyParams,
      secrets: [input.code, input.codeVerifier]
    )
    return CloudOAuthCredentialRecord(
      accessToken: response.accessToken,
      refreshToken: response.refreshToken,
      expiresAtEpochSecs: nowProvider()
        + Int64(response.expiresIn ?? Int(Self.defaultTokenTTLSecs)),
      tokenType: response.tokenType ?? "Bearer",
      scope: response.scope,
      authMode: input.authMode,
      clientID: input.clientID
    )
  }

  /// 使用持久化 refresh_token 向官方端点换取新访问令牌并保留或原子轮换刷新令牌。
  private func refreshAccessToken(
    provider: RemoteCloudProvider,
    existing: CloudOAuthCredentialRecord,
    refreshToken: String
  ) async throws -> CloudOAuthCredentialRecord {
    let descriptor = engine.remoteCloudOAuthDescriptor(provider: provider)
    let validatedURL = try validateEndpoint(provider: provider, rawURL: descriptor.tokenEndpoint)
    guard let endpointURL = URL(string: validatedURL) else {
      throw RemoteCloudError.invalidEndpointURL("Invalid token endpoint")
    }
    let bodyParams: [(String, String)] = [
      ("grant_type", "refresh_token"),
      ("client_id", existing.clientID),
      ("refresh_token", refreshToken),
    ]
    let response = try await sendTokenFormRequest(
      url: endpointURL,
      params: bodyParams,
      secrets: [refreshToken, existing.accessToken]
    )
    let nextRefresh = response.refreshToken.flatMap { $0.isEmpty ? nil : $0 } ?? refreshToken
    return CloudOAuthCredentialRecord(
      accessToken: response.accessToken,
      refreshToken: nextRefresh,
      expiresAtEpochSecs: nowProvider()
        + Int64(response.expiresIn ?? Int(Self.defaultTokenTTLSecs)),
      tokenType: response.tokenType ?? existing.tokenType,
      scope: response.scope ?? existing.scope,
      accountEmail: existing.accountEmail,
      accountDisplayName: existing.accountDisplayName,
      authMode: existing.authMode,
      clientID: existing.clientID
    )
  }

  /// 尽力向 Google Drive 或 Dropbox 官方吊销端点提交令牌撤销请求并忽略网络或服务端异常。
  private func bestEffortRevoke(
    provider: RemoteCloudProvider,
    record: CloudOAuthCredentialRecord
  ) async {
    let descriptor = engine.remoteCloudOAuthDescriptor(provider: provider)
    guard let rawEndpoint = descriptor.revokeEndpoint,
      let validated = try? validateEndpoint(provider: provider, rawURL: rawEndpoint),
      let url = URL(string: validated)
    else {
      return
    }
    var request = URLRequest(url: url)
    request.httpMethod = "POST"
    if provider == .googleDrive {
      let targetToken = record.refreshToken ?? record.accessToken
      request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
      request.httpBody = formEncodedBody([("token", targetToken)])
    } else if provider == .dropbox {
      request.setValue("Bearer \(record.accessToken)", forHTTPHeaderField: "Authorization")
    }
    _ = try? await transport.send(request)
  }

  /// 发送表单编码的 OAuth 令牌请求并在解码失败或 HTTP 异常时确保敏感凭证脱敏。
  private func sendTokenFormRequest(
    url: URL,
    params: [(String, String)],
    secrets: [String]
  ) async throws -> OAuthTokenPayload {
    var request = URLRequest(url: url)
    request.httpMethod = "POST"
    request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
    request.setValue("application/json", forHTTPHeaderField: "Accept")
    request.httpBody = formEncodedBody(params)

    let (data, http) = try await transport.send(request)
    guard (200..<300).contains(http.statusCode) else {
      let rawBody = String(data: data, encoding: .utf8) ?? ""
      throw RemoteCloudError.httpFailure(
        http.statusCode,
        CloudTokenRedactor.redact(rawBody, extraSecrets: secrets)
      )
    }
    do {
      let payload = try JSONDecoder().decode(OAuthTokenPayload.self, from: data)
      guard !payload.accessToken.isEmpty else {
        throw RemoteCloudError.invalidResponse("OAuth token response missing access_token")
      }
      return payload
    } catch let error as RemoteCloudError {
      throw error
    } catch {
      throw RemoteCloudError.invalidResponse(
        CloudTokenRedactor.redactedError(error, extraSecrets: secrets)
      )
    }
  }

  /// 经由 Rust 核心 SSRF 白名单校验目标端点 URL。
  private func validateEndpoint(
    provider: RemoteCloudProvider,
    rawURL: String
  ) throws -> String {
    do {
      return try engine.validateRemoteCloudURL(provider: provider, rawURL: rawURL)
    } catch {
      throw RemoteCloudError.invalidEndpointURL(CloudTokenRedactor.redactedError(error))
    }
  }

  /// 经由 Rust 核心校验指定提供方的 OAuth 回调地址。
  private func validateRedirectURI(
    provider: RemoteCloudProvider,
    rawURI: String
  ) throws -> String {
    do {
      return try engine.validateRemoteCloudRedirectURI(provider: provider, rawURI: rawURI)
    } catch {
      throw RemoteCloudError.invalidEndpointURL(CloudTokenRedactor.redactedError(error))
    }
  }

  /// 经由 Rust 核心校验 PKCE code_verifier 满足 RFC 7636 熵长与字符集要求。
  private func validatePKCEVerifier(_ verifier: String) throws {
    do {
      let ok = try engine.validateRemoteCloudPKCEVerifier(verifier)
      guard ok else {
        throw RemoteCloudError.invalidResponse("PKCE verifier failed RFC 7636 validation")
      }
    } catch let err as RemoteCloudError {
      throw err
    } catch {
      throw RemoteCloudError.invalidResponse(
        CloudTokenRedactor.redactedError(error, extraSecrets: [verifier])
      )
    }
  }

  /// 将表单键值对按 RFC 3986 编码为 `application/x-www-form-urlencoded` 字节流。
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

  /// 生成指定字节长度的密码学安全随机 base64url 字符串。
  private static func randomBase64URLString(byteCount: Int) throws -> String {
    var bytes = [UInt8](repeating: 0, count: byteCount)
    let status = SecRandomCopyBytes(kSecRandomDefault, byteCount, &bytes)
    guard status == errSecSuccess else {
      throw RemoteCloudError.keychainFailure(status)
    }
    return base64URLEncode(Data(bytes))
  }

  /// 将原始二进制数据编码为无填充的 URL 安全 base64url 字符串。
  private static func base64URLEncode(_ data: Data) -> String {
    data.base64EncodedString()
      .replacingOccurrences(of: "+", with: "-")
      .replacingOccurrences(of: "/", with: "_")
      .replacingOccurrences(of: "=", with: "")
  }
}

/// 封装授权码换取令牌所需的紧凑参数结构以保持函数签名简洁。
private struct TokenExchangeInput {
  let provider: RemoteCloudProvider
  let clientID: String
  let authMode: RemoteCloudAuthMode
  let code: String
  let codeVerifier: String
  let redirectURI: String
}

/// 解析 OAuth 2.0 令牌端点返回的 JSON 令牌载荷。
private struct OAuthTokenPayload: Decodable {
  let accessToken: String
  let refreshToken: String?
  let expiresIn: Int?
  let tokenType: String?
  let scope: String?

  /// 定义 OAuth 令牌 JSON 字段与 Swift 属性的键名映射。
  private enum CodingKeys: String, CodingKey {
    case accessToken = "access_token"
    case refreshToken = "refresh_token"
    case expiresIn = "expires_in"
    case tokenType = "token_type"
    case scope
  }
}
