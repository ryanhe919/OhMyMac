// 实现纯客户端 OAuth 2.0 PKCE (S256) 授权、无重定向安全传输、令牌自动刷新与吊销清理。

import AppKit
import AuthenticationServices
import CryptoKit
import Foundation
import Security

/// 抽象第三方云盘 OAuth 与 REST API 请求所使用的底层 HTTP 安全传输通道。
public protocol CloudHTTPTransporting: Sendable {
  /// 发送已通过白名单校验的 HTTPS 请求并返回原始响应数据与 HTTP 响应头。
  func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse)
}

/// 拦截并拒绝一切 HTTP 3xx 自动重定向的 URLSession 任务代理，防止携带 Authorization 头泄露至外部主机。
private final class RedirectBlockingSessionDelegate: NSObject, URLSessionTaskDelegate, Sendable {
  /// 始终拒绝跟随 HTTP 重定向以便调用方识别 3xx 状态并按安全策略阻断。
  func urlSession(
    _ session: URLSession,
    task: URLSessionTask,
    willPerformHTTPRedirection response: HTTPURLResponse,
    newRequest request: URLRequest,
    completionHandler: @escaping @Sendable (URLRequest?) -> Void
  ) {
    completionHandler(nil)
  }
}

/// 基于无缓存无 Cookie 临时 URLSession 与重定向阻断代理的生产级安全 HTTPS 传输实现。
public final class RedirectBlockingCloudHTTPTransport: CloudHTTPTransporting, Sendable {
  public static let defaultRequestTimeoutSeconds: TimeInterval = 30  // 单次云盘 HTTPS 请求超时秒数
  private static let resourceTimeoutSeconds: TimeInterval = 60  // 单次云盘资源传输超时秒数

  private let session: URLSession
  private let delegate: RedirectBlockingSessionDelegate

  /// 创建启用零缓存、零 Cookie 与零重定向跟随策略的安全传输实例。
  public init(timeoutInterval: TimeInterval = defaultRequestTimeoutSeconds) {
    let config = URLSessionConfiguration.ephemeral
    config.urlCache = nil
    config.httpCookieStorage = nil
    config.httpShouldSetCookies = false
    config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
    config.timeoutIntervalForRequest = timeoutInterval
    config.timeoutIntervalForResource = Self.resourceTimeoutSeconds
    config.waitsForConnectivity = false
    let blockingDelegate = RedirectBlockingSessionDelegate()
    self.delegate = blockingDelegate
    self.session = URLSession(configuration: config, delegate: blockingDelegate, delegateQueue: nil)
  }

  /// 执行 HTTPS 请求并在收到任何 3xx 重定向响应时直接失败以防止凭据转发泄露。
  public func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
    let data: Data
    let response: URLResponse
    do {
      (data, response) = try await session.data(for: request)
    } catch {
      throw RemoteCloudError.networkFailure(CloudTokenRedactor.redactedError(error))
    }
    guard let http = response as? HTTPURLResponse else {
      throw RemoteCloudError.invalidResponse("Non-HTTP response received from cloud provider")
    }
    if (300..<400).contains(http.statusCode) {
      let location = http.value(forHTTPHeaderField: "Location") ?? "unknown"
      throw RemoteCloudError.redirectBlocked("HTTP \(http.statusCode) -> \(location)")
    }
    return (data, http)
  }
}

/// 抽象系统浏览器 OAuth 2.0 交互式授权会话启动能力，便于安全与单元测试注入可控回调。
public protocol CloudOAuthWebAuthenticating: Sendable {
  /// 拉起临时隐私浏览器会话完成用户登录并返回自定义回调协议 URL。
  func authenticate(url: URL, callbackScheme: String) async throws -> URL
}

/// 为 macOS `ASWebAuthenticationSession` 提供主窗口锚点的呈现上下文代理。
@MainActor
private final class MacWebAuthPresentationAnchor: NSObject,
  ASWebAuthenticationPresentationContextProviding
{
  /// 返回当前活跃主窗口或兜底空窗口作为系统授权弹层锚点。
  func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
    NSApplication.shared.keyWindow
      ?? NSApplication.shared.mainWindow
      ?? NSApplication.shared.windows.first
      ?? ASPresentationAnchor()
  }
}

/// 基于 Apple `ASWebAuthenticationSession` 且强制开启临时隐私会话的生产级授权启动器。
public final class ASWebAuthenticationSessionLauncher: CloudOAuthWebAuthenticating, Sendable {
  /// 初始化系统浏览器 OAuth 授权启动器。
  public init() {}

  /// 在主线程启动开启 `prefersEphemeralWebBrowserSession` 的系统 OAuth 授权会话。
  @MainActor
  public func authenticate(url: URL, callbackScheme: String) async throws -> URL {
    try await withCheckedThrowingContinuation { continuation in
      let anchor = MacWebAuthPresentationAnchor()
      let session = ASWebAuthenticationSession(
        url: url,
        callbackURLScheme: callbackScheme
      ) { callbackURL, error in
        _ = anchor
        if let callbackURL {
          continuation.resume(returning: callbackURL)
          return
        }
        if let authError = error as? ASWebAuthenticationSessionError,
          authError.code == .canceledLogin
        {
          continuation.resume(throwing: RemoteCloudError.authorizationCancelled)
          return
        }
        let message = error.map { CloudTokenRedactor.redactedError($0) } ?? "Authorization failed"
        continuation.resume(throwing: RemoteCloudError.authorizationDenied(message))
      }
      session.presentationContextProvider = anchor
      session.prefersEphemeralWebBrowserSession = true
      if !session.start() {
        continuation.resume(
          throwing: RemoteCloudError.authorizationDenied("Failed to launch authentication session"))
      }
    }
  }
}

/// 编排第三方云盘纯客户端 OAuth 2.0 PKCE S256 授权、令牌刷新、吊销与 Keychain 独占持久化。
public final class CloudOAuthPKCEClient: Sendable {
  private static let pkceRandomByteCount = 32  // PKCE verifier 与 CSRF state 随机熵字节数
  private static let tokenExpiryMarginSecs: Int64 = 60  // 访问令牌提前触发静默刷新的到期安全余量（秒）
  private static let defaultTokenTTLSecs: Int64 = 3600  // 提供方未返回 expires_in 时的默认有效期（秒）
  private static let customCallbackScheme = "ohmymac"  // 桌面端自定义 OAuth 回调协议头

  private let engine: any OhMyMacEngineProtocol
  private let credentialStore: any CloudOAuthCredentialStoring
  private let configStore: CloudOAuthClientConfigStore
  private let transport: any CloudHTTPTransporting
  private let webAuthenticator: any CloudOAuthWebAuthenticating
  private let nowProvider: @Sendable () -> Int64

  /// 初始化 OAuth 2.0 PKCE 客户端，支持注入引擎、Keychain 存储、HTTP 传输与浏览器会话替身。
  public init(
    engine: any OhMyMacEngineProtocol,
    credentialStore: any CloudOAuthCredentialStoring = KeychainCloudOAuthStore(),
    configStore: CloudOAuthClientConfigStore? = nil,
    transport: any CloudHTTPTransporting = RedirectBlockingCloudHTTPTransport(),
    webAuthenticator: any CloudOAuthWebAuthenticating = ASWebAuthenticationSessionLauncher(),
    nowProvider: @escaping @Sendable () -> Int64 = { Int64(Date().timeIntervalSince1970) }
  ) {
    self.engine = engine
    self.credentialStore = credentialStore
    self.configStore = configStore ?? CloudOAuthClientConfigStore(engine: engine)
    self.transport = transport
    self.webAuthenticator = webAuthenticator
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

  /// 构造并通过 Rust SSRF 白名单校验指定提供方的 OAuth 2.0 PKCE S256 授权地址。
  public func buildAuthorizationURL(
    provider: RemoteCloudProvider,
    clientID: String,
    codeChallenge: String,
    state: String
  ) throws -> URL {
    let descriptor = engine.remoteCloudOAuthDescriptor(provider: provider)
    guard var components = URLComponents(string: descriptor.authorizeEndpoint) else {
      throw RemoteCloudError.invalidEndpointURL("Invalid authorize endpoint")
    }
    var queryItems: [URLQueryItem] = [
      URLQueryItem(name: "client_id", value: clientID),
      URLQueryItem(name: "redirect_uri", value: descriptor.redirectURI),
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

  /// 发起完整 OAuth 2.0 PKCE 浏览器授权、常数时间 state 校验、换取令牌并独占写入 Keychain。
  public func connect(provider: RemoteCloudProvider) async throws -> CloudOAuthCredentialRecord {
    let status = configStore.status(for: provider)
    guard let clientID = status.effectiveClientID, status.effectiveMode != .unconfigured else {
      throw RemoteCloudError.clientIDNotConfigured(provider)
    }
    let verifier = try Self.generateCodeVerifier()
    let challenge = Self.codeChallengeS256(for: verifier)
    let state = try Self.generateState()
    let authURL = try buildAuthorizationURL(
      provider: provider,
      clientID: clientID,
      codeChallenge: challenge,
      state: state
    )
    let callbackURL = try await webAuthenticator.authenticate(
      url: authURL,
      callbackScheme: Self.customCallbackScheme
    )
    let authCode = try extractValidatedAuthorizationCode(
      from: callbackURL,
      expectedState: state
    )
    let record = try await exchangeAuthorizationCode(
      provider: provider,
      clientID: clientID,
      authMode: status.effectiveMode,
      code: authCode,
      codeVerifier: verifier
    )
    try credentialStore.save(record, for: provider)
    return record
  }

  /// 返回指定提供方当前有效的访问令牌，若临近过期则自动使用 refresh_token 刷新并轮换写回 Keychain。
  public func validAccessToken(for provider: RemoteCloudProvider) async throws -> String {
    guard let record = try credentialStore.load(for: provider) else {
      throw RemoteCloudError.notConnected(provider)
    }
    let now = nowProvider()
    if record.expiresAtEpochSecs > now + Self.tokenExpiryMarginSecs {
      return record.accessToken
    }
    guard let refreshToken = record.refreshToken, !refreshToken.isEmpty else {
      throw RemoteCloudError.tokenRefreshUnavailable(provider)
    }
    let refreshed = try await refreshAccessToken(
      provider: provider,
      existing: record,
      refreshToken: refreshToken
    )
    try credentialStore.save(refreshed, for: provider)
    return refreshed.accessToken
  }

  /// 尽力向提供方官方端点发起令牌吊销，并在任何网络或错误场景下无条件立即删除本地 Keychain 凭证。
  public func disconnectAndRevoke(provider: RemoteCloudProvider) async throws {
    let existing = try? credentialStore.load(for: provider)
    if let existing {
      await bestEffortRevoke(provider: provider, record: existing)
    }
    try credentialStore.delete(for: provider)
  }

  /// 从回调 URL 严格校验 CSRF state 与错误码并提取一次性授权码。
  private func extractValidatedAuthorizationCode(
    from callbackURL: URL,
    expectedState: String
  ) throws -> String {
    guard let components = URLComponents(url: callbackURL, resolvingAgainstBaseURL: false) else {
      throw RemoteCloudError.invalidCallbackState
    }
    let items = components.queryItems ?? []
    let returnedState = items.first(where: { $0.name == "state" })?.value ?? ""
    guard Self.constantTimeEquals(returnedState, expectedState) else {
      throw RemoteCloudError.invalidCallbackState
    }
    if let oauthError = items.first(where: { $0.name == "error" })?.value, !oauthError.isEmpty {
      let desc = items.first(where: { $0.name == "error_description" })?.value
      let combined = desc.map { "\(oauthError): \($0)" } ?? oauthError
      throw RemoteCloudError.authorizationDenied(CloudTokenRedactor.redact(combined))
    }
    guard let code = items.first(where: { $0.name == "code" })?.value, !code.isEmpty else {
      throw RemoteCloudError.authorizationDenied("Missing OAuth authorization code")
    }
    return code
  }

  /// 向官方令牌端点提交授权码与 PKCE code_verifier 以换取访问与刷新令牌。
  private func exchangeAuthorizationCode(
    provider: RemoteCloudProvider,
    clientID: String,
    authMode: RemoteCloudAuthMode,
    code: String,
    codeVerifier: String
  ) async throws -> CloudOAuthCredentialRecord {
    let descriptor = engine.remoteCloudOAuthDescriptor(provider: provider)
    let validatedURL = try validateEndpoint(provider: provider, rawURL: descriptor.tokenEndpoint)
    guard let endpointURL = URL(string: validatedURL) else {
      throw RemoteCloudError.invalidEndpointURL("Invalid token endpoint")
    }
    let bodyParams: [(String, String)] = [
      ("grant_type", "authorization_code"),
      ("client_id", clientID),
      ("code", code),
      ("code_verifier", codeVerifier),
      ("redirect_uri", descriptor.redirectURI),
    ]
    let response = try await sendTokenFormRequest(
      url: endpointURL,
      params: bodyParams,
      secrets: [code, codeVerifier]
    )
    return CloudOAuthCredentialRecord(
      accessToken: response.accessToken,
      refreshToken: response.refreshToken,
      expiresAtEpochSecs: nowProvider()
        + Int64(response.expiresIn ?? Int(Self.defaultTokenTTLSecs)),
      tokenType: response.tokenType ?? "Bearer",
      scope: response.scope,
      authMode: authMode,
      clientID: clientID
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
