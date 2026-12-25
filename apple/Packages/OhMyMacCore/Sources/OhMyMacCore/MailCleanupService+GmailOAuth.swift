// 提供 LiveMailCleanupService 可选 Gmail BYO OAuth 2.0 PKCE 强校验授权、并发合并刷新与吊销扩展实现。

import Foundation

/// 按邮箱账号合并并发 Gmail OAuth 刷新请求，避免竞态刷新导致轮换令牌覆盖或重复调用端点。
actor MailOAuthRefreshCoalescer {
  private var inFlight: [String: Task<MailCredentialRecord, any Error>] = [:]

  /// 复用指定账号已在途的令牌刷新任务，无在途任务时执行单次刷新并共享结果。
  func coalesce(
    for accountID: String,
    operation: @escaping @Sendable () async throws -> MailCredentialRecord
  ) async throws -> MailCredentialRecord {
    if let existing = inFlight[accountID] {
      return try await existing.value
    }
    let task = Task { try await operation() }
    inFlight[accountID] = task
    defer {
      inFlight.removeValue(forKey: accountID)
    }
    return try await task.value
  }
}

extension LiveMailCleanupService {
  private static let minTokenExpiresInSecs: Int64 = 1  // 令牌最小允许有效期秒数
  private static let maxTokenExpiresInSecs: Int64 = 86_400 * 365  // 令牌最大允许有效期秒数（防止整数溢出）
  private static let defaultTokenExpiresInSecs: Int64 = 3600  // 令牌未提供有效期时的默认秒数

  /// 使用 RFC 8252 本地回环与 PKCE S256 完成可选的 Gmail BYO OAuth 2.0 授权。
  func acquireGmailBYOOAuthCredential(
    accountID: String,
    rawClientID: String
  ) async throws -> MailCredentialRecord {
    let clientID: String
    do {
      clientID = try engine.validateRemoteCloudClientID(
        provider: .googleDrive,
        clientID: rawClientID
      )
    } catch {
      throw MailCleanupError.invalidConfig(error.localizedDescription)
    }
    let verifier = try CloudOAuthPKCEClient.generateCodeVerifier()
    let challenge = CloudOAuthPKCEClient.codeChallengeS256(for: verifier)
    let state = try CloudOAuthPKCEClient.generateState()

    let session = try loopbackListener.startSession(timeoutSeconds: Self.oauthTimeoutSeconds)
    defer { session.close() }
    let redirectURI = session.redirectURI

    guard var comps = URLComponents(string: Self.googleAuthorizeURL) else {
      throw MailCleanupError.invalidConfig("Invalid Google OAuth authorize endpoint")
    }
    comps.queryItems = [
      URLQueryItem(name: "client_id", value: clientID),
      URLQueryItem(name: "redirect_uri", value: redirectURI),
      URLQueryItem(name: "response_type", value: "code"),
      URLQueryItem(name: "scope", value: Self.gmailIMAPScope),
      URLQueryItem(name: "code_challenge", value: challenge),
      URLQueryItem(name: "code_challenge_method", value: "S256"),
      URLQueryItem(name: "state", value: state),
      URLQueryItem(name: "access_type", value: "offline"),
      URLQueryItem(name: "prompt", value: "consent"),
    ]
    guard let authURL = comps.url else {
      throw MailCleanupError.invalidConfig("Failed to construct Google OAuth URL")
    }
    let opened = await MainActor.run { externalURLOpener.open(authURL) }
    guard opened else {
      throw MailCleanupError.imapAuthFailed("Unable to open system browser for Gmail BYO OAuth.")
    }

    let callbackURL = try await session.waitForCallbackURL()
    let code = try extractValidatedGmailCallbackCode(
      from: callbackURL,
      expectedState: state,
      expectedRedirectURI: redirectURI
    )
    return try await exchangeGoogleCode(
      accountID: accountID,
      clientID: clientID,
      code: code,
      verifier: verifier,
      redirectURI: redirectURI
    )
  }

  /// 严格校验本地回环回调 URL 的协议/主机/端口/路径/无片段与唯一 state/code 并提取授权码。
  func extractValidatedGmailCallbackCode(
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
      throw MailCleanupError.imapAuthFailed("Invalid Gmail OAuth callback URL structure.")
    }

    let items = actual.queryItems ?? []
    let states = items.filter { $0.name == "state" }.compactMap(\.value)
    guard states.count == 1, CloudOAuthPKCEClient.constantTimeEquals(states[0], expectedState)
    else {
      throw MailCleanupError.imapAuthFailed("OAuth CSRF state mismatch on Gmail callback.")
    }

    if let oauthError = items.first(where: { $0.name == "error" })?.value, !oauthError.isEmpty {
      let desc = items.first(where: { $0.name == "error_description" })?.value
      let combined = desc.map { "\(oauthError): \($0)" } ?? oauthError
      let clean = engine.redactMailSecrets(combined, extraSecrets: [expectedState])
      throw MailCleanupError.imapAuthFailed("Gmail OAuth authorization denied: \(clean)")
    }

    let codes = items.filter { $0.name == "code" }.compactMap(\.value)
    guard codes.count == 1, !codes[0].isEmpty else {
      throw MailCleanupError.imapAuthFailed("Missing or duplicate authorization code on callback.")
    }
    return codes[0]
  }

  /// 使用 PKCE `code_verifier` 向 Google 官方端点换取访问与刷新令牌并对全部异常严格脱敏。
  func exchangeGoogleCode(
    accountID: String,
    clientID: String,
    code: String,
    verifier: String,
    redirectURI: String
  ) async throws -> MailCredentialRecord {
    guard let tokenURL = URL(string: Self.googleTokenURL) else {
      throw MailCleanupError.invalidConfig("Invalid Google token URL")
    }
    let secrets = [code, verifier]
    var req = URLRequest(url: tokenURL)
    req.httpMethod = "POST"
    req.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
    req.httpBody = Data(
      encodeFormBody([
        ("grant_type", "authorization_code"),
        ("client_id", clientID),
        ("code", code),
        ("code_verifier", verifier),
        ("redirect_uri", redirectURI),
      ]).utf8
    )
    let (data, http) = try await sendRedactedOAuthRequest(req, extraSecrets: secrets)
    guard (200..<300).contains(http.statusCode),
      let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
      let accessToken = json["access_token"] as? String, !accessToken.isEmpty
    else {
      let rawBody = String(data: data, encoding: .utf8) ?? ""
      let cleanBody = engine.redactMailSecrets(rawBody, extraSecrets: secrets)
      throw MailCleanupError.imapAuthFailed(
        "Gmail OAuth token exchange failed (HTTP \(http.statusCode)): \(cleanBody)"
      )
    }
    let expiresIn = Self.parseClampedExpiresIn(from: json)
    let refreshToken = (json["refresh_token"] as? String).flatMap { $0.isEmpty ? nil : $0 }
    return MailCredentialRecord(
      accountID: accountID,
      authKind: .gmailXOAuth2Byo,
      oauthAccessToken: accessToken,
      oauthRefreshToken: refreshToken,
      oauthExpiresAtEpochSecs: Self.saturatedExpiry(now: nowProvider(), ttl: expiresIn),
      oauthClientID: clientID
    )
  }

  /// 读取并在 Gmail OAuth 访问令牌临近过期时通过按账号合并的协程单次刷新并原子写回 Keychain。
  func resolveValidCredential(
    for profile: MailAccountProfile
  ) async throws -> MailCredentialRecord {
    guard let record = try credentialStore.load(forAccountID: profile.id) else {
      throw MailCleanupError.missingCredential(
        "Credential not found in macOS Keychain; reconnect your mail account."
      )
    }
    guard needsOAuthRefresh(record) else {
      return record
    }
    return try await refreshCoalescer.coalesce(for: profile.id) { [self] in
      guard let latest = try credentialStore.load(forAccountID: profile.id) else {
        throw MailCleanupError.missingCredential(
          "Credential not found in macOS Keychain; reconnect your mail account."
        )
      }
      guard needsOAuthRefresh(latest) else {
        return latest
      }
      return try await performOAuthTokenRefresh(for: profile.id, existing: latest)
    }
  }

  /// 判断当前凭据是否为临近过期且持有有效刷新令牌的 Gmail BYO OAuth 凭据。
  private func needsOAuthRefresh(_ record: MailCredentialRecord) -> Bool {
    guard record.authKind == .gmailXOAuth2Byo,
      let expiresAt = record.oauthExpiresAtEpochSecs,
      let refreshToken = record.oauthRefreshToken, !refreshToken.isEmpty,
      let clientID = record.oauthClientID, !clientID.isEmpty
    else {
      return false
    }
    return expiresAt <= Self.saturatedExpiry(now: nowProvider(), ttl: Self.tokenRefreshMarginSecs)
  }

  /// 向 Google 官方端点发起单次刷新请求、保留非空刷新令牌并写回 macOS Keychain。
  private func performOAuthTokenRefresh(
    for accountID: String,
    existing record: MailCredentialRecord
  ) async throws -> MailCredentialRecord {
    guard let refreshToken = record.oauthRefreshToken, !refreshToken.isEmpty,
      let clientID = record.oauthClientID, !clientID.isEmpty,
      let tokenURL = URL(string: Self.googleTokenURL)
    else {
      return record
    }
    let secrets = [refreshToken, record.oauthAccessToken].compactMap { $0 }
    var req = URLRequest(url: tokenURL)
    req.httpMethod = "POST"
    req.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
    req.httpBody = Data(
      encodeFormBody([
        ("grant_type", "refresh_token"),
        ("client_id", clientID),
        ("refresh_token", refreshToken),
      ]).utf8
    )
    let (data, http) = try await sendRedactedOAuthRequest(req, extraSecrets: secrets)
    guard (200..<300).contains(http.statusCode),
      let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
      let freshAccess = json["access_token"] as? String, !freshAccess.isEmpty
    else {
      let rawBody = String(data: data, encoding: .utf8) ?? ""
      let cleanBody = engine.redactMailSecrets(rawBody, extraSecrets: secrets)
      throw MailCleanupError.imapAuthFailed(
        "Gmail OAuth token refresh failed (HTTP \(http.statusCode)): \(cleanBody)"
      )
    }
    let expiresIn = Self.parseClampedExpiresIn(from: json)
    let rotatedRefresh =
      (json["refresh_token"] as? String).flatMap { $0.isEmpty ? nil : $0 }
      ?? refreshToken
    let updated = MailCredentialRecord(
      accountID: record.accountID,
      authKind: .gmailXOAuth2Byo,
      oauthAccessToken: freshAccess,
      oauthRefreshToken: rotatedRefresh,
      oauthExpiresAtEpochSecs: Self.saturatedExpiry(now: nowProvider(), ttl: expiresIn),
      oauthClientID: clientID
    )
    try credentialStore.save(updated, forAccountID: accountID)
    return updated
  }

  /// 发送 OAuth HTTP 请求并在传输异常时脱敏全部授权码、PKCE 校验器与刷新令牌。
  private func sendRedactedOAuthRequest(
    _ request: URLRequest,
    extraSecrets: [String]
  ) async throws -> (Data, HTTPURLResponse) {
    do {
      return try await httpTransport.send(request)
    } catch {
      let clean = engine.redactMailSecrets(error.localizedDescription, extraSecrets: extraSecrets)
      throw MailCleanupError.imapAuthFailed("Gmail OAuth transport failed: \(clean)")
    }
  }

  /// 尽力向 Google 官方端点提交 OAuth 令牌吊销请求（离线时静默继续本地抹除）。
  func revokeGoogleTokenBestEffort(_ token: String) async {
    guard let url = URL(string: Self.googleRevokeURL) else { return }
    var req = URLRequest(url: url)
    req.httpMethod = "POST"
    req.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
    req.httpBody = Data(encodeFormBody([("token", token)]).utf8)
    _ = try? await httpTransport.send(req)
  }

  /// 对 `application/x-www-form-urlencoded` 表单参数执行 RFC 3986 百分号编码。
  func encodeFormBody(_ items: [(String, String)]) -> String {
    let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "-._~"))
    return items.map { key, val in
      let encKey = key.addingPercentEncoding(withAllowedCharacters: allowed) ?? key
      let encVal = val.addingPercentEncoding(withAllowedCharacters: allowed) ?? val
      return "\(encKey)=\(encVal)"
    }.joined(separator: "&")
  }

  /// 从令牌 JSON 安全解析 `expires_in` 并钳位至 `[1, 365d]`，防止非法超大值导致时间戳溢出。
  private static func parseClampedExpiresIn(from json: [String: Any]) -> Int64 {
    let raw: Int64
    if let i64 = json["expires_in"] as? Int64 {
      raw = i64
    } else if let intVal = json["expires_in"] as? Int {
      raw = Int64(intVal)
    } else if let num = json["expires_in"] as? NSNumber {
      let dbl = num.doubleValue
      guard dbl.isFinite else { return defaultTokenExpiresInSecs }
      if dbl >= Double(maxTokenExpiresInSecs) {
        return maxTokenExpiresInSecs
      }
      if dbl <= Double(minTokenExpiresInSecs) {
        return minTokenExpiresInSecs
      }
      raw = Int64(dbl)
    } else {
      return defaultTokenExpiresInSecs
    }
    return min(max(raw, minTokenExpiresInSecs), maxTokenExpiresInSecs)
  }

  /// 使用饱和加法计算令牌过期 Unix 秒级时间戳，彻底消除有符号整数溢出陷阱。
  private static func saturatedExpiry(now: Int64, ttl: Int64) -> Int64 {
    let (sum, overflow) = now.addingReportingOverflow(ttl)
    return overflow ? Int64.max : sum
  }
}
