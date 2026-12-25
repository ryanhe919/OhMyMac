// 提供 LiveMailCleanupService 可选 Gmail BYO OAuth 2.0 PKCE 授权、刷新与吊销扩展实现。

import Foundation

extension LiveMailCleanupService {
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
    let queryItems = URLComponents(url: callbackURL, resolvingAgainstBaseURL: false)?.queryItems
    let returnedState = queryItems?.first(where: { $0.name == "state" })?.value ?? ""
    guard CloudOAuthPKCEClient.constantTimeEquals(returnedState, state) else {
      throw MailCleanupError.imapAuthFailed("OAuth CSRF state mismatch on Gmail callback.")
    }
    guard let code = queryItems?.first(where: { $0.name == "code" })?.value, !code.isEmpty else {
      throw MailCleanupError.imapAuthFailed("Missing authorization code on Gmail callback.")
    }
    return try await exchangeGoogleCode(
      accountID: accountID,
      clientID: clientID,
      code: code,
      verifier: verifier,
      redirectURI: redirectURI
    )
  }

  /// 使用 PKCE `code_verifier` 向 Google 官方端点换取访问与刷新令牌。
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
    var req = URLRequest(url: tokenURL)
    req.httpMethod = "POST"
    req.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
    let formParams = [
      ("grant_type", "authorization_code"),
      ("client_id", clientID),
      ("code", code),
      ("code_verifier", verifier),
      ("redirect_uri", redirectURI),
    ]
    req.httpBody = Data(encodeFormBody(formParams).utf8)
    let (data, http) = try await httpTransport.send(req)
    guard (200..<300).contains(http.statusCode),
      let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
      let accessToken = json["access_token"] as? String, !accessToken.isEmpty
    else {
      throw MailCleanupError.imapAuthFailed(
        "Gmail OAuth token exchange failed (HTTP \(http.statusCode))."
      )
    }
    let expiresIn = (json["expires_in"] as? Int64) ?? 3600
    let refreshToken = json["refresh_token"] as? String
    return MailCredentialRecord(
      accountID: accountID,
      authKind: .gmailXOAuth2Byo,
      oauthAccessToken: accessToken,
      oauthRefreshToken: refreshToken,
      oauthExpiresAtEpochSecs: nowProvider() + expiresIn,
      oauthClientID: clientID
    )
  }

  /// 读取并在 Gmail OAuth 访问令牌临近过期时自动静默刷新并原子写回 Keychain。
  func resolveValidCredential(
    for profile: MailAccountProfile
  ) async throws -> MailCredentialRecord {
    guard let record = try credentialStore.load(forAccountID: profile.id) else {
      throw MailCleanupError.missingCredential(
        "Credential not found in macOS Keychain; reconnect your mail account."
      )
    }
    guard record.authKind == .gmailXOAuth2Byo,
      let expiresAt = record.oauthExpiresAtEpochSecs,
      expiresAt <= nowProvider() + Self.tokenRefreshMarginSecs,
      let refreshToken = record.oauthRefreshToken, !refreshToken.isEmpty,
      let clientID = record.oauthClientID, !clientID.isEmpty,
      let tokenURL = URL(string: Self.googleTokenURL)
    else {
      return record
    }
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
    let (data, http) = try await httpTransport.send(req)
    guard (200..<300).contains(http.statusCode),
      let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
      let freshAccess = json["access_token"] as? String, !freshAccess.isEmpty
    else {
      throw MailCleanupError.imapAuthFailed("Gmail OAuth token refresh failed.")
    }
    let expiresIn = (json["expires_in"] as? Int64) ?? 3600
    let updated = MailCredentialRecord(
      accountID: record.accountID,
      authKind: .gmailXOAuth2Byo,
      oauthAccessToken: freshAccess,
      oauthRefreshToken: (json["refresh_token"] as? String) ?? refreshToken,
      oauthExpiresAtEpochSecs: nowProvider() + expiresIn,
      oauthClientID: clientID
    )
    try credentialStore.save(updated, forAccountID: profile.id)
    return updated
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
}
