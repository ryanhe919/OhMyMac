// 为核心引擎协议提供第三方云盘 OAuth 2.0 描述符、校验、解析与分析的默认兜底实现。

import Foundation

extension OhMyMacEngineProtocol {
  /// 返回指定第三方云盘提供方的默认官方 OAuth 2.0 PKCE 端点描述符。
  public func remoteCloudOAuthDescriptor(
    provider: RemoteCloudProvider
  ) -> OAuthProviderDescriptor {
    switch provider {
    case .googleDrive:
      OAuthProviderDescriptor(
        provider: .googleDrive,
        authorizeEndpoint: "https://accounts.google.com/o/oauth2/v2/auth",
        tokenEndpoint: "https://oauth2.googleapis.com/token",
        revokeEndpoint: "https://oauth2.googleapis.com/revoke",
        apiBaseURL: "https://www.googleapis.com",
        defaultScopes: ["https://www.googleapis.com/auth/drive"],
        allowedHosts: ["accounts.google.com", "oauth2.googleapis.com", "www.googleapis.com"],
        redirectURI: "ohmymac://oauth/callback/google-drive",
        pkceRequired: true
      )
    case .oneDrive:
      OAuthProviderDescriptor(
        provider: .oneDrive,
        authorizeEndpoint: "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
        tokenEndpoint: "https://login.microsoftonline.com/common/oauth2/v2.0/token",
        revokeEndpoint: nil,
        apiBaseURL: "https://graph.microsoft.com",
        defaultScopes: ["Files.ReadWrite", "offline_access", "User.Read"],
        allowedHosts: ["login.microsoftonline.com", "graph.microsoft.com"],
        redirectURI: "ohmymac://oauth/callback/onedrive",
        pkceRequired: true
      )
    case .dropbox:
      OAuthProviderDescriptor(
        provider: .dropbox,
        authorizeEndpoint: "https://www.dropbox.com/oauth2/authorize",
        tokenEndpoint: "https://api.dropboxapi.com/oauth2/token",
        revokeEndpoint: "https://api.dropboxapi.com/2/auth/token/revoke",
        apiBaseURL: "https://api.dropboxapi.com",
        defaultScopes: ["account_info.read", "files.metadata.read", "files.content.write"],
        allowedHosts: ["www.dropbox.com", "api.dropboxapi.com"],
        redirectURI: "ohmymac://oauth/callback/dropbox",
        pkceRequired: true
      )
    }
  }

  /// 默认校验目标 URL 满足 HTTPS 且主机严格命中官方白名单。
  public func validateRemoteCloudURL(
    provider: RemoteCloudProvider,
    rawURL: String
  ) throws -> String {
    guard rawURL.hasPrefix("https://"),
      !rawURL.contains("\\"),
      let comps = URLComponents(string: rawURL),
      comps.user == nil,
      comps.password == nil,
      let host = comps.host?.lowercased()
    else {
      throw OhMyMacEngineError.invalidArgument("Invalid remote cloud HTTPS URL")
    }
    if let port = comps.port, port != 443 {
      throw OhMyMacEngineError.invalidArgument("Non-443 port rejected")
    }
    let normalizedHost = host.hasSuffix(".") ? String(host.dropLast()) : host
    let allowed = remoteCloudOAuthDescriptor(provider: provider).allowedHosts
    guard allowed.contains(normalizedHost) else {
      throw OhMyMacEngineError.invalidArgument("Host not allowlisted: \(normalizedHost)")
    }
    return rawURL
  }

  /// 默认校验用户配置的第三方云盘公开 OAuth Client ID 格式合法性。
  public func validateRemoteCloudClientID(
    provider: RemoteCloudProvider,
    clientID: String
  ) throws -> String {
    let trimmed = clientID.trimmingCharacters(in: .whitespacesAndNewlines)
    guard trimmed.count >= 8, trimmed.count <= 256 else {
      throw OhMyMacEngineError.invalidArgument("OAuth client ID length must be 8..256")
    }
    let allowedChars = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "._-:"))
    guard trimmed.unicodeScalars.allSatisfy({ allowedChars.contains($0) }) else {
      throw OhMyMacEngineError.invalidArgument("OAuth client ID contains disallowed characters")
    }
    let lower = trimmed.lowercased()
    for prefix in ["gocspx-", "ya29.", "sl.", "1//0", "eyj"] where lower.hasPrefix(prefix) {
      throw OhMyMacEngineError.invalidArgument("Secret or token rejected in Client ID field")
    }
    return trimmed
  }

  /// 默认校验远端云盘文件标识不含路径穿越或查询参数分隔符。
  public func validateRemoteCloudFileID(
    provider: RemoteCloudProvider,
    remoteID: String
  ) throws -> String {
    guard !remoteID.isEmpty, remoteID.count <= 1024,
      !remoteID.contains(".."),
      !remoteID.contains("?"),
      !remoteID.contains("#"),
      !remoteID.contains("\\"),
      !remoteID.contains("%")
    else {
      throw OhMyMacEngineError.invalidArgument("Invalid remote cloud file ID")
    }
    if provider != .dropbox, remoteID.contains("/") {
      throw OhMyMacEngineError.invalidArgument("Slash disallowed in remote file ID")
    }
    if provider == .dropbox,
      remoteID == "/" || (!remoteID.hasPrefix("id:") && !remoteID.hasPrefix("/"))
    {
      throw OhMyMacEngineError.invalidArgument("Invalid Dropbox file handle")
    }
    return remoteID
  }

  /// 默认调用本地脱敏器抹除文本中的敏感 OAuth 凭证内容。
  public func redactRemoteCloudText(_ input: String, extraSecrets: [String]) -> String {
    CloudTokenRedactor.redact(input, extraSecrets: extraSecrets)
  }

  /// 默认返回占位空配额结构。
  public func parseRemoteCloudQuotaJSON(
    provider: RemoteCloudProvider,
    rawJSON: String
  ) throws -> RemoteCloudQuota {
    RemoteCloudQuota(provider: provider)
  }

  /// 默认返回空单页云端文件解析结果。
  public func parseRemoteCloudFilesPageJSON(
    provider: RemoteCloudProvider,
    rawJSON: String,
    nowEpochSecs: Int64
  ) throws -> RemoteCloudPageParseResult {
    RemoteCloudPageParseResult()
  }

  /// 默认构造不含文件的空云端文件分析报告。
  public func analyzeRemoteCloudFiles(
    provider: RemoteCloudProvider,
    quota: RemoteCloudQuota,
    files: [RemoteCloudFile],
    config: RemoteCloudScanConfig
  ) async throws -> RemoteCloudAnalysisReport {
    RemoteCloudAnalysisReport(provider: provider, quota: quota)
  }
}
