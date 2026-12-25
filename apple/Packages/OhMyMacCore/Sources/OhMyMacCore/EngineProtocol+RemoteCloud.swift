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
        redirectURI: "http://127.0.0.1/oauth/callback",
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

  /// 默认校验目标 URL 满足纯 ASCII HTTPS、禁止尾随点/片段且主机严格命中官方白名单。
  public func validateRemoteCloudURL(
    provider: RemoteCloudProvider,
    rawURL: String
  ) throws -> String {
    guard rawURL.hasPrefix("https://"),
      rawURL.unicodeScalars.allSatisfy({ $0.value >= 0x21 && $0.value <= 0x7E }),
      !rawURL.contains("\\"),
      !rawURL.contains("#")
    else {
      throw OhMyMacEngineError.invalidArgument("Invalid remote cloud HTTPS URL")
    }
    let afterScheme = rawURL.dropFirst("https://".count)
    guard let slashIdx = afterScheme.firstIndex(of: "/") else {
      throw OhMyMacEngineError.invalidArgument("URL must include '/' path after authority")
    }
    let authority = String(afterScheme[..<slashIdx])
    guard !authority.isEmpty, !authority.contains("@"), !authority.contains("?") else {
      throw OhMyMacEngineError.invalidArgument("Invalid authority in remote cloud URL")
    }
    let host: String
    if let colonIdx = authority.firstIndex(of: ":") {
      let portStr = String(authority[authority.index(after: colonIdx)...])
      guard portStr == "443" else {
        throw OhMyMacEngineError.invalidArgument("Non-443 port rejected")
      }
      host = String(authority[..<colonIdx]).lowercased()
    } else {
      host = authority.lowercased()
    }
    guard !host.hasSuffix(".") else {
      throw OhMyMacEngineError.invalidArgument("Trailing dot hostname rejected")
    }
    let allowed = remoteCloudOAuthDescriptor(provider: provider).allowedHosts
    guard allowed.contains(host) else {
      throw OhMyMacEngineError.invalidArgument("Host not allowlisted: \(host)")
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

  /// 默认校验远端云盘文件标识不含路径穿越、单双点、空白控制字符或查询分隔符。
  public func validateRemoteCloudFileID(
    provider: RemoteCloudProvider,
    remoteID: String
  ) throws -> String {
    guard !remoteID.isEmpty, remoteID.count <= 1024,
      remoteID != ".",
      remoteID != "..",
      !remoteID.contains(".."),
      !remoteID.contains("?"),
      !remoteID.contains("#"),
      !remoteID.contains("\\"),
      !remoteID.contains("%"),
      remoteID.unicodeScalars.allSatisfy({
        !CharacterSet.controlCharacters.contains($0)
          && !CharacterSet.newlines.contains($0)
      })
    else {
      throw OhMyMacEngineError.invalidArgument("Invalid remote cloud file ID")
    }
    if provider != .dropbox {
      guard !remoteID.contains("/"),
        remoteID.unicodeScalars.allSatisfy({ !CharacterSet.whitespaces.contains($0) })
      else {
        throw OhMyMacEngineError.invalidArgument("Slash or whitespace disallowed in remote file ID")
      }
      return remoteID
    }
    if remoteID.hasPrefix("id:") {
      guard remoteID.count > 3, !remoteID.contains("/") else {
        throw OhMyMacEngineError.invalidArgument("Invalid Dropbox file handle")
      }
      return remoteID
    }
    guard remoteID.hasPrefix("/"), remoteID.count > 1,
      !remoteID.split(separator: "/").contains(where: { $0 == "." || $0 == ".." })
    else {
      throw OhMyMacEngineError.invalidArgument("Invalid Dropbox path handle")
    }
    return remoteID
  }

  /// 默认校验第三方云盘桌面端回调 URI（Google 为 127.0.0.1 回环，其余为自定义协议头）。
  public func validateRemoteCloudRedirectURI(
    provider: RemoteCloudProvider,
    rawURI: String
  ) throws -> String {
    if provider == .googleDrive {
      let prefix = "http://127.0.0.1:"
      let suffix = "/oauth/callback"
      guard rawURI.hasPrefix(prefix), rawURI.hasSuffix(suffix) else {
        throw OhMyMacEngineError.invalidArgument("Google Drive requires 127.0.0.1 loopback URI")
      }
      let portStart = rawURI.index(rawURI.startIndex, offsetBy: prefix.count)
      let portEnd = rawURI.index(rawURI.endIndex, offsetBy: -suffix.count)
      let portStr = String(rawURI[portStart..<portEnd])
      guard !portStr.isEmpty,
        portStr.unicodeScalars.allSatisfy({ $0.value >= 0x30 && $0.value <= 0x39 }),
        let port = UInt16(portStr),
        port >= 1024
      else {
        throw OhMyMacEngineError.invalidArgument("Invalid loopback port in Google redirect URI")
      }
      return rawURI
    }
    let expected = "ohmymac://oauth/callback/\(provider.slug)"
    guard rawURI == expected else {
      throw OhMyMacEngineError.invalidArgument("Redirect URI must match \(expected)")
    }
    return rawURI
  }

  /// 默认校验 PKCE code_verifier 满足 RFC 7636 的 43..128 位安全 ASCII 字符集约束。
  public func validateRemoteCloudPKCEVerifier(_ verifier: String) throws -> Bool {
    guard verifier.count >= 43, verifier.count <= 128 else {
      throw OhMyMacEngineError.invalidArgument("PKCE verifier length must be 43..128")
    }
    let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "-._~"))
    guard verifier.unicodeScalars.allSatisfy({ $0.isASCII && allowed.contains($0) }) else {
      throw OhMyMacEngineError.invalidArgument("PKCE verifier contains disallowed characters")
    }
    return true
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
