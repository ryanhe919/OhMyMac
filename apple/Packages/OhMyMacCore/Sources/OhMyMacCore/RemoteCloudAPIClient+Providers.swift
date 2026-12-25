// 实现三大第三方云盘的配额拉取、分页查询、OneDrive 用户档案补全与可逆移入回收站 REST 适配。

import Foundation

/// 描述有界分页拉取的远端文件列表与是否命中分页或条数截断上限的结果。
struct RemoteCloudPageFetchOutcome {
  let files: [RemoteCloudFile]
  let hitPaginationCap: Bool
}

/// 解析 Microsoft Graph `/v1.0/me` 兜底返回的用户邮箱与显示名称字段。
private struct OneDriveProfileFallbackDTO: Decodable {
  let mail: String?
  let userPrincipalName: String?
  let displayName: String?
}

extension RemoteCloudAPIClient {
  /// 拉取指定提供方官方配额接口并交由 Rust 解析器校验与构造标准配额模型。
  func fetchQuota(
    provider: RemoteCloudProvider,
    accessToken: String
  ) async throws -> RemoteCloudQuota {
    switch provider {
    case .googleDrive:
      let url =
        "https://www.googleapis.com/drive/v3/about?fields=user(emailAddress,displayName),storageQuota(usage,usageInDrive,limit,usageInDriveTrash)"
      let raw = try await sendAuthorizedJSON(
        provider: provider, method: "GET", rawURL: url, accessToken: accessToken, body: nil
      )
      return try parseQuotaViaEngine(provider: provider, rawJSON: raw, token: accessToken)

    case .oneDrive:
      let url = "https://graph.microsoft.com/v1.0/me/drive?$select=owner,quota"
      let raw = try await sendAuthorizedJSON(
        provider: provider, method: "GET", rawURL: url, accessToken: accessToken, body: nil
      )
      let parsed = try parseQuotaViaEngine(provider: provider, rawJSON: raw, token: accessToken)
      return await enrichOneDriveAccountIfMissing(quota: parsed, accessToken: accessToken)

    case .dropbox:
      let usageRaw = try await sendAuthorizedJSON(
        provider: provider,
        method: "POST",
        rawURL: "https://api.dropboxapi.com/2/users/get_space_usage",
        accessToken: accessToken,
        body: nil
      )
      let accountRaw = try? await sendAuthorizedJSON(
        provider: provider,
        method: "POST",
        rawURL: "https://api.dropboxapi.com/2/users/get_current_account",
        accessToken: accessToken,
        body: nil
      )
      let combined = try combineDropboxQuotaEnvelope(usageRaw: usageRaw, accountRaw: accountRaw)
      return try parseQuotaViaEngine(provider: provider, rawJSON: combined, token: accessToken)
    }
  }

  /// 在有界页数与文件条数上限内分页拉取并解析云端文件清单，准确传播分页截断标记。
  func fetchAllPages(
    provider: RemoteCloudProvider,
    accessToken: String,
    nowEpochSecs: Int64,
    maxItems: Int
  ) async throws -> RemoteCloudPageFetchOutcome {
    var collected: [RemoteCloudFile] = []
    var cursor: String?
    var hitPaginationCap = false

    for pageIndex in 0..<Self.maxPaginationPages {
      let rawPage = try await fetchSinglePageRawJSON(
        provider: provider,
        cursor: cursor,
        accessToken: accessToken
      )
      let parsed: RemoteCloudPageParseResult
      do {
        parsed = try engine.parseRemoteCloudFilesPageJSON(
          provider: provider,
          rawJSON: rawPage,
          nowEpochSecs: nowEpochSecs
        )
      } catch {
        throw RemoteCloudError.invalidResponse(
          CloudTokenRedactor.redactedError(error, extraSecrets: [accessToken])
        )
      }
      collected.append(contentsOf: parsed.files)
      if !parsed.hasMore {
        break
      }
      if collected.count >= maxItems || pageIndex == Self.maxPaginationPages - 1 {
        hitPaginationCap = true
        break
      }
      guard let nextCursor = parsed.nextCursor, !nextCursor.isEmpty else {
        hitPaginationCap = true
        break
      }
      cursor = nextCursor
    }
    return RemoteCloudPageFetchOutcome(files: collected, hitPaginationCap: hitPaginationCap)
  }

  /// 根据提供方与当前分页游标请求单页原始 JSON 文件列表。
  func fetchSinglePageRawJSON(
    provider: RemoteCloudProvider,
    cursor: String?,
    accessToken: String
  ) async throws -> String {
    switch provider {
    case .googleDrive:
      var components = URLComponents(string: "https://www.googleapis.com/drive/v3/files")
      var items = [
        URLQueryItem(name: "pageSize", value: Self.googlePageSize),
        URLQueryItem(name: "q", value: "'me' in owners"),
        URLQueryItem(name: "fields", value: Self.googleFieldsQuery),
      ]
      if let cursor, !cursor.isEmpty {
        items.append(URLQueryItem(name: "pageToken", value: cursor))
      }
      components?.queryItems = items
      let url = components?.url?.absoluteString ?? "https://www.googleapis.com/drive/v3/files"
      return try await sendAuthorizedJSON(
        provider: provider, method: "GET", rawURL: url, accessToken: accessToken, body: nil
      )

    case .oneDrive:
      let url: String
      if let cursor, !cursor.isEmpty {
        url = cursor
      } else {
        url =
          "https://graph.microsoft.com/v1.0/me/drive/root/delta?$top=\(Self.oneDrivePageSize)&$select=\(Self.oneDriveSelectQuery)"
      }
      return try await sendAuthorizedJSON(
        provider: provider, method: "GET", rawURL: url, accessToken: accessToken, body: nil
      )

    case .dropbox:
      if let cursor, !cursor.isEmpty {
        let body = try JSONSerialization.data(withJSONObject: ["cursor": cursor])
        return try await sendAuthorizedJSON(
          provider: provider,
          method: "POST",
          rawURL: "https://api.dropboxapi.com/2/files/list_folder/continue",
          accessToken: accessToken,
          body: body
        )
      }
      let initialBody = try JSONSerialization.data(
        withJSONObject: [
          "path": "",
          "recursive": true,
          "include_deleted": true,
          "limit": Self.dropboxPageLimit,
        ] as [String: Any]
      )
      return try await sendAuthorizedJSON(
        provider: provider,
        method: "POST",
        rawURL: "https://api.dropboxapi.com/2/files/list_folder",
        accessToken: accessToken,
        body: initialBody
      )
    }
  }

  /// 发送严格受限为可逆移入云端回收站的官方 API 请求（严禁永久删除）。
  func sendReversibleTrashRequest(
    provider: RemoteCloudProvider,
    remoteID: String,
    accessToken: String
  ) async throws {
    switch provider {
    case .googleDrive:
      let encoded = percentEncodePathSegment(remoteID)
      let url = "https://www.googleapis.com/drive/v3/files/\(encoded)"
      let body = Data(#"{"trashed":true}"#.utf8)
      _ = try await sendAuthorizedJSON(
        provider: provider, method: "PATCH", rawURL: url, accessToken: accessToken, body: body
      )

    case .oneDrive:
      let encoded = percentEncodePathSegment(remoteID)
      let url = "https://graph.microsoft.com/v1.0/me/drive/items/\(encoded)"
      _ = try await sendAuthorizedJSON(
        provider: provider, method: "DELETE", rawURL: url, accessToken: accessToken, body: nil
      )

    case .dropbox:
      let body = try JSONSerialization.data(withJSONObject: ["path": remoteID])
      _ = try await sendAuthorizedJSON(
        provider: provider,
        method: "POST",
        rawURL: "https://api.dropboxapi.com/2/files/delete_v2",
        accessToken: accessToken,
        body: body
      )
    }
  }

  /// 强制经过 Rust SSRF 白名单校验后发送携带 Bearer 认证头的安全 HTTPS JSON 请求。
  func sendAuthorizedJSON(
    provider: RemoteCloudProvider,
    method: String,
    rawURL: String,
    accessToken: String,
    body: Data?
  ) async throws -> String {
    let validatedURL: String
    do {
      validatedURL = try engine.validateRemoteCloudURL(provider: provider, rawURL: rawURL)
    } catch {
      throw RemoteCloudError.invalidEndpointURL(
        CloudTokenRedactor.redactedError(error, extraSecrets: [accessToken])
      )
    }
    guard let url = URL(string: validatedURL) else {
      throw RemoteCloudError.invalidEndpointURL("Invalid validated endpoint URL")
    }
    var request = URLRequest(url: url)
    request.httpMethod = method
    request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
    request.setValue("application/json", forHTTPHeaderField: "Accept")
    if let body {
      request.setValue("application/json", forHTTPHeaderField: "Content-Type")
      request.httpBody = body
    }

    let (data, http) = try await transport.send(request)
    let rawText = String(data: data, encoding: .utf8) ?? ""
    guard (200..<300).contains(http.statusCode) else {
      throw RemoteCloudError.httpFailure(
        http.statusCode,
        CloudTokenRedactor.redact(rawText, extraSecrets: [accessToken])
      )
    }
    return rawText
  }

  /// 调用 Rust 核心校验远端文件标识并在非法时抛出脱敏错误。
  func validateRemoteFileID(
    provider: RemoteCloudProvider,
    remoteID: String
  ) throws -> String {
    do {
      return try engine.validateRemoteCloudFileID(provider: provider, remoteID: remoteID)
    } catch {
      throw RemoteCloudError.invalidRemoteFileID(CloudTokenRedactor.redactedError(error))
    }
  }

  /// 调用 Rust 核心解析配额 JSON 并在失败时剥离任何敏感令牌。
  func parseQuotaViaEngine(
    provider: RemoteCloudProvider,
    rawJSON: String,
    token: String
  ) throws -> RemoteCloudQuota {
    do {
      return try engine.parseRemoteCloudQuotaJSON(provider: provider, rawJSON: rawJSON)
    } catch {
      throw RemoteCloudError.invalidResponse(
        CloudTokenRedactor.redactedError(error, extraSecrets: [token])
      )
    }
  }

  /// 当 OneDrive `/v1.0/me/drive` 个人版省略邮箱时，安全回退请求 `/v1.0/me` 补全账号信息。
  private func enrichOneDriveAccountIfMissing(
    quota: RemoteCloudQuota,
    accessToken: String
  ) async -> RemoteCloudQuota {
    guard quota.accountEmail.isEmpty else { return quota }
    let profileURL =
      "https://graph.microsoft.com/v1.0/me?$select=mail,userPrincipalName,displayName"
    guard
      let raw = try? await sendAuthorizedJSON(
        provider: .oneDrive,
        method: "GET",
        rawURL: profileURL,
        accessToken: accessToken,
        body: nil
      ),
      let profile = try? JSONDecoder().decode(
        OneDriveProfileFallbackDTO.self,
        from: Data(raw.utf8)
      )
    else {
      return quota
    }
    let resolvedEmail =
      (profile.mail?.isEmpty == false ? profile.mail : nil)
      ?? (profile.userPrincipalName?.isEmpty == false ? profile.userPrincipalName : nil)
      ?? quota.accountEmail
    let resolvedName =
      quota.accountDisplayName.isEmpty
      ? (profile.displayName ?? "")
      : quota.accountDisplayName
    return RemoteCloudQuota(
      provider: quota.provider,
      accountEmail: resolvedEmail,
      accountDisplayName: resolvedName,
      usedBytes: quota.usedBytes,
      totalBytes: quota.totalBytes,
      trashBytes: quota.trashBytes
    )
  }

  /// 使用结构化 JSONSerialization 安全组装 Dropbox 配额与账号组合 JSON 封装体（禁止原始字符串拼接）。
  private func combineDropboxQuotaEnvelope(
    usageRaw: String,
    accountRaw: String?
  ) throws -> String {
    let usageObj: Any
    do {
      usageObj = try JSONSerialization.jsonObject(with: Data(usageRaw.utf8))
    } catch {
      throw RemoteCloudError.invalidResponse("Invalid Dropbox space_usage JSON payload")
    }
    var envelope: [String: Any] = ["space_usage": usageObj]
    if let accountRaw, !accountRaw.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
      let accountObj = try? JSONSerialization.jsonObject(with: Data(accountRaw.utf8))
    {
      envelope["account"] = accountObj
    }
    let encoded = try JSONSerialization.data(withJSONObject: envelope)
    guard let text = String(data: encoded, encoding: .utf8) else {
      throw RemoteCloudError.invalidResponse("Failed to serialize Dropbox quota envelope")
    }
    return text
  }

  /// 对 REST 路径单段参数执行严格百分号编码，防止路径分隔符逃逸。
  private func percentEncodePathSegment(_ value: String) -> String {
    var allowed = CharacterSet.alphanumerics
    allowed.insert(charactersIn: "-._~")
    return value.addingPercentEncoding(withAllowedCharacters: allowed) ?? value
  }
}
