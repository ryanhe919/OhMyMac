// 驱动零正文 IMAPS 993 头部拉取、身份认证（LOGIN / XOAUTH2）与可逆移动（归档/废纸篓）的高层协议客户端。

import Foundation

/// 驱动零正文 IMAPS 头部扫描、身份验证与可逆移动（归档/废纸篓）的高层协议客户端。
public final class MailIMAPClient: Sendable {
  public static let defaultTimeoutSeconds: TimeInterval = 30  // 单次 IMAPS 会话默认超时秒数
  private static let fetchBatchSize = 200  // 单条 UID FETCH 头部批处理消息数上限

  private let engine: any OhMyMacEngineProtocol
  private let transport: any MailIMAPWireTransporting

  /// 初始化高层 IMAPS 协议客户端并支持注入可测试 TLS 会话传输层。
  public init(
    engine: any OhMyMacEngineProtocol,
    transport: any MailIMAPWireTransporting = NetworkFrameworkIMAPSClient()
  ) {
    self.engine = engine
    self.transport = transport
  }

  /// 建立纯 TLS IMAPS 连接并校验凭据可成功登录（登录错误绝不回显密码或 XOAUTH2 载荷）。
  public func verifyConnection(
    config: MailServerConfig,
    credential: MailCredentialRecord
  ) async throws {
    let validated = try engine.validateMailServerConfig(config)
    let session = try await openAuthenticatedSession(config: validated, credential: credential)
    await logoutQuietly(session)
  }

  /// 以只读 `EXAMINE` 与 `BODY.PEEK[HEADER.FIELDS ...]` 拉取零正文邮件头并交由 Rust 解析。
  public func fetchHeaderEnvelopes(
    config: MailServerConfig,
    credential: MailCredentialRecord,
    mailboxes: [String],
    maxMessages: Int
  ) async throws -> [MailHeaderEnvelope] {
    let validated = try engine.validateMailServerConfig(config)
    let session = try await openAuthenticatedSession(config: validated, credential: credential)
    var rawBlocks: [[String: Any]] = []
    var tagCounter = 10
    do {
      for mailbox in mailboxes where rawBlocks.count < maxMessages {
        let safeMailbox = try engine.validateIMAPMailboxName(mailbox)
        tagCounter += 1
        let examTag = "E\(tagCounter)"
        let examResp = try await runTaggedCommand(
          session: session,
          tag: examTag,
          command: "\(examTag) EXAMINE \(quoteIMAP(safeMailbox))",
          secrets: credential.sensitiveValues
        )
        guard examResp.isOK else { continue }
        tagCounter += 1
        let searchTag = "S\(tagCounter)"
        let searchResp = try await runTaggedCommand(
          session: session,
          tag: searchTag,
          command: "\(searchTag) UID SEARCH ALL",
          secrets: credential.sensitiveValues
        )
        let uids = extractSearchUIDs(from: searchResp.lines)
        let remaining = max(0, maxMessages - rawBlocks.count)
        let slice = Array(uids.suffix(remaining))
        if slice.isEmpty { continue }
        let fetched = try await fetchMailboxHeaderBatches(
          session: session,
          mailbox: safeMailbox,
          uids: slice,
          tagCounter: &tagCounter,
          secrets: credential.sensitiveValues
        )
        rawBlocks.append(contentsOf: fetched)
      }
      await logoutQuietly(session)
    } catch {
      await logoutQuietly(session)
      throw sanitizeError(error, secrets: credential.sensitiveValues)
    }
    let jsonData = try JSONSerialization.data(withJSONObject: rawBlocks)
    let jsonText = String(decoding: jsonData, as: UTF8.self)
    return try engine.parseMailHeadersJSON(jsonText)
  }

  /// 在指定源文件夹执行可逆 `UID MOVE`（缺失 `MOVE` 能力时安全回退 `UID COPY`+`\Deleted`，绝不执行 `EXPUNGE`）。
  public func moveMessages(
    config: MailServerConfig,
    credential: MailCredentialRecord,
    sourceMailbox: String,
    uids: [UInt32],
    destinationMailbox: String
  ) async throws {
    let validated = try engine.validateMailServerConfig(config)
    let safeSource = try engine.validateIMAPMailboxName(sourceMailbox)
    let safeDest = try engine.validateIMAPMailboxName(destinationMailbox)
    let uidSet = try engine.validateIMAPUIDs(uids)
    let session = try await openAuthenticatedSession(config: validated, credential: credential)
    do {
      let caps = try await runTaggedCommand(
        session: session,
        tag: "C1",
        command: "C1 CAPABILITY",
        secrets: credential.sensitiveValues
      )
      let supportsMove = caps.lines.contains { $0.uppercased().contains(" MOVE") }
      let selectResp = try await runTaggedCommand(
        session: session,
        tag: "C2",
        command: "C2 SELECT \(quoteIMAP(safeSource))",
        secrets: credential.sensitiveValues
      )
      guard selectResp.isOK else {
        throw MailCleanupError.imapProtocolError("Unable to open mailbox '\(safeSource)'")
      }
      if supportsMove {
        let moveCmd = try engine.buildIMAPMoveCommand(
          tag: "C3",
          uidSet: uidSet,
          targetMailbox: safeDest
        )
        let moveResp = try await runTaggedCommand(
          session: session,
          tag: "C3",
          command: moveCmd,
          secrets: credential.sensitiveValues
        )
        guard moveResp.isOK else {
          throw MailCleanupError.imapProtocolError("UID MOVE rejected by mail server")
        }
      } else {
        let copyResp = try await runTaggedCommand(
          session: session,
          tag: "C3",
          command: "C3 UID COPY \(uidSet) \(quoteIMAP(safeDest))",
          secrets: credential.sensitiveValues
        )
        guard copyResp.isOK else {
          throw MailCleanupError.imapProtocolError("UID COPY rejected by mail server")
        }
        _ = try await runTaggedCommand(
          session: session,
          tag: "C4",
          command: "C4 UID STORE \(uidSet) +FLAGS.SILENT (\\Deleted)",
          secrets: credential.sensitiveValues
        )
      }
      await logoutQuietly(session)
    } catch {
      await logoutQuietly(session)
      throw sanitizeError(error, secrets: credential.sensitiveValues)
    }
  }

  /// 打开 TLS 会话、读取服务器欢迎行并按配置执行 `LOGIN` 或 `AUTHENTICATE XOAUTH2` 认证。
  private func openAuthenticatedSession(
    config: MailServerConfig,
    credential: MailCredentialRecord
  ) async throws -> any MailIMAPWireSession {
    let session = try await transport.connectTLS(
      host: config.imapHost,
      port: config.imapPort,
      timeoutSeconds: Self.defaultTimeoutSeconds
    )
    do {
      let greeting = try await session.readLine()
      guard greeting.hasPrefix("* OK") || greeting.hasPrefix("* PREAUTH") else {
        throw MailCleanupError.imapConnectionFailed("Unexpected IMAP server greeting")
      }
      switch credential.authKind {
      case .imapPassword:
        guard let password = credential.appPassword, !password.isEmpty else {
          throw MailCleanupError.missingCredential("Missing IMAP App Password in Keychain.")
        }
        let cmd = "A001 LOGIN \(quoteIMAP(config.email)) \(quoteIMAP(password))"
        let authResp = try await runTaggedCommand(
          session: session,
          tag: "A001",
          command: cmd,
          secrets: credential.sensitiveValues
        )
        guard authResp.isOK else {
          throw MailCleanupError.imapAuthFailed(
            engine.redactMailSecrets(authResp.statusLine, extraSecrets: credential.sensitiveValues)
          )
        }
      case .gmailXOAuth2Byo:
        guard let token = credential.oauthAccessToken, !token.isEmpty else {
          throw MailCleanupError.missingCredential("Missing Gmail BYO OAuth access token.")
        }
        let saslRaw = "user=\(config.email)\u{01}auth=Bearer \(token)\u{01}\u{01}"
        let b64 = Data(saslRaw.utf8).base64EncodedString()
        let cmd = "A001 AUTHENTICATE XOAUTH2 \(b64)"
        let authResp = try await runTaggedCommand(
          session: session,
          tag: "A001",
          command: cmd,
          secrets: credential.sensitiveValues + [b64]
        )
        guard authResp.isOK else {
          throw MailCleanupError.imapAuthFailed(
            engine.redactMailSecrets(
              authResp.statusLine,
              extraSecrets: credential.sensitiveValues + [b64]
            )
          )
        }
      }
      return session
    } catch {
      await session.close()
      throw sanitizeError(error, secrets: credential.sensitiveValues)
    }
  }

  /// 分批执行零正文 `BODY.PEEK[HEADER.FIELDS ...]` 拉取并解析服务器字面量响应块。
  private func fetchMailboxHeaderBatches(
    session: any MailIMAPWireSession,
    mailbox: String,
    uids: [UInt32],
    tagCounter: inout Int,
    secrets: [String]
  ) async throws -> [[String: Any]] {
    var collected: [[String: Any]] = []
    var offset = 0
    while offset < uids.count {
      let end = min(offset + Self.fetchBatchSize, uids.count)
      let batch = Array(uids[offset..<end])
      offset = end
      tagCounter += 1
      let tag = "F\(tagCounter)"
      let uidSet = try engine.validateIMAPUIDs(batch)
      let cmd = try engine.buildIMAPHeaderFetchCommand(tag: tag, uidSet: uidSet)
      try await session.sendLine(cmd)
      let batchItems = try await readFetchResponses(
        session: session,
        tag: tag,
        mailbox: mailbox,
        secrets: secrets
      )
      collected.append(contentsOf: batchItems)
    }
    return collected
  }

  /// 持续读取 `UID FETCH` 的非标记响应与邮件头字面量，直至命中配对标记终态行。
  private func readFetchResponses(
    session: any MailIMAPWireSession,
    tag: String,
    mailbox: String,
    secrets: [String]
  ) async throws -> [[String: Any]] {
    var results: [[String: Any]] = []
    while true {
      let line = try await session.readLine()
      if line.hasPrefix("\(tag) ") {
        if !line.hasPrefix("\(tag) OK") {
          throw MailCleanupError.imapProtocolError(
            engine.redactMailSecrets(line, extraSecrets: secrets)
          )
        }
        return results
      }
      guard line.hasPrefix("* "), line.uppercased().contains(" FETCH ") else { continue }
      var rawHeaders = ""
      var fullMetaLine = line
      if let litCount = trailingLiteralByteCount(in: line) {
        let headerBytes = try await session.readExact(bytes: litCount)
        rawHeaders = String(decoding: headerBytes, as: UTF8.self)
        let trailingLine = try await session.readLine()
        fullMetaLine += " " + trailingLine
      }
      if let dto = buildFetchJSONItem(
        metaLine: fullMetaLine,
        rawHeaders: rawHeaders,
        mailbox: mailbox
      ) {
        results.append(dto)
      }
    }
  }

  /// 发送单条带标签命令并收集非标记响应行直至收到同标签终态行。
  private func runTaggedCommand(
    session: any MailIMAPWireSession,
    tag: String,
    command: String,
    secrets: [String]
  ) async throws -> IMAPTaggedResponse {
    try await session.sendLine(command)
    var untagged: [String] = []
    while true {
      let line = try await session.readLine()
      if line.hasPrefix("\(tag) ") {
        return IMAPTaggedResponse(
          isOK: line.hasPrefix("\(tag) OK"),
          statusLine: engine.redactMailSecrets(line, extraSecrets: secrets),
          lines: untagged
        )
      }
      if line.hasPrefix("+ ") {
        try await session.sendLine("")
        continue
      }
      untagged.append(line)
    }
  }

  /// 发送 `LOGOUT` 并关闭底层连接（吞掉收尾网络错误）。
  private func logoutQuietly(_ session: any MailIMAPWireSession) async {
    try? await session.sendLine("Z999 LOGOUT")
    await session.close()
  }

  /// 从 `* SEARCH 1 2 3` 响应行中提取全部正整数 UID。
  private func extractSearchUIDs(from lines: [String]) -> [UInt32] {
    var uids: [UInt32] = []
    for line in lines where line.uppercased().hasPrefix("* SEARCH") {
      let parts = line.split(separator: " ").dropFirst(2)
      for part in parts {
        if let uid = UInt32(part), uid > 0 {
          uids.append(uid)
        }
      }
    }
    return uids
  }

  /// 解析行尾 `{<n>}` 字面量字节长度声明。
  private func trailingLiteralByteCount(in line: String) -> Int? {
    guard line.hasSuffix("}"), let open = line.lastIndex(of: "{") else { return nil }
    let digits = line[line.index(after: open)..<line.index(before: line.endIndex)]
    return Int(digits)
  }

  /// 从单条 FETCH 响应行提取 UID、FLAGS、RFC822.SIZE 与 BODYSTRUCTURE 组装 Rust 解析输入字典。
  private func buildFetchJSONItem(
    metaLine: String,
    rawHeaders: String,
    mailbox: String
  ) -> [String: Any]? {
    guard let uid = extractUnsignedInt(after: "UID ", in: metaLine), uid > 0 else { return nil }
    let sizeBytes = extractUnsignedInt64(after: "RFC822.SIZE ", in: metaLine) ?? 0
    let flagsRaw = extractBalancedGroup(after: "FLAGS ", in: metaLine)
    let bodyStructure = extractBalancedGroup(after: "BODYSTRUCTURE ", in: metaLine)
    var dto: [String: Any] = [
      "uid": uid,
      "mailbox": mailbox,
      "size_bytes": sizeBytes,
      "raw_headers": rawHeaders,
    ]
    if let flagsRaw {
      dto["flags_raw"] = flagsRaw
    }
    if let bodyStructure {
      dto["bodystructure"] = bodyStructure
    }
    return dto
  }

  /// 提取紧跟指定关键字后的无符号 32 位整数值。
  private func extractUnsignedInt(after marker: String, in line: String) -> UInt32? {
    guard let range = line.range(of: marker, options: .caseInsensitive) else { return nil }
    let digits = line[range.upperBound...].prefix { $0.isASCII && $0.isNumber }
    return UInt32(digits)
  }

  /// 提取紧跟指定关键字后的无符号 64 位整数值。
  private func extractUnsignedInt64(after marker: String, in line: String) -> UInt64? {
    guard let range = line.range(of: marker, options: .caseInsensitive) else { return nil }
    let digits = line[range.upperBound...].prefix { $0.isASCII && $0.isNumber }
    return UInt64(digits)
  }

  /// 提取紧跟指定关键字后的平衡括号表达式（用于 FLAGS 与 BODYSTRUCTURE）。
  private func extractBalancedGroup(after marker: String, in line: String) -> String? {
    guard let range = line.range(of: marker, options: .caseInsensitive) else { return nil }
    let rest = line[range.upperBound...]
    guard rest.first == "(" else { return nil }
    var depth = 0
    var inQuotes = false
    var escaped = false
    var endIdx = rest.startIndex
    for idx in rest.indices {
      let ch = rest[idx]
      if escaped {
        escaped = false
        continue
      }
      if ch == "\\" && inQuotes {
        escaped = true
        continue
      }
      if ch == "\"" {
        inQuotes.toggle()
        continue
      }
      if !inQuotes {
        if ch == "(" { depth += 1 } else if ch == ")" { depth -= 1 }
        if depth == 0 {
          endIdx = rest.index(after: idx)
          return String(rest[rest.startIndex..<endIdx])
        }
      }
    }
    return nil
  }

  /// 将字符串编码为安全 IMAP 引号字面量。
  private func quoteIMAP(_ value: String) -> String {
    let escaped =
      value
      .replacingOccurrences(of: "\\", with: "\\\\")
      .replacingOccurrences(of: "\"", with: "\\\"")
    return "\"\(escaped)\""
  }

  /// 对抛出的任意错误强制脱敏全部邮箱密码与 OAuth 令牌后再返回。
  private func sanitizeError(_ error: any Error, secrets: [String]) -> any Error {
    if let mailErr = error as? MailCleanupError {
      return mailErr
    }
    let clean = engine.redactMailSecrets(error.localizedDescription, extraSecrets: secrets)
    return MailCleanupError.imapConnectionFailed(clean)
  }
}

/// 封装单条带标签 IMAP 命令的终态结果与未标记响应行。
private struct IMAPTaggedResponse {
  let isOK: Bool
  let statusLine: String
  let lines: [String]
}
