// 驱动零正文 IMAPS 993 头部拉取、身份认证（LOGIN / XOAUTH2）与可逆移动（归档/废纸篓）的高层协议客户端。

import Foundation

/// 驱动零正文 IMAPS 头部扫描、身份验证与可逆移动（归档/废纸篓）的高层协议客户端。
public final class MailIMAPClient: Sendable {
  public static let defaultTimeoutSeconds: TimeInterval = 30  // 单次 IMAPS 会话默认超时秒数
  private static let fetchBatchSize = 200  // 单条 UID FETCH 头部批处理消息数上限
  private static let maxLiteralsPerFetch = 256  // 单条 FETCH 响应允许的最大字面量段数上限

  private let engine: any OhMyMacEngineProtocol
  private let transport: any MailIMAPWireTransporting

  /// 初始化高层 IMAPS 协议客户端，默认使用带 DNS SSRF 校验与 IP 钉扎的纯 TLS 传输层。
  public init(
    engine: any OhMyMacEngineProtocol,
    transport: (any MailIMAPWireTransporting)? = nil
  ) {
    self.engine = engine
    self.transport = transport ?? NetworkFrameworkIMAPSClient(engine: engine)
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

  /// 使用固定总上限顺序扫描文件夹列表并以零正文 `BODY.PEEK` 方式拉取邮件头。
  public func fetchHeaderEnvelopes(
    config: MailServerConfig,
    credential: MailCredentialRecord,
    mailboxes: [String],
    maxMessages: Int
  ) async throws -> [MailHeaderEnvelope] {
    let budgets = mailboxes.map { (mailbox: $0, limit: maxMessages) }
    return try await fetchHeaderEnvelopes(
      config: config,
      credential: credential,
      mailboxBudgets: budgets,
      totalLimit: maxMessages
    )
  }

  /// 按每文件夹独立配额（余量自动顺延）执行 `UID SEARCH UNDELETED` 与零正文头部拉取。
  public func fetchHeaderEnvelopes(
    config: MailServerConfig,
    credential: MailCredentialRecord,
    mailboxBudgets: [(mailbox: String, limit: Int)],
    totalLimit: Int
  ) async throws -> [MailHeaderEnvelope] {
    let validated = try engine.validateMailServerConfig(config)
    let session = try await openAuthenticatedSession(config: validated, credential: credential)
    var rawBlocks: [[String: Any]] = []
    var tagCounter = 10
    do {
      for (mailbox, mailboxLimit) in mailboxBudgets where rawBlocks.count < totalLimit {
        let allowed = min(mailboxLimit, max(0, totalLimit - rawBlocks.count))
        if allowed <= 0 { continue }
        let safeMailbox = try engine.validateIMAPMailboxName(mailbox)
        let quotedMailbox = try quoteIMAP(safeMailbox)
        tagCounter += 1
        let examTag = "E\(tagCounter)"
        let examResp = try await runTaggedCommand(
          session: session,
          tag: examTag,
          command: "\(examTag) EXAMINE \(quotedMailbox)",
          secrets: credential.sensitiveValues
        )
        guard examResp.isOK else { continue }
        tagCounter += 1
        let searchTag = "S\(tagCounter)"
        let searchResp = try await runTaggedCommand(
          session: session,
          tag: searchTag,
          command: "\(searchTag) UID SEARCH UNDELETED",
          secrets: credential.sensitiveValues
        )
        let uids = extractSearchUIDs(from: searchResp.lines)
        let slice = Array(uids.suffix(allowed))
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
    guard safeSource.caseInsensitiveCompare(safeDest) != .orderedSame else {
      throw MailCleanupError.imapProtocolError(
        "Source and destination mailboxes are identical ('\(safeDest)')."
      )
    }
    let uidSet = try engine.validateIMAPUIDs(uids)
    let quotedSource = try quoteIMAP(safeSource)
    let quotedDest = try quoteIMAP(safeDest)
    let session = try await openAuthenticatedSession(config: validated, credential: credential)
    do {
      let caps = try await runTaggedCommand(
        session: session,
        tag: "C1",
        command: "C1 CAPABILITY",
        secrets: credential.sensitiveValues
      )
      let supportsMove = Self.hasExactCapability("MOVE", in: caps.lines)
      let selectResp = try await runTaggedCommand(
        session: session,
        tag: "C2",
        command: "C2 SELECT \(quotedSource)",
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
        try await executeNonMoveFallback(
          session: session,
          uidSet: uidSet,
          quotedDest: quotedDest,
          secrets: credential.sensitiveValues
        )
      }
      await logoutQuietly(session)
    } catch {
      await logoutQuietly(session)
      throw sanitizeError(error, secrets: credential.sensitiveValues)
    }
  }

  /// 在服务器缺失 `MOVE` 能力时依次执行 `UID COPY` 与 `UID STORE +FLAGS.SILENT (\Deleted)` 并双检终态。
  private func executeNonMoveFallback(
    session: any MailIMAPWireSession,
    uidSet: String,
    quotedDest: String,
    secrets: [String]
  ) async throws {
    let copyResp = try await runTaggedCommand(
      session: session,
      tag: "C3",
      command: "C3 UID COPY \(uidSet) \(quotedDest)",
      secrets: secrets
    )
    guard copyResp.isOK else {
      throw MailCleanupError.imapProtocolError("UID COPY rejected by mail server")
    }
    let storeResp = try await runTaggedCommand(
      session: session,
      tag: "C4",
      command: "C4 UID STORE \(uidSet) +FLAGS.SILENT (\\Deleted)",
      secrets: secrets
    )
    guard storeResp.isOK else {
      throw MailCleanupError.imapProtocolError(
        "UID STORE \\Deleted rejected by mail server after UID COPY"
      )
    }
  }

  /// 打开 TLS 会话、读取服务器欢迎行并按配置执行防注入 `LOGIN` 或 `AUTHENTICATE XOAUTH2` 认证。
  private func openAuthenticatedSession(
    config: MailServerConfig,
    credential: MailCredentialRecord
  ) async throws -> any MailIMAPWireSession {
    let authCommand: String
    let extraSecrets: [String]
    switch credential.authKind {
    case .imapPassword:
      guard let password = credential.appPassword, !password.isEmpty else {
        throw MailCleanupError.missingCredential("Missing IMAP App Password in Keychain.")
      }
      let quotedEmail = try quoteIMAP(config.email)
      let quotedPassword = try quoteIMAP(password)
      authCommand = "A001 LOGIN \(quotedEmail) \(quotedPassword)"
      extraSecrets = credential.sensitiveValues
    case .gmailXOAuth2Byo:
      guard let token = credential.oauthAccessToken, !token.isEmpty else {
        throw MailCleanupError.missingCredential("Missing Gmail BYO OAuth access token.")
      }
      guard Self.isValidSASLField(config.email), Self.isValidSASLField(token) else {
        throw MailCleanupError.imapAuthFailed(
          "OAuth credential contains forbidden control or SOH characters."
        )
      }
      let saslRaw = "user=\(config.email)\u{01}auth=Bearer \(token)\u{01}\u{01}"
      let b64 = Data(saslRaw.utf8).base64EncodedString()
      authCommand = "A001 AUTHENTICATE XOAUTH2 \(b64)"
      extraSecrets = credential.sensitiveValues + [b64]
    }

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
      let authResp = try await runTaggedCommand(
        session: session,
        tag: "A001",
        command: authCommand,
        secrets: extraSecrets
      )
      guard authResp.isOK else {
        throw MailCleanupError.imapAuthFailed(
          engine.redactMailSecrets(authResp.statusLine, extraSecrets: extraSecrets)
        )
      }
      return session
    } catch {
      await session.close()
      throw sanitizeError(error, secrets: extraSecrets)
    }
  }

  /// 分批执行零正文 `BODY.PEEK[HEADER.FIELDS ...]` 拉取并解析服务器多字面量响应块。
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

  /// 循环消费每条 `UID FETCH` 响应中的全部 `{len}` 字面量（带总行数与总字面量字节上限保护）。
  private func readFetchResponses(
    session: any MailIMAPWireSession,
    tag: String,
    mailbox: String,
    secrets: [String]
  ) async throws -> [[String: Any]] {
    let maxBatchLines = 10_000
    let maxBatchLiteralBytes = 16 * 1024 * 1024
    var results: [[String: Any]] = []
    var lineCount = 0
    var totalBatchLiteralBytes = 0
    while true {
      let line = try await session.readLine()
      lineCount += 1
      guard lineCount <= maxBatchLines else {
        throw MailCleanupError.imapProtocolError(
          "IMAP FETCH response exceeded maximum untagged line limit."
        )
      }
      if line.hasPrefix("\(tag) ") {
        if !line.hasPrefix("\(tag) OK") {
          throw MailCleanupError.imapProtocolError(
            engine.redactMailSecrets(line, extraSecrets: secrets)
          )
        }
        return results
      }
      guard line.hasPrefix("* "), line.uppercased().contains(" FETCH ") else { continue }
      let (fullMetaLine, rawHeaders, consumedBytes) = try await consumeFetchResponseLiterals(
        initialLine: line,
        session: session,
        remainingBatchBudget: maxBatchLiteralBytes - totalBatchLiteralBytes
      )
      totalBatchLiteralBytes += consumedBytes
      if let dto = IMAPFetchResponseParser.buildFetchJSONItem(
        metaLine: fullMetaLine,
        rawHeaders: rawHeaders,
        mailbox: mailbox
      ) {
        results.append(dto)
      }
    }
  }

  /// 顺序消费单条 FETCH 响应中的所有 `{len}\r\n<len bytes>` 字面量并施加单封 2 MiB 与批总上限。
  private func consumeFetchResponseLiterals(
    initialLine: String,
    session: any MailIMAPWireSession,
    remainingBatchBudget: Int
  ) async throws -> (metaLine: String, rawHeaders: String, consumedBytes: Int) {
    let maxSingleMessageLiteralBytes = 2 * 1024 * 1024
    var currentLine = initialLine
    var fullMetaLine = ""
    var rawHeaders = ""
    var literalCount = 0
    var messageLiteralBytes = 0
    while let split = IMAPFetchResponseParser.splitTrailingLiteral(in: currentLine) {
      guard literalCount < Self.maxLiteralsPerFetch else {
        throw MailCleanupError.imapProtocolError(
          "IMAP FETCH response exceeded maximum literal segment limit."
        )
      }
      guard split.byteCount >= 0,
        messageLiteralBytes + split.byteCount <= maxSingleMessageLiteralBytes,
        messageLiteralBytes + split.byteCount <= remainingBatchBudget
      else {
        throw MailCleanupError.imapProtocolError(
          "IMAP FETCH literal payload exceeded aggregate byte limit."
        )
      }
      literalCount += 1
      messageLiteralBytes += split.byteCount
      let literalBytes = try await session.readExact(bytes: split.byteCount)
      let decoded = String(decoding: literalBytes, as: UTF8.self)
      if IMAPFetchResponseParser.isHeaderFieldsLiteralPrefix(split.prefix) {
        fullMetaLine += split.prefix + "\"\""
        rawHeaders = decoded
      } else {
        fullMetaLine += split.prefix + "{\(decoded.utf8.count)}\r\n" + decoded
      }
      currentLine = try await session.readLine()
    }
    fullMetaLine += currentLine
    return (fullMetaLine, rawHeaders, messageLiteralBytes)
  }

  /// 发送单条带标签命令并收集有界非标记响应行（限制最大行数与 `+` 续行次数防死循环）。
  private func runTaggedCommand(
    session: any MailIMAPWireSession,
    tag: String,
    command: String,
    secrets: [String]
  ) async throws -> IMAPTaggedResponse {
    let maxUntaggedLines = 10_000
    let allowContinuations = command.uppercased().contains("AUTHENTICATE ")
    let maxContinuations = allowContinuations ? 4 : 0
    try await session.sendLine(command)
    var untagged: [String] = []
    var continuationCount = 0
    while true {
      let line = try await session.readLine()
      if line.hasPrefix("\(tag) ") {
        return IMAPTaggedResponse(
          isOK: line.hasPrefix("\(tag) OK"),
          statusLine: engine.redactMailSecrets(line, extraSecrets: secrets),
          lines: untagged
        )
      }
      if line == "+" || line.hasPrefix("+ ") {
        continuationCount += 1
        guard continuationCount <= maxContinuations else {
          throw MailCleanupError.imapProtocolError(
            "IMAP server sent unexpected or excessive continuation prompts."
          )
        }
        try await session.sendLine("")
        continue
      }
      guard untagged.count < maxUntaggedLines else {
        throw MailCleanupError.imapProtocolError(
          "IMAP tagged command exceeded maximum untagged line limit."
        )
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

  /// 以精确空白分隔词元在 `* CAPABILITY ...` 行中匹配指定 IMAP 能力关键字。
  private static func hasExactCapability(_ capability: String, in lines: [String]) -> Bool {
    let expected = capability.uppercased()
    return lines.contains { line in
      let tokens = line.uppercased().split(whereSeparator: { $0 == " " || $0 == "\t" })
      return tokens.count >= 2 && tokens[0] == "*" && tokens[1] == "CAPABILITY"
        && tokens.dropFirst(2).contains(Substring(expected))
    }
  }

  /// 校验 XOAUTH2 SASL 字段非空且不含 SOH (`0x01`)、空白、控制字符或非 ASCII 字节。
  private static func isValidSASLField(_ value: String) -> Bool {
    !value.isEmpty && value.utf8.allSatisfy { $0 > 0x20 && $0 < 0x7F }
  }

  /// 经由 Rust 核心构造严格防 CRLF/控制字符注入的 RFC 3501 引号字符串。
  private func quoteIMAP(_ value: String) throws -> String {
    do {
      return try engine.buildIMAPQuotedString(value)
    } catch {
      throw MailCleanupError.imapProtocolError(
        "IMAP argument contains forbidden CRLF, control, or non-ASCII characters."
      )
    }
  }

  /// 对抛出的任意错误（含 `MailCleanupError` 关联消息）强制脱敏全部邮箱密码与 OAuth 令牌后再返回。
  private func sanitizeError(_ error: any Error, secrets: [String]) -> any Error {
    if let mailErr = error as? MailCleanupError {
      return redactMailCleanupError(mailErr, secrets: secrets)
    }
    let clean = engine.redactMailSecrets(error.localizedDescription, extraSecrets: secrets)
    return MailCleanupError.imapConnectionFailed(clean)
  }

  /// 逐项脱敏 `MailCleanupError` 携带的关联文本，杜绝任何凭据通过已包装错误回显。
  private func redactMailCleanupError(
    _ error: MailCleanupError,
    secrets: [String]
  ) -> MailCleanupError {
    let scrub: (String) -> String = { text in
      self.engine.redactMailSecrets(text, extraSecrets: secrets)
    }
    switch error {
    case .invalidConfig(let msg):
      return .invalidConfig(scrub(msg))
    case .missingCredential(let msg):
      return .missingCredential(scrub(msg))
    case .imapConnectionFailed(let msg):
      return .imapConnectionFailed(scrub(msg))
    case .imapAuthFailed(let msg):
      return .imapAuthFailed(scrub(msg))
    case .imapProtocolError(let msg):
      return .imapProtocolError(scrub(msg))
    case .unsubscribeSSRFBlocked(let msg):
      return .unsubscribeSSRFBlocked(scrub(msg))
    case .redirectBlocked(let msg):
      return .redirectBlocked(scrub(msg))
    case .accountNotFound(let id):
      return .accountNotFound(scrub(id))
    case .keychainFailure, .unsubscribeNotOneClick, .unsubscribeHTTPFailed, .responseTooLarge:
      return error
    }
  }
}

/// 封装单条带标签 IMAP 命令的终态结果与未标记响应行。
private struct IMAPTaggedResponse {
  let isOK: Bool
  let statusLine: String
  let lines: [String]
}
