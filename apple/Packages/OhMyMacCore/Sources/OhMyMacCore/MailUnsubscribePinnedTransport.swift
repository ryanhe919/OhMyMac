// 实现基于 Network.framework 的 IP 钉扎 TLS 1.2+ RFC 8058 一键退订 HTTPS POST 传输，根除 DNS 重绑定。

import Foundation
import Network
import Security

/// 通过将 TCP 连接直接钉扎至已校验公网 IP 并设置 TLS SNI 执行零重定向 RFC 8058 HTTPS POST 请求。
enum PinnedIPHTTPSPostTransport {
  private static let maxHeaderBytes = 65_536  // 单个退订 HTTP 响应头允许的最大字节数（64 KiB）
  private static let readChunkSize = 32_768  // 单次 NWConnection 分片读取上限
  private static let headerDelimiter = Data([0x0D, 0x0A, 0x0D, 0x0A])  // HTTP/1.1 头部结束分隔符

  /// 封装 IP 钉扎 RFC 8058 一键退订请求所需的目标 URL、主机名、已校验 IP 与限制参数。
  struct Request: Sendable {
    let url: URL
    let host: String
    let resolvedIPs: [String]
    let body: Data
    let userAgent: String
    let timeoutSeconds: TimeInterval
    let maxResponseBytes: Int
  }

  /// 封装解析后的最小 HTTP/1.1 响应状态码与重定向目标头。
  struct ParsedHTTPResponse: Equatable, Sendable {
    let statusCode: Int
    let locationHeader: String?
  }

  /// 向已通过 SSRF 校验的公网 IP 列表发起 TLS 1.2+ IP 钉扎 HTTPS POST 请求并返回状态码。
  static func sendOneClickPost(
    _ request: Request,
    parametersFactory: (@Sendable (String) -> NWParameters)? = nil
  ) async throws -> Int {
    guard !request.resolvedIPs.isEmpty else {
      throw MailCleanupError.unsubscribeSSRFBlocked("No validated public IP addresses available")
    }
    let portValue = UInt16(request.url.port ?? 443)
    guard portValue == 443 || request.url.port != nil,
      let nwPort = NWEndpoint.Port(rawValue: portValue)
    else {
      throw MailCleanupError.unsubscribeSSRFBlocked("Invalid HTTPS port for unsubscribe request")
    }
    let wireRequest = try buildHTTPPostRequest(
      url: request.url,
      host: request.host,
      body: request.body,
      userAgent: request.userAgent
    )
    let deadline = Date().addingTimeInterval(max(request.timeoutSeconds, 1))
    var lastError: any Error = MailCleanupError.imapConnectionFailed("Unsubscribe request failed")
    for ip in request.resolvedIPs {
      do {
        let params =
          parametersFactory?(request.host)
          ?? makeProductionTLSParameters(serverName: request.host)
        let rawResponse = try await exchangeOnce(
          pinnedIP: ip,
          port: nwPort,
          parameters: params,
          requestData: wireRequest,
          deadline: deadline,
          maxTotalBytes: maxHeaderBytes + request.maxResponseBytes
        )
        let parsed = try parseHTTPResponse(
          rawResponse,
          maxResponseBytes: request.maxResponseBytes
        )
        if (300..<400).contains(parsed.statusCode) {
          let detail = parsed.locationHeader ?? "HTTP \(parsed.statusCode)"
          throw MailCleanupError.redirectBlocked(detail)
        }
        return parsed.statusCode
      } catch let err as MailCleanupError {
        switch err {
        case .redirectBlocked, .responseTooLarge, .unsubscribeSSRFBlocked:
          throw err
        default:
          lastError = err
        }
      } catch {
        lastError = error
      }
    }
    throw lastError
  }

  /// 构造无控制字符注入的最小 HTTP/1.1 POST 报文（含显式 Host、Content-Length 与 Connection: close）。
  static func buildHTTPPostRequest(
    url: URL,
    host: String,
    body: Data,
    userAgent: String
  ) throws -> Data {
    let cleanHost = host.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !cleanHost.isEmpty, isSafeHeaderValue(cleanHost), isSafeHeaderValue(userAgent) else {
      throw MailCleanupError.unsubscribeSSRFBlocked("Unsafe characters in unsubscribe host/headers")
    }
    let targetPath = requestTarget(for: url)
    guard isSafeRequestTarget(targetPath) else {
      throw MailCleanupError.unsubscribeSSRFBlocked(
        "Unsafe characters in unsubscribe request target")
    }
    let hostHeader: String =
      if let port = url.port, port != 443 {
        "\(cleanHost):\(port)"
      } else {
        cleanHost
      }
    let headerLines = [
      "POST \(targetPath) HTTP/1.1",
      "Host: \(hostHeader)",
      "Content-Type: application/x-www-form-urlencoded",
      "Content-Length: \(body.count)",
      "User-Agent: \(userAgent)",
      "Accept: */*",
      "Connection: close",
      "",
      "",
    ]
    var wire = Data(headerLines.joined(separator: "\r\n").utf8)
    wire.append(body)
    return wire
  }

  /// 解析 HTTP/1.1 响应状态行、Location 头与响应体字节上限校验结果。
  static func parseHTTPResponse(
    _ data: Data,
    maxResponseBytes: Int
  ) throws -> ParsedHTTPResponse {
    guard let delimiterRange = data.range(of: headerDelimiter) else {
      if data.count > maxHeaderBytes {
        throw MailCleanupError.responseTooLarge(maxResponseBytes)
      }
      throw MailCleanupError.imapConnectionFailed(
        "Incomplete HTTP response from unsubscribe server")
    }
    let headerData = data[..<delimiterRange.lowerBound]
    if headerData.count > maxHeaderBytes {
      throw MailCleanupError.responseTooLarge(maxResponseBytes)
    }
    let bodyCount = data.count - delimiterRange.upperBound
    if bodyCount > maxResponseBytes {
      throw MailCleanupError.responseTooLarge(maxResponseBytes)
    }
    let headerText = String(decoding: headerData, as: UTF8.self)
    let lines = headerText.components(separatedBy: "\r\n")
    guard let statusLine = lines.first else {
      throw MailCleanupError.imapConnectionFailed("Missing HTTP status line")
    }
    let parts = statusLine.split(separator: " ", maxSplits: 2)
    guard parts.count >= 2,
      parts[0].uppercased().hasPrefix("HTTP/1."),
      let statusCode = Int(parts[1]),
      (100..<600).contains(statusCode)
    else {
      throw MailCleanupError.imapConnectionFailed("Malformed HTTP status line")
    }
    var locationHeader: String?
    for line in lines.dropFirst() {
      guard let colonIdx = line.firstIndex(of: ":") else { continue }
      let name = line[..<colonIdx].trimmingCharacters(in: .whitespaces).lowercased()
      if name == "location" {
        locationHeader = line[line.index(after: colonIdx)...].trimmingCharacters(in: .whitespaces)
        break
      }
    }
    return ParsedHTTPResponse(statusCode: statusCode, locationHeader: locationHeader)
  }

  /// 构造生产环境强制 TLS 1.2+ 并显式绑定 SNI 主机名的退订传输参数。
  private static func makeProductionTLSParameters(serverName: String) -> NWParameters {
    let tlsOptions = NWProtocolTLS.Options()
    sec_protocol_options_set_min_tls_protocol_version(
      tlsOptions.securityProtocolOptions,
      .TLSv12
    )
    sec_protocol_options_set_tls_server_name(
      tlsOptions.securityProtocolOptions,
      serverName
    )
    return NWParameters(tls: tlsOptions, tcp: NWProtocolTCP.Options())
  }

  /// 建立单个 IP 钉扎 TLS 1.2+ 连接并完成请求发送与受上限约束的响应读取。
  private static func exchangeOnce(
    pinnedIP: String,
    port: NWEndpoint.Port,
    parameters: NWParameters,
    requestData: Data,
    deadline: Date,
    maxTotalBytes: Int
  ) async throws -> Data {
    let connection = NWConnection(
      host: NWEndpoint.Host(pinnedIP),
      port: port,
      using: parameters
    )
    let queue = DispatchQueue(label: "dev.ohmymac.mail.unsub.\(UUID().uuidString.prefix(8))")
    defer { connection.cancel() }

    try await waitUntilReady(connection: connection, queue: queue, deadline: deadline)
    try await sendAll(requestData, on: connection, queue: queue, deadline: deadline)
    return try await readBoundedResponse(
      from: connection,
      queue: queue,
      deadline: deadline,
      maxTotalBytes: maxTotalBytes
    )
  }

  /// 等待 IP 钉扎 TLS 握手就绪并受截止时间与任务取消约束。
  private static func waitUntilReady(
    connection: NWConnection,
    queue: DispatchQueue,
    deadline: Date
  ) async throws {
    let remaining = deadline.timeIntervalSinceNow
    guard remaining > 0 else {
      throw MailCleanupError.imapConnectionFailed("Unsubscribe TLS handshake timed out")
    }
    let resolution = PendingAsyncResolution<Void>()
    try await withTaskCancellationHandler {
      try await withCheckedThrowingContinuation { cont in
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + remaining)
        timer.setEventHandler {
          connection.cancel()
          resolution.finish(
            with: .failure(
              MailCleanupError.imapConnectionFailed("Unsubscribe TLS handshake timed out")
            )
          )
        }
        resolution.install(cont, timer: timer)
        connection.stateUpdateHandler = { state in
          switch state {
          case .ready:
            resolution.finish(with: .success(()))
          case .failed(let error):
            connection.cancel()
            resolution.finish(
              with: .failure(MailCleanupError.imapConnectionFailed(error.localizedDescription))
            )
          case .cancelled:
            resolution.finish(with: .failure(CancellationError()))
          default:
            break
          }
        }
        connection.start(queue: queue)
      }
    } onCancel: {
      connection.cancel()
      resolution.finish(with: .failure(CancellationError()))
    }
  }

  /// 在截止时间前将完整 HTTP/1.1 POST 报文写入已就绪 TLS 连接。
  private static func sendAll(
    _ data: Data,
    on connection: NWConnection,
    queue: DispatchQueue,
    deadline: Date
  ) async throws {
    let remaining = deadline.timeIntervalSinceNow
    guard remaining > 0 else {
      throw MailCleanupError.imapConnectionFailed("Unsubscribe write timed out")
    }
    let resolution = PendingAsyncResolution<Void>()
    try await withTaskCancellationHandler {
      try await withCheckedThrowingContinuation { cont in
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + remaining)
        timer.setEventHandler {
          connection.cancel()
          resolution.finish(
            with: .failure(MailCleanupError.imapConnectionFailed("Unsubscribe write timed out"))
          )
        }
        resolution.install(cont, timer: timer)
        connection.send(
          content: data,
          completion: .contentProcessed { error in
            if let error {
              resolution.finish(
                with: .failure(MailCleanupError.imapConnectionFailed(error.localizedDescription))
              )
            } else {
              resolution.finish(with: .success(()))
            }
          }
        )
      }
    } onCancel: {
      connection.cancel()
      resolution.finish(with: .failure(CancellationError()))
    }
  }

  /// 分片读取完整 HTTP 响应并在字节总量超限时立即取消连接抛出超限错误。
  private static func readBoundedResponse(
    from connection: NWConnection,
    queue: DispatchQueue,
    deadline: Date,
    maxTotalBytes: Int
  ) async throws -> Data {
    var collected = Data()
    while true {
      let (chunk, isComplete) = try await receiveChunk(
        from: connection,
        queue: queue,
        deadline: deadline
      )
      if let chunk, !chunk.isEmpty {
        if collected.count + chunk.count > maxTotalBytes {
          connection.cancel()
          throw MailCleanupError.responseTooLarge(maxTotalBytes - maxHeaderBytes)
        }
        collected.append(chunk)
      }
      if isComplete {
        return collected
      }
    }
  }

  /// 从 TLS 连接读取单块响应分片并受总体超时与取消信号控制。
  private static func receiveChunk(
    from connection: NWConnection,
    queue: DispatchQueue,
    deadline: Date
  ) async throws -> (Data?, Bool) {
    let remaining = deadline.timeIntervalSinceNow
    guard remaining > 0 else {
      connection.cancel()
      throw MailCleanupError.imapConnectionFailed("Unsubscribe read timed out")
    }
    let resolution = PendingAsyncResolution<(Data?, Bool)>()
    return try await withTaskCancellationHandler {
      try await withCheckedThrowingContinuation { cont in
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + remaining)
        timer.setEventHandler {
          connection.cancel()
          resolution.finish(
            with: .failure(MailCleanupError.imapConnectionFailed("Unsubscribe read timed out"))
          )
        }
        resolution.install(cont, timer: timer)
        connection.receive(minimumIncompleteLength: 1, maximumLength: readChunkSize) {
          data, _, isComplete, error in
          if let error {
            resolution.finish(
              with: .failure(MailCleanupError.imapConnectionFailed(error.localizedDescription))
            )
            return
          }
          resolution.finish(with: .success((data, isComplete)))
        }
      }
    } onCancel: {
      connection.cancel()
      resolution.finish(with: .failure(CancellationError()))
    }
  }

  /// 构造包含百分号编码路径与查询字符串的 HTTP/1.1 请求目标。
  private static func requestTarget(for url: URL) -> String {
    guard let comps = URLComponents(url: url, resolvingAgainstBaseURL: false) else {
      return "/"
    }
    let path = comps.percentEncodedPath.isEmpty ? "/" : comps.percentEncodedPath
    if let query = comps.percentEncodedQuery, !query.isEmpty {
      return "\(path)?\(query)"
    }
    return path
  }

  /// 校验 HTTP 头部值仅含可见 ASCII 字符且无 CR/LF 控制字符。
  private static func isSafeHeaderValue(_ value: String) -> Bool {
    !value.utf8.contains { byte in
      byte < 0x20 || byte >= 0x7F
    }
  }

  /// 校验请求目标以 `/` 开头且不含空白或控制字符。
  private static func isSafeRequestTarget(_ target: String) -> Bool {
    target.hasPrefix("/")
      && !target.utf8.contains { byte in
        byte <= 0x20 || byte >= 0x7F
      }
  }
}
