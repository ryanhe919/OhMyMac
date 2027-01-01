// 提供发布版本查询、安装包流式下载与校验和验证的网络客户端能力。

import CryptoKit
import Foundation

/// 抽象应用更新所需的网络数据请求与文件下载通道。
public protocol AppUpdateTransport: Sendable {
  /// 发送网络请求并返回响应数据与状态信息。
  func data(for request: URLRequest) async throws -> (Data, HTTPURLResponse)

  /// 将远程资源下载到目标本地路径并持续汇报传输进度。
  func download(
    for request: URLRequest,
    to destinationURL: URL,
    onProgress: @escaping @Sendable (Int64, Int64) -> Void
  ) async throws -> HTTPURLResponse
}

/// 基于系统网络会话的更新传输实现。
public final class URLSessionUpdateTransport: AppUpdateTransport, Sendable {
  private static let progressStepBytes: Int64 = 128 * 1024  // 进度回调触发间隔字节数
  private static let resourceTimeoutSeconds: TimeInterval = 60 * 15  // 单次资源下载超时秒数

  private let session: URLSession
  private let redirectDelegate: UpdaterRedirectSecurityDelegate
  private let allowedDomainSuffixes: [String]
  private let maxDataBytes: Int
  private let maxDownloadBytes: Int64

  /// 创建带指定请求超时时间、重定向白名单与响应体上限的网络传输实例。
  public convenience init(
    timeoutInterval: TimeInterval = 30,
    allowedDomainSuffixes: [String] = UpdaterNetworkGuard.githubAllowedDomainSuffixes,
    maxDataBytes: Int = UpdaterNetworkGuard.defaultMetadataMaxBytes,
    maxDownloadBytes: Int64 = UpdaterNetworkGuard.defaultSelfUpdateDMGMaxBytes
  ) {
    let config = URLSessionConfiguration.ephemeral
    config.timeoutIntervalForRequest = timeoutInterval
    config.timeoutIntervalForResource = Self.resourceTimeoutSeconds
    config.waitsForConnectivity = false
    config.urlCache = nil
    config.httpCookieStorage = nil
    config.httpShouldSetCookies = false
    self.init(
      sessionConfiguration: config,
      allowedDomainSuffixes: allowedDomainSuffixes,
      maxDataBytes: maxDataBytes,
      maxDownloadBytes: maxDownloadBytes
    )
  }

  /// 使用自定义会话配置创建更新传输实例以便单元测试注入离线协议桩。
  internal init(
    sessionConfiguration: URLSessionConfiguration,
    allowedDomainSuffixes: [String] = UpdaterNetworkGuard.githubAllowedDomainSuffixes,
    maxDataBytes: Int = UpdaterNetworkGuard.defaultMetadataMaxBytes,
    maxDownloadBytes: Int64 = UpdaterNetworkGuard.defaultSelfUpdateDMGMaxBytes
  ) {
    let redirectDelegate = UpdaterRedirectSecurityDelegate(
      allowHTTP: false,
      allowedDomainSuffixes: allowedDomainSuffixes
    )
    self.redirectDelegate = redirectDelegate
    self.session = URLSession(
      configuration: sessionConfiguration,
      delegate: redirectDelegate,
      delegateQueue: nil
    )
    self.allowedDomainSuffixes = allowedDomainSuffixes
    self.maxDataBytes = maxDataBytes
    self.maxDownloadBytes = maxDownloadBytes
  }

  /// 执行普通数据请求并返回受字节上限保护的响应体与状态码。
  public func data(for request: URLRequest) async throws -> (Data, HTTPURLResponse) {
    do {
      if let url = request.url {
        try UpdaterNetworkGuard.validateURL(
          url,
          allowHTTP: false,
          allowedDomainSuffixes: allowedDomainSuffixes
        )
      }
      return try await UpdaterNetworkGuard.fetchBoundedData(
        session: session,
        request: request,
        maxBytes: maxDataBytes
      )
    } catch let error as AppUpdateError {
      throw error
    } catch {
      throw AppUpdateError.networkFailure(error.localizedDescription)
    }
  }

  /// 通过原生分块流式回调下载远程文件至本地暂存路径并汇报实时进度与体积上限校验。
  public func download(
    for request: URLRequest,
    to destinationURL: URL,
    onProgress: @escaping @Sendable (Int64, Int64) -> Void
  ) async throws -> HTTPURLResponse {
    var partURL: URL?
    var writer: ChunkedPartFileWriter?
    do {
      if let url = request.url {
        try UpdaterNetworkGuard.validateURL(
          url,
          allowHTTP: false,
          allowedDomainSuffixes: allowedDomainSuffixes
        )
      }
      let createdPartURL = try preparePartFile(for: destinationURL)
      partURL = createdPartURL
      let fileWriter = try ChunkedPartFileWriter(
        partURL: createdPartURL,
        progressStepBytes: Self.progressStepBytes,
        onProgress: onProgress
      )
      writer = fileWriter

      let httpResponse = try await UpdaterNetworkGuard.streamBounded(
        session: session,
        request: request,
        maxBytes: maxDownloadBytes,
        redirectDelegate: redirectDelegate,
        onChunk: { chunk, receivedTotal, expectedLength in
          try fileWriter.append(
            chunk: chunk,
            receivedTotal: receivedTotal,
            expectedLength: expectedLength
          )
        }
      )
      let receivedBytes = try fileWriter.close()
      guard (200..<300).contains(httpResponse.statusCode) else {
        try? FileManager.default.removeItem(at: createdPartURL)
        return httpResponse
      }

      let expectedLength = max(httpResponse.expectedContentLength, 0)
      onProgress(receivedBytes, expectedLength > 0 ? expectedLength : receivedBytes)
      try commitDownloadedFile(from: createdPartURL, to: destinationURL)
      return httpResponse
    } catch is CancellationError {
      writer?.closeQuietly()
      if let partURL { try? FileManager.default.removeItem(at: partURL) }
      throw CancellationError()
    } catch let error as AppUpdateError {
      writer?.closeQuietly()
      if let partURL { try? FileManager.default.removeItem(at: partURL) }
      throw error
    } catch {
      writer?.closeQuietly()
      if let partURL { try? FileManager.default.removeItem(at: partURL) }
      throw AppUpdateError.networkFailure(error.localizedDescription)
    }
  }

  /// 准备 0700 私有目标目录并创建用于暂存下载数据的临时文件。
  private func preparePartFile(for destinationURL: URL) throws -> URL {
    let fileManager = FileManager.default
    let parentDir = destinationURL.deletingLastPathComponent()
    try fileManager.createDirectory(
      at: parentDir,
      withIntermediateDirectories: true,
      attributes: [.posixPermissions: 0o700]
    )

    let partURL = destinationURL.appendingPathExtension("part")
    if fileManager.fileExists(atPath: partURL.path) {
      try fileManager.removeItem(at: partURL)
    }
    fileManager.createFile(
      atPath: partURL.path,
      contents: nil,
      attributes: [.posixPermissions: 0o600]
    )
    return partURL
  }

  /// 将完成下载的暂存文件原子移动到最终目标路径。
  private func commitDownloadedFile(from partURL: URL, to destinationURL: URL) throws {
    let fileManager = FileManager.default
    if fileManager.fileExists(atPath: destinationURL.path) {
      try fileManager.removeItem(at: destinationURL)
    }
    try fileManager.moveItem(at: partURL, to: destinationURL)
  }
}

/// 线程安全封装暂存下载文件句柄的分块落盘写入器与节流进度回调。
private final class ChunkedPartFileWriter: @unchecked Sendable {
  private let lock = NSLock()
  private let handle: FileHandle
  private let progressStepBytes: Int64
  private let onProgress: @Sendable (Int64, Int64) -> Void
  private var lastReportedBytes: Int64 = 0
  private var totalWrittenBytes: Int64 = 0
  private var isClosed = false

  /// 打开指定暂存文件路径准备顺序分块写入。
  init(
    partURL: URL,
    progressStepBytes: Int64,
    onProgress: @escaping @Sendable (Int64, Int64) -> Void
  ) throws {
    self.handle = try FileHandle(forWritingTo: partURL)
    self.progressStepBytes = progressStepBytes
    self.onProgress = onProgress
  }

  /// 将网络分块直接写入磁盘并在达到步进阈值时通知进度。
  func append(chunk: Data, receivedTotal: Int64, expectedLength: Int64) throws {
    let shouldReport: Bool = try lock.withLock {
      guard !isClosed else { return false }
      try handle.write(contentsOf: chunk)
      totalWrittenBytes = receivedTotal
      if receivedTotal - lastReportedBytes >= progressStepBytes {
        lastReportedBytes = receivedTotal
        return true
      }
      return false
    }
    if shouldReport {
      onProgress(receivedTotal, expectedLength)
    }
  }

  /// 关闭底层文件句柄并返回累计写入字节总数。
  func close() throws -> Int64 {
    try lock.withLock {
      guard !isClosed else { return totalWrittenBytes }
      isClosed = true
      try handle.close()
      return totalWrittenBytes
    }
  }

  /// 在错误或取消路径上安全关闭文件句柄。
  func closeQuietly() {
    lock.withLock {
      guard !isClosed else { return }
      isClosed = true
      try? handle.close()
    }
  }
}

/// 负责查询发布记录、筛选匹配安装包并校验完整性的客户端。
public final class GitHubReleaseClient: Sendable {
  private static let hashChunkBytes = 256 * 1024  // 校验和计算读取分块大小字节数
  private static let sha256HexLength = 64  // 标准摘要十六进制字符串长度

  public let repository: String
  public let preferredArchitecture: String
  private let transport: any AppUpdateTransport

  /// 创建面向指定仓库与目标架构的发布查询客户端。
  public init(
    repository: String = "ryanhe919/OhMyMac",
    preferredArchitecture: String = "arm64",
    transport: any AppUpdateTransport = URLSessionUpdateTransport()
  ) {
    self.repository = repository
    self.preferredArchitecture = preferredArchitecture
    self.transport = transport
  }

  /// 查询公开仓库中符合发布频道条件的最新语义化版本。
  public func fetchLatestRelease(
    includePrereleases: Bool
  ) async throws -> UpdateReleaseInfo? {
    let url = try makeReleasesListURL()
    var request = URLRequest(url: url)
    request.httpMethod = "GET"
    request.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
    request.setValue("2022-11-28", forHTTPHeaderField: "X-GitHub-Api-Version")
    request.setValue("OhMyMac-Updater", forHTTPHeaderField: "User-Agent")

    let (data, response) = try await transport.data(for: request)
    try validateAPIResponse(response)

    let decoder = JSONDecoder()
    decoder.dateDecodingStrategy = .iso8601

    let rawReleases: [GitHubReleasePayload]
    do {
      rawReleases = try decoder.decode([GitHubReleasePayload].self, from: data)
    } catch {
      throw AppUpdateError.networkFailure(
        L10n.tr("updater.error.parseFailed", error.localizedDescription))
    }

    let candidates = rawReleases.compactMap {
      mapReleasePayload($0, includePrereleases: includePrereleases)
    }
    return candidates.max(by: { $0.version < $1.version })
  }

  /// 下载目标版本的安装包并在提供校验文件时验证摘要一致性。
  public func downloadInstaller(
    for release: UpdateReleaseInfo,
    to directory: URL,
    onProgress: @escaping @Sendable (Int64, Int64) -> Void,
    onStageVerifying: (@Sendable () -> Void)? = nil
  ) async throws -> (localURL: URL, sha256Verified: Bool) {
    guard let dmgAsset = release.dmgAsset else {
      throw AppUpdateError.missingInstallerAsset
    }
    try Self.validateHTTPSAssetURL(dmgAsset.downloadURL)
    let safeAssetName = try Self.validateAssetFilename(dmgAsset.name)

    let destinationURL = directory.appendingPathComponent(safeAssetName)
    let downloadRequest = makeAssetDownloadRequest(asset: dmgAsset)

    let response = try await transport.download(
      for: downloadRequest,
      to: destinationURL,
      onProgress: onProgress
    )
    try validateAPIResponse(response)

    guard let sha256Asset = release.sha256Asset else {
      return (destinationURL, false)
    }
    try Self.validateHTTPSAssetURL(sha256Asset.downloadURL)

    onStageVerifying?()
    let checksumRequest = makeAssetDownloadRequest(asset: sha256Asset)
    let (checksumData, checksumResponse) = try await transport.data(for: checksumRequest)
    try validateAPIResponse(checksumResponse)

    let checksumText = String(decoding: checksumData, as: UTF8.self)
    guard let expectedHash = Self.parseSHA256Checksum(from: checksumText, filename: safeAssetName)
    else {
      try? FileManager.default.removeItem(at: destinationURL)
      throw AppUpdateError.installIntegrityFailed(L10n.tr("updater.error.sha256Required"))
    }

    let actualHash = try Self.computeFileSHA256(at: destinationURL)
    guard actualHash == expectedHash else {
      try? FileManager.default.removeItem(at: destinationURL)
      throw AppUpdateError.checksumMismatch(expected: expectedHash, actual: actualHash)
    }

    return (destinationURL, true)
  }

  /// 校验更新资产下载地址必须为合法安全的 HTTPS 协议。
  private static func validateHTTPSAssetURL(_ url: URL) throws {
    guard url.scheme?.lowercased() == "https", let host = url.host, !host.isEmpty else {
      throw AppUpdateError.networkFailure(
        L10n.tr("updater.error.network", "HTTPS required: \(url.absoluteString)"))
    }
  }

  /// 校验下载资产文件名不包含路径分隔符、穿越片段或空字节。
  private static func validateAssetFilename(_ rawName: String) throws -> String {
    let trimmed = rawName.trimmingCharacters(in: .whitespacesAndNewlines)
    let hasUnsafeChars =
      trimmed.isEmpty || trimmed == "." || trimmed == ".." || trimmed.contains("/")
      || trimmed.contains("\\") || trimmed.contains("..") || trimmed.contains("\0")
    guard !hasUnsafeChars else {
      throw AppUpdateError.fileOperationFailed(
        L10n.tr("updater.error.saveFailed", rawName))
    }
    return trimmed
  }

  /// 计算本地文件的十六进制摘要字符串。
  public static func computeFileSHA256(at fileURL: URL) throws -> String {
    do {
      let handle = try FileHandle(forReadingFrom: fileURL)
      defer { try? handle.close() }
      var hasher = SHA256()
      while let chunk = try handle.read(upToCount: hashChunkBytes), !chunk.isEmpty {
        hasher.update(data: chunk)
      }
      let digest = hasher.finalize()
      return digest.map { String(format: "%02x", $0) }.joined()
    } catch {
      throw AppUpdateError.fileOperationFailed(
        L10n.tr("updater.error.checksumFailed", error.localizedDescription))
    }
  }

  /// 从校验和文本中提取匹配目标文件名的摘要值（多行或具名清单严格要求文件名精确匹配）。
  public static func parseSHA256Checksum(from text: String, filename: String) -> String? {
    let lines =
      text
      .split(whereSeparator: \.isNewline)
      .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
      .filter { !$0.isEmpty }

    if lines.count == 1 {
      let fields = lines[0].split(whereSeparator: \.isWhitespace).map(String.init)
      if fields.count == 1, let single = fields.first?.lowercased(), isValidSHA256Hex(single) {
        return single
      }
    }

    for line in lines {
      let fields = line.split(whereSeparator: \.isWhitespace).map(String.init)
      guard fields.count >= 2,
        let candidate = fields.first?.lowercased(),
        isValidSHA256Hex(candidate)
      else {
        continue
      }
      let listedName = fields[1].trimmingCharacters(in: CharacterSet(charactersIn: "*"))
      if listedName == filename || listedName.hasSuffix("/\(filename)") {
        return candidate
      }
    }
    return nil
  }

  /// 构造校验通过的发布列表查询地址。
  private func makeReleasesListURL() throws -> URL {
    let trimmedRepo = repository.trimmingCharacters(in: .whitespacesAndNewlines)
    let repoParts = trimmedRepo.split(separator: "/")
    guard repoParts.count == 2, !repoParts[0].isEmpty, !repoParts[1].isEmpty else {
      throw AppUpdateError.invalidRepository(repository)
    }
    guard let url = URL(string: "https://api.github.com/repos/\(trimmedRepo)/releases?per_page=20")
    else {
      throw AppUpdateError.invalidRepository(repository)
    }
    return url
  }

  /// 将原始接口发布项筛选并映射为标准化发布信息。
  private func mapReleasePayload(
    _ payload: GitHubReleasePayload,
    includePrereleases: Bool
  ) -> UpdateReleaseInfo? {
    guard !payload.draft else { return nil }
    guard let version = SemanticVersion(payload.tagName) else { return nil }
    let isPrerelease = payload.prerelease || version.isPrerelease
    if isPrerelease && !includePrereleases {
      return nil
    }

    let mappedAssets = payload.assets.map { asset in
      UpdateReleaseAsset(
        id: asset.id,
        name: asset.name,
        downloadURL: asset.browserDownloadURL,
        sizeBytes: asset.size,
        contentType: asset.contentType
      )
    }

    let dmgAsset = selectBestDMGAsset(from: mappedAssets)
    let sha256Asset = selectSHA256Asset(from: mappedAssets, matching: dmgAsset)
    let resolvedTitle: String
    if let name = payload.name, !name.isEmpty {
      resolvedTitle = name
    } else {
      resolvedTitle = payload.tagName
    }

    return UpdateReleaseInfo(
      tagName: payload.tagName,
      version: version,
      title: resolvedTitle,
      releaseNotes: payload.body ?? "",
      publishedAt: payload.publishedAt,
      htmlURL: payload.htmlURL,
      isPrerelease: isPrerelease,
      dmgAsset: dmgAsset,
      sha256Asset: sha256Asset
    )
  }

  /// 校验字符串是否为合法的小写十六进制摘要值。
  private static func isValidSHA256Hex(_ text: String) -> Bool {
    guard text.count == sha256HexLength else { return false }
    return text.unicodeScalars.allSatisfy { scalar in
      (scalar >= "0" && scalar <= "9") || (scalar >= "a" && scalar <= "f")
    }
  }

  /// 按架构偏好从发布资产中选出最合适的磁盘映像安装包。
  private func selectBestDMGAsset(from assets: [UpdateReleaseAsset]) -> UpdateReleaseAsset? {
    let dmgAssets = assets.filter(\.isDMG)
    guard !dmgAssets.isEmpty else { return nil }
    let archLower = preferredArchitecture.lowercased()

    if let exactArch = dmgAssets.first(where: { $0.name.lowercased().contains(archLower) }) {
      return exactArch
    }
    if let universal = dmgAssets.first(where: { $0.name.lowercased().contains("universal") }) {
      return universal
    }
    return dmgAssets.first
  }

  /// 为已选定的安装包查找对应的校验和文件资产。
  private func selectSHA256Asset(
    from assets: [UpdateReleaseAsset],
    matching dmgAsset: UpdateReleaseAsset?
  ) -> UpdateReleaseAsset? {
    let checksumAssets = assets.filter(\.isSHA256Checksum)
    guard !checksumAssets.isEmpty else { return nil }

    if let dmgName = dmgAsset?.name.lowercased(),
      let exact = checksumAssets.first(where: { $0.name.lowercased() == "\(dmgName).sha256" })
    {
      return exact
    }
    return checksumAssets.first
  }

  /// 为指定发布资产构造下载请求。
  private func makeAssetDownloadRequest(asset: UpdateReleaseAsset) -> URLRequest {
    var request = URLRequest(url: asset.downloadURL)
    request.httpMethod = "GET"
    request.setValue("OhMyMac-Updater", forHTTPHeaderField: "User-Agent")
    return request
  }

  /// 校验接口响应状态码并将异常状态转换为更新错误。
  private func validateAPIResponse(_ response: HTTPURLResponse) throws {
    let code = response.statusCode
    if (200..<300).contains(code) {
      return
    }
    if code == 403 {
      let remaining = response.value(forHTTPHeaderField: "X-RateLimit-Remaining")
      if remaining == "0" {
        let resetDate: Date?
        if let resetHeader = response.value(forHTTPHeaderField: "X-RateLimit-Reset"),
          let timestamp = TimeInterval(resetHeader)
        {
          resetDate = Date(timeIntervalSince1970: timestamp)
        } else {
          resetDate = nil
        }
        throw AppUpdateError.rateLimited(resetAt: resetDate)
      }
      throw AppUpdateError.invalidResponse(code)
    }
    if code == 404 {
      throw AppUpdateError.noPublishedReleases
    }
    throw AppUpdateError.invalidResponse(code)
  }
}

/// 映射远端发布列表接口返回的单个版本数据结构。
private struct GitHubReleasePayload: Decodable {
  let tagName: String
  let name: String?
  let body: String?
  let draft: Bool
  let prerelease: Bool
  let publishedAt: Date?
  let htmlURL: URL
  let assets: [GitHubAssetPayload]

  /// 定义发布数据结构字段与远端键名的映射关系。
  enum CodingKeys: String, CodingKey {
    case tagName = "tag_name"
    case name
    case body
    case draft
    case prerelease
    case publishedAt = "published_at"
    case htmlURL = "html_url"
    case assets
  }
}

/// 映射远端发布版本附带的单个文件资产数据结构。
private struct GitHubAssetPayload: Decodable {
  let id: Int
  let name: String
  let browserDownloadURL: URL
  let size: Int64
  let contentType: String

  /// 定义资产数据结构字段与远端键名的映射关系。
  enum CodingKeys: String, CodingKey {
    case id
    case name
    case browserDownloadURL = "browser_download_url"
    case size
    case contentType = "content_type"
  }
}
