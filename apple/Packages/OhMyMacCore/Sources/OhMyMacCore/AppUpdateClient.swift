import CryptoKit
import Foundation

/// Network transport abstraction enabling deterministic offline testing of the updater.
public protocol AppUpdateTransport: Sendable {
  func data(for request: URLRequest) async throws -> (Data, HTTPURLResponse)
  func download(
    for request: URLRequest,
    to destinationURL: URL,
    onProgress: @escaping @Sendable (Int64, Int64) -> Void
  ) async throws -> HTTPURLResponse
}

/// Production `URLSession`-backed transport supporting streaming downloads with progress reporting.
public final class URLSessionUpdateTransport: AppUpdateTransport, Sendable {
  private let session: URLSession

  public init(timeoutInterval: TimeInterval = 30) {
    let config = URLSessionConfiguration.ephemeral
    config.timeoutIntervalForRequest = timeoutInterval
    config.timeoutIntervalForResource = 60 * 15
    config.waitsForConnectivity = false
    self.session = URLSession(configuration: config)
  }

  public func data(for request: URLRequest) async throws -> (Data, HTTPURLResponse) {
    do {
      let (data, response) = try await session.data(for: request)
      guard let httpResponse = response as? HTTPURLResponse else {
        throw AppUpdateError.networkFailure(L10n.tr("updater.error.nonHttpResponse"))
      }
      return (data, httpResponse)
    } catch let error as AppUpdateError {
      throw error
    } catch {
      throw AppUpdateError.networkFailure(error.localizedDescription)
    }
  }

  public func download(
    for request: URLRequest,
    to destinationURL: URL,
    onProgress: @escaping @Sendable (Int64, Int64) -> Void
  ) async throws -> HTTPURLResponse {
    do {
      let (asyncBytes, response) = try await session.bytes(for: request)
      guard let httpResponse = response as? HTTPURLResponse else {
        throw AppUpdateError.networkFailure(L10n.tr("updater.error.nonHttpResponse"))
      }
      guard (200..<300).contains(httpResponse.statusCode) else {
        return httpResponse
      }

      let parentDir = destinationURL.deletingLastPathComponent()
      try FileManager.default.createDirectory(at: parentDir, withIntermediateDirectories: true)

      let partURL = destinationURL.appendingPathExtension("part")
      if FileManager.default.fileExists(atPath: partURL.path) {
        try FileManager.default.removeItem(at: partURL)
      }
      FileManager.default.createFile(atPath: partURL.path, contents: nil)

      let handle = try FileHandle(forWritingTo: partURL)
      let expectedLength = max(httpResponse.expectedContentLength, 0)
      var receivedBytes: Int64 = 0
      var buffer = Data()
      buffer.reserveCapacity(64 * 1024)
      var lastReportedBytes: Int64 = 0

      do {
        for try await byte in asyncBytes {
          try Task.checkCancellation()
          buffer.append(byte)
          if buffer.count >= 64 * 1024 {
            try handle.write(contentsOf: buffer)
            receivedBytes += Int64(buffer.count)
            buffer.removeAll(keepingCapacity: true)
            if receivedBytes - lastReportedBytes >= 128 * 1024 {
              lastReportedBytes = receivedBytes
              onProgress(receivedBytes, expectedLength)
            }
          }
        }
        if !buffer.isEmpty {
          try handle.write(contentsOf: buffer)
          receivedBytes += Int64(buffer.count)
        }
        try handle.close()
      } catch {
        try? handle.close()
        try? FileManager.default.removeItem(at: partURL)
        throw error
      }

      onProgress(receivedBytes, expectedLength > 0 ? expectedLength : receivedBytes)

      if FileManager.default.fileExists(atPath: destinationURL.path) {
        try FileManager.default.removeItem(at: destinationURL)
      }
      try FileManager.default.moveItem(at: partURL, to: destinationURL)
      return httpResponse
    } catch is CancellationError {
      throw CancellationError()
    } catch let error as AppUpdateError {
      throw error
    } catch {
      throw AppUpdateError.networkFailure(error.localizedDescription)
    }
  }
}

/// Client for querying GitHub Releases, selecting `.dmg` assets, and verifying SHA-256 digests.
public final class GitHubReleaseClient: Sendable {
  public let repository: String
  public let preferredArchitecture: String
  private let transport: any AppUpdateTransport

  public init(
    repository: String = "ryanhe919/OhMyMac",
    preferredArchitecture: String = "arm64",
    transport: any AppUpdateTransport = URLSessionUpdateTransport()
  ) {
    self.repository = repository
    self.preferredArchitecture = preferredArchitecture
    self.transport = transport
  }

  /// Queries GitHub Releases and returns the highest semantic version matching `includePrereleases`.
  public func fetchLatestRelease(
    includePrereleases: Bool
  ) async throws -> UpdateReleaseInfo? {
    let trimmedRepo = repository.trimmingCharacters(in: .whitespacesAndNewlines)
    let repoParts = trimmedRepo.split(separator: "/")
    guard repoParts.count == 2, !repoParts[0].isEmpty, !repoParts[1].isEmpty else {
      throw AppUpdateError.invalidRepository(repository)
    }

    guard let url = URL(string: "https://api.github.com/repos/\(trimmedRepo)/releases?per_page=20")
    else {
      throw AppUpdateError.invalidRepository(repository)
    }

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

    let candidates: [UpdateReleaseInfo] = rawReleases.compactMap { payload in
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

      return UpdateReleaseInfo(
        tagName: payload.tagName,
        version: version,
        title: payload.name?.isEmpty == false ? payload.name! : payload.tagName,
        releaseNotes: payload.body ?? "",
        publishedAt: payload.publishedAt,
        htmlURL: payload.htmlURL,
        isPrerelease: isPrerelease,
        dmgAsset: dmgAsset,
        sha256Asset: sha256Asset
      )
    }

    return candidates.max(by: { $0.version < $1.version })
  }

  /// Downloads the `.dmg` installer for `release` and verifies its SHA-256 checksum if published.
  public func downloadInstaller(
    for release: UpdateReleaseInfo,
    to directory: URL,
    onProgress: @escaping @Sendable (Int64, Int64) -> Void,
    onStageVerifying: (@Sendable () -> Void)? = nil
  ) async throws -> (localURL: URL, sha256Verified: Bool) {
    guard let dmgAsset = release.dmgAsset else {
      throw AppUpdateError.missingInstallerAsset
    }

    let destinationURL = directory.appendingPathComponent(dmgAsset.name)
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

    onStageVerifying?()
    let checksumRequest = makeAssetDownloadRequest(asset: sha256Asset)
    let (checksumData, checksumResponse) = try await transport.data(for: checksumRequest)
    try validateAPIResponse(checksumResponse)

    let checksumText = String(decoding: checksumData, as: UTF8.self)
    guard let expectedHash = Self.parseSHA256Checksum(from: checksumText, filename: dmgAsset.name)
    else {
      return (destinationURL, false)
    }

    let actualHash = try Self.computeFileSHA256(at: destinationURL)
    guard actualHash == expectedHash else {
      try? FileManager.default.removeItem(at: destinationURL)
      throw AppUpdateError.checksumMismatch(expected: expectedHash, actual: actualHash)
    }

    return (destinationURL, true)
  }

  /// Computes lowercase hex SHA-256 digest for a file on disk using streaming reads.
  public static func computeFileSHA256(at fileURL: URL) throws -> String {
    do {
      let handle = try FileHandle(forReadingFrom: fileURL)
      defer { try? handle.close() }
      var hasher = SHA256()
      while let chunk = try handle.read(upToCount: 256 * 1024), !chunk.isEmpty {
        hasher.update(data: chunk)
      }
      let digest = hasher.finalize()
      return digest.map { String(format: "%02x", $0) }.joined()
    } catch {
      throw AppUpdateError.fileOperationFailed(
        L10n.tr("updater.error.checksumFailed", error.localizedDescription))
    }
  }

  /// Extracts a 64-character lowercase SHA-256 hex digest from `shasum -a 256` output.
  public static func parseSHA256Checksum(from text: String, filename: String) -> String? {
    let lines =
      text
      .split(whereSeparator: \.isNewline)
      .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
      .filter { !$0.isEmpty }

    var fallbackHash: String?
    for line in lines {
      let fields = line.split(whereSeparator: \.isWhitespace).map(String.init)
      guard let candidate = fields.first?.lowercased(), isValidSHA256Hex(candidate) else {
        continue
      }
      if fields.count >= 2 {
        let listedName = fields[1].trimmingCharacters(in: CharacterSet(charactersIn: "*"))
        if listedName == filename || listedName.hasSuffix("/\(filename)") {
          return candidate
        }
      }
      if fallbackHash == nil {
        fallbackHash = candidate
      }
    }
    return fallbackHash
  }

  private static func isValidSHA256Hex(_ text: String) -> Bool {
    guard text.count == 64 else { return false }
    return text.unicodeScalars.allSatisfy { scalar in
      (scalar >= "0" && scalar <= "9") || (scalar >= "a" && scalar <= "f")
    }
  }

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

  private func makeAssetDownloadRequest(asset: UpdateReleaseAsset) -> URLRequest {
    var request = URLRequest(url: asset.downloadURL)
    request.httpMethod = "GET"
    request.setValue("OhMyMac-Updater", forHTTPHeaderField: "User-Agent")
    return request
  }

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

private struct GitHubReleasePayload: Decodable {
  let tagName: String
  let name: String?
  let body: String?
  let draft: Bool
  let prerelease: Bool
  let publishedAt: Date?
  let htmlURL: URL
  let assets: [GitHubAssetPayload]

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

private struct GitHubAssetPayload: Decodable {
  let id: Int
  let name: String
  let browserDownloadURL: URL
  let size: Int64
  let contentType: String

  enum CodingKeys: String, CodingKey {
    case id
    case name
    case browserDownloadURL = "browser_download_url"
    case size
    case contentType = "content_type"
  }
}
