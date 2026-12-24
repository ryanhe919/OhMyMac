import Foundation

/// SemVer 2.0.0 version model used for comparing the installed app against GitHub Release tags.
public struct SemanticVersion: Equatable, Hashable, Comparable, Sendable, CustomStringConvertible {
  public enum PrereleaseIdentifier: Equatable, Hashable, Comparable, Sendable {
    case numeric(Int)
    case alphanumeric(String)

    public init(_ raw: String) {
      if !raw.isEmpty, raw.allSatisfy(\.isASCII), raw.allSatisfy(\.isNumber), let value = Int(raw) {
        self = .numeric(value)
      } else {
        self = .alphanumeric(raw)
      }
    }

    public var rawValue: String {
      switch self {
      case .numeric(let value): String(value)
      case .alphanumeric(let text): text
      }
    }

    public static func < (lhs: Self, rhs: Self) -> Bool {
      switch (lhs, rhs) {
      case (.numeric(let l), .numeric(let r)):
        return l < r
      case (.numeric, .alphanumeric):
        return true
      case (.alphanumeric, .numeric):
        return false
      case (.alphanumeric(let l), .alphanumeric(let r)):
        return l < r
      }
    }
  }

  public let major: Int
  public let minor: Int
  public let patch: Int
  public let prerelease: [PrereleaseIdentifier]
  public let buildMetadata: String?

  public init(
    major: Int,
    minor: Int,
    patch: Int,
    prerelease: [PrereleaseIdentifier] = [],
    buildMetadata: String? = nil
  ) {
    self.major = major
    self.minor = minor
    self.patch = patch
    self.prerelease = prerelease
    self.buildMetadata = buildMetadata
  }

  public init?(_ rawString: String) {
    var trimmed = rawString.trimmingCharacters(in: .whitespacesAndNewlines)
    if trimmed.hasPrefix("v") || trimmed.hasPrefix("V") {
      trimmed.removeFirst()
    }
    guard !trimmed.isEmpty else { return nil }

    let buildSplit = trimmed.split(separator: "+", maxSplits: 1, omittingEmptySubsequences: false)
    let withoutBuild = String(buildSplit[0])
    let buildMeta: String?
    if buildSplit.count == 2 {
      let meta = String(buildSplit[1])
      guard !meta.isEmpty else { return nil }
      buildMeta = meta
    } else {
      buildMeta = nil
    }

    let prereleaseSplit = withoutBuild.split(
      separator: "-",
      maxSplits: 1,
      omittingEmptySubsequences: false
    )
    let corePart = String(prereleaseSplit[0])
    let prereleaseIdentifiers: [PrereleaseIdentifier]
    if prereleaseSplit.count == 2 {
      let preRaw = String(prereleaseSplit[1])
      guard !preRaw.isEmpty else { return nil }
      let parts = preRaw.split(separator: ".", omittingEmptySubsequences: false)
      guard !parts.contains(where: { $0.isEmpty }) else { return nil }
      prereleaseIdentifiers = parts.map { PrereleaseIdentifier(String($0)) }
    } else {
      prereleaseIdentifiers = []
    }

    let coreComponents = corePart.split(separator: ".", omittingEmptySubsequences: false)
    guard coreComponents.count == 2 || coreComponents.count == 3 else { return nil }
    guard
      let major = Int(coreComponents[0]),
      let minor = Int(coreComponents[1]),
      major >= 0,
      minor >= 0
    else {
      return nil
    }

    let patch: Int
    if coreComponents.count == 3 {
      guard let parsedPatch = Int(coreComponents[2]), parsedPatch >= 0 else { return nil }
      patch = parsedPatch
    } else {
      patch = 0
    }

    self.major = major
    self.minor = minor
    self.patch = patch
    self.prerelease = prereleaseIdentifiers
    self.buildMetadata = buildMeta
  }

  public var isPrerelease: Bool { !prerelease.isEmpty }

  public var description: String {
    var result = "\(major).\(minor).\(patch)"
    if !prerelease.isEmpty {
      result += "-" + prerelease.map(\.rawValue).joined(separator: ".")
    }
    if let buildMetadata, !buildMetadata.isEmpty {
      result += "+\(buildMetadata)"
    }
    return result
  }

  public var tagString: String { "v\(description)" }

  public static func == (lhs: Self, rhs: Self) -> Bool {
    lhs.major == rhs.major
      && lhs.minor == rhs.minor
      && lhs.patch == rhs.patch
      && lhs.prerelease == rhs.prerelease
  }

  public func hash(into hasher: inout Hasher) {
    hasher.combine(major)
    hasher.combine(minor)
    hasher.combine(patch)
    hasher.combine(prerelease)
  }

  public static func < (lhs: Self, rhs: Self) -> Bool {
    if lhs.major != rhs.major { return lhs.major < rhs.major }
    if lhs.minor != rhs.minor { return lhs.minor < rhs.minor }
    if lhs.patch != rhs.patch { return lhs.patch < rhs.patch }

    switch (lhs.prerelease.isEmpty, rhs.prerelease.isEmpty) {
    case (true, true):
      return false
    case (true, false):
      return false
    case (false, true):
      return true
    case (false, false):
      for (l, r) in zip(lhs.prerelease, rhs.prerelease) where l != r {
        return l < r
      }
      return lhs.prerelease.count < rhs.prerelease.count
    }
  }
}
