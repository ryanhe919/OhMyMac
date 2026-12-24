// 提供遵循语义化版本规范的版本号解析、格式化与比较模型。

import Foundation

/// 表示并比较遵循语义化版本规范的应用版本号。
public struct SemanticVersion: Equatable, Hashable, Comparable, Sendable, CustomStringConvertible {
  /// 表示语义化版本号中的单个预发布标识符。
  public enum PrereleaseIdentifier: Equatable, Hashable, Comparable, Sendable {
    case numeric(Int)
    case alphanumeric(String)

    /// 从原始文本构造数字或字母数字预发布标识符。
    public init(_ raw: String) {
      if !raw.isEmpty, raw.allSatisfy(\.isASCII), raw.allSatisfy(\.isNumber), let value = Int(raw) {
        self = .numeric(value)
      } else {
        self = .alphanumeric(raw)
      }
    }

    /// 返回预发布标识符的原始文本形式。
    public var rawValue: String {
      switch self {
      case .numeric(let value): String(value)
      case .alphanumeric(let text): text
      }
    }

    /// 按语义化版本优先级比较两个预发布标识符的大小。
    public static func < (lhs: Self, rhs: Self) -> Bool {
      switch (lhs, rhs) {
      case (.numeric(let left), .numeric(let right)):
        return left < right
      case (.numeric, .alphanumeric):
        return true
      case (.alphanumeric, .numeric):
        return false
      case (.alphanumeric(let left), .alphanumeric(let right)):
        return left < right
      }
    }
  }

  public let major: Int
  public let minor: Int
  public let patch: Int
  public let prerelease: [PrereleaseIdentifier]
  public let buildMetadata: String?

  /// 使用显式版本分段创建语义化版本实例。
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

  /// 从版本标签或版本字符串解析语义化版本实例。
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

  /// 指示当前版本号是否属于预发布版本。
  public var isPrerelease: Bool { !prerelease.isEmpty }

  /// 返回不包含前缀的标准版本号字符串。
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

  /// 返回带版本前缀的发布标签字符串。
  public var tagString: String { "v\(description)" }

  /// 判断两个版本号在核心版本与预发布段上是否相等。
  public static func == (lhs: Self, rhs: Self) -> Bool {
    lhs.major == rhs.major
      && lhs.minor == rhs.minor
      && lhs.patch == rhs.patch
      && lhs.prerelease == rhs.prerelease
  }

  /// 将参与相等性判定的版本分段写入哈希器。
  public func hash(into hasher: inout Hasher) {
    hasher.combine(major)
    hasher.combine(minor)
    hasher.combine(patch)
    hasher.combine(prerelease)
  }

  /// 按语义化版本优先级比较两个版本号的先后顺序。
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
      for (left, right) in zip(lhs.prerelease, rhs.prerelease) where left != right {
        return left < right
      }
      return lhs.prerelease.count < rhs.prerelease.count
    }
  }
}
