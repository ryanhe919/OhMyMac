// 基于 audit_token_t、SecCodeCopyGuestWithAttributes、Designated Requirement 与 Team ID 的特权 XPC 调用方代码签名鉴权器。

import Darwin
import Foundation
import Security

/// 描述经 Security 框架解析后的 XPC 来电进程代码签名身份快照。
public struct PrivilegedCallerSigningIdentity: Sendable, Equatable {
  public let bundleIdentifier: String?
  public let teamIdentifier: String?
  public let signingFlags: UInt32
  public let isAdHocSigned: Bool
  public let satisfiesDesignatedRequirement: Bool
  public let auditPID: pid_t

  /// 初始化 XPC 来电进程代码签名身份快照。
  public init(
    bundleIdentifier: String?,
    teamIdentifier: String?,
    signingFlags: UInt32,
    isAdHocSigned: Bool,
    satisfiesDesignatedRequirement: Bool,
    auditPID: pid_t
  ) {
    self.bundleIdentifier = bundleIdentifier
    self.teamIdentifier = teamIdentifier
    self.signingFlags = signingFlags
    self.isAdHocSigned = isAdHocSigned
    self.satisfiesDesignatedRequirement = satisfiesDesignatedRequirement
    self.auditPID = auditPID
  }
}

/// 标识特权 XPC 监听器拒绝来电连接的具体安全鉴权失败原因。
public enum PrivilegedAuditRejectionReason: String, Error, Sendable, Equatable {
  case missingAuditToken
  case invalidHelperTeamID
  case unsignedCaller
  case adHocSignedCaller
  case bundleIdentifierMismatch
  case teamIdentifierMismatch
  case designatedRequirementFailed
  case securityFrameworkFailure
}

/// 抽象基于 audit_token_t 的调用方代码签名核验接口以便安全对抗测试确定性注入。
public protocol PrivilegedClientCodeSigningVerifying: Sendable {
  /// 依据来电进程的 audit_token_t 与目标 Designated Requirement 字符串校验并返回签名身份。
  func inspectCaller(
    auditToken: audit_token_t,
    requirementString: String
  ) throws -> PrivilegedCallerSigningIdentity
}

/// 基于 macOS Security 框架执行真实 audit_token_t 与代码签名有效性校验的生产实现。
public struct SecurityFrameworkCallerVerifier: PrivilegedClientCodeSigningVerifying, Sendable {
  /// 初始化基于系统 Security 框架的来电签名校验器。
  public init() {}

  /// 使用 SecCodeCopyGuestWithAttributes、SecCodeCheckValidityWithErrors 与 SecCodeCopySigningInformation 校验来电进程。
  public func inspectCaller(
    auditToken: audit_token_t,
    requirementString: String
  ) throws -> PrivilegedCallerSigningIdentity {
    let tokenData = withUnsafeBytes(of: auditToken) { Data($0) }
    let attributes = [kSecGuestAttributeAudit as String: tokenData] as CFDictionary
    var guestCode: SecCode?
    let guestStatus = SecCodeCopyGuestWithAttributes(nil, attributes, [], &guestCode)
    guard guestStatus == errSecSuccess, let resolvedGuestCode = guestCode else {
      throw mapGuestLookupError(guestStatus)
    }

    var requirement: SecRequirement?
    let reqStatus = SecRequirementCreateWithString(
      requirementString as CFString,
      [],
      &requirement
    )
    guard reqStatus == errSecSuccess, let resolvedRequirement = requirement else {
      throw PrivilegedAuditRejectionReason.securityFrameworkFailure
    }

    var validityError: Unmanaged<CFError>?
    let validityStatus = SecCodeCheckValidityWithErrors(
      resolvedGuestCode,
      [],
      resolvedRequirement,
      &validityError
    )
    validityError?.release()

    var staticCode: SecStaticCode?
    let staticStatus = SecCodeCopyStaticCode(resolvedGuestCode, [], &staticCode)
    guard staticStatus == errSecSuccess, let resolvedStaticCode = staticCode else {
      throw mapGuestLookupError(staticStatus)
    }

    var infoDict: CFDictionary?
    let infoFlags = SecCSFlags(rawValue: kSecCSSigningInformation)
    let infoStatus = SecCodeCopySigningInformation(resolvedStaticCode, infoFlags, &infoDict)
    guard infoStatus == errSecSuccess, let dictionary = infoDict as? [String: Any] else {
      throw mapGuestLookupError(infoStatus)
    }

    let bundleID = dictionary[kSecCodeInfoIdentifier as String] as? String
    let teamID = dictionary[kSecCodeInfoTeamIdentifier as String] as? String
    let rawFlags = (dictionary[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value ?? 0
    let isAdHoc = (rawFlags & SecCodeSignatureFlags.adhoc.rawValue) != 0

    return PrivilegedCallerSigningIdentity(
      bundleIdentifier: bundleID,
      teamIdentifier: teamID,
      signingFlags: rawFlags,
      isAdHocSigned: isAdHoc,
      satisfiesDesignatedRequirement: validityStatus == errSecSuccess,
      auditPID: pid_t(bitPattern: auditToken.val.5)
    )
  }

  /// 将 Security 框架错误码映射为无签名或通用框架校验失败枚举。
  private func mapGuestLookupError(_ status: OSStatus) -> PrivilegedAuditRejectionReason {
    if status == errSecCSUnsigned {
      return .unsignedCaller
    }
    return .securityFrameworkFailure
  }
}

/// 执行默认拒绝（fail-closed）的 XPC 来电进程 audit_token_t、签名要求与 Team ID 鉴权器。
public struct PrivilegedHelperAuditValidator: Sendable {
  private static let teamIDLength = 10  // Apple Developer Team ID 固定字符长度
  private static let bundleIDAllowedCharacters = CharacterSet(  // Bundle Identifier 白名单字符集
    charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-"
  )
  private static let teamIDAllowedCharacters = CharacterSet(  // Developer Team ID 允许的大写字母数字字符集
    charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
  )

  public let expectedBundleIdentifier: String
  public let expectedTeamIdentifier: String?
  private let verifier: any PrivilegedClientCodeSigningVerifying

  /// 使用预期客户端 Bundle ID、Team ID 与可注入的签名校验实现初始化鉴权器。
  public init(
    expectedBundleIdentifier: String = PrivilegedHelperConstants.appBundleIdentifier,
    expectedTeamIdentifier: String?,
    verifier: any PrivilegedClientCodeSigningVerifying = SecurityFrameworkCallerVerifier()
  ) {
    self.expectedBundleIdentifier = expectedBundleIdentifier
    self.expectedTeamIdentifier = expectedTeamIdentifier
    self.verifier = verifier
  }

  /// 使用当前特权助手进程自身的代码签名 Team ID 构建默认拒绝的生产级鉴权器。
  public static func forCurrentProcess() -> PrivilegedHelperAuditValidator {
    PrivilegedHelperAuditValidator(
      expectedBundleIdentifier: PrivilegedHelperConstants.appBundleIdentifier,
      expectedTeamIdentifier: currentProcessTeamIdentifier()
    )
  }

  /// 严格校验 Team ID 是否为精确 10 位大写字母数字字符串。
  public static func isValidTeamIdentifier(_ teamID: String?) -> Bool {
    guard let teamID, teamID.count == Self.teamIDLength else {
      return false
    }
    return teamID.unicodeScalars.allSatisfy { Self.teamIDAllowedCharacters.contains($0) }
  }

  /// 严格校验客户端 Bundle Identifier 格式合法性以防止签名需求表达式注入。
  public static func isValidBundleIdentifier(_ bundleID: String) -> Bool {
    guard bundleID.count >= 3, bundleID.count <= 128, !bundleID.hasPrefix("."),
      !bundleID.hasSuffix("."), !bundleID.contains("..")
    else {
      return false
    }
    return bundleID.unicodeScalars.allSatisfy { Self.bundleIDAllowedCharacters.contains($0) }
  }

  /// 构造 Apple Developer ID 标准的严格 Designated Requirement 校验表达式。
  public static func buildDesignatedRequirement(
    bundleIdentifier: String,
    teamIdentifier: String
  ) throws -> String {
    guard isValidBundleIdentifier(bundleIdentifier), isValidTeamIdentifier(teamIdentifier) else {
      throw PrivilegedAuditRejectionReason.invalidHelperTeamID
    }
    let anchor = "anchor apple generic"
    let leafOU = "certificate leaf[subject.OU] = \"\(teamIdentifier)\""
    let devIDIntermediate = "certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */"
    let devIDLeaf = "certificate leaf[field.1.2.840.113635.100.6.13] /* exists */"
    return
      "identifier \"\(bundleIdentifier)\" and \(anchor) and \(leafOU) and \(devIDIntermediate) and \(devIDLeaf)"
  }

  /// 读取当前进程经非 Ad-hoc 签名认证且合法的 10 位 Team ID（无有效签名时返回 nil）。
  public static func currentProcessTeamIdentifier() -> String? {
    var selfCode: SecCode?
    guard SecCodeCopySelf([], &selfCode) == errSecSuccess, let resolvedSelf = selfCode else {
      return nil
    }
    var staticCode: SecStaticCode?
    guard SecCodeCopyStaticCode(resolvedSelf, [], &staticCode) == errSecSuccess,
      let resolvedStatic = staticCode
    else {
      return nil
    }
    var infoDict: CFDictionary?
    let flags = SecCSFlags(rawValue: kSecCSSigningInformation)
    guard SecCodeCopySigningInformation(resolvedStatic, flags, &infoDict) == errSecSuccess,
      let dictionary = infoDict as? [String: Any]
    else {
      return nil
    }
    let rawFlags = (dictionary[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value ?? 0
    if (rawFlags & SecCodeSignatureFlags.adhoc.rawValue) != 0 {
      return nil
    }
    let teamID = dictionary[kSecCodeInfoTeamIdentifier as String] as? String
    return isValidTeamIdentifier(teamID) ? teamID : nil
  }

  /// 校验来电进程的 audit_token_t、签名标志、Bundle ID、Team ID 与 Designated Requirement。
  public func verifyCaller(auditToken: audit_token_t) throws -> PrivilegedCallerSigningIdentity {
    guard let expectedTeamID = expectedTeamIdentifier,
      Self.isValidTeamIdentifier(expectedTeamID)
    else {
      throw PrivilegedAuditRejectionReason.invalidHelperTeamID
    }
    let requirement = try Self.buildDesignatedRequirement(
      bundleIdentifier: expectedBundleIdentifier,
      teamIdentifier: expectedTeamID
    )
    let identity = try verifier.inspectCaller(
      auditToken: auditToken,
      requirementString: requirement
    )
    let adHocBitSet = (identity.signingFlags & SecCodeSignatureFlags.adhoc.rawValue) != 0
    if identity.isAdHocSigned || adHocBitSet {
      throw PrivilegedAuditRejectionReason.adHocSignedCaller
    }
    guard let callerBundleID = identity.bundleIdentifier, !callerBundleID.isEmpty else {
      throw PrivilegedAuditRejectionReason.unsignedCaller
    }
    guard callerBundleID == expectedBundleIdentifier else {
      throw PrivilegedAuditRejectionReason.bundleIdentifierMismatch
    }
    guard let callerTeamID = identity.teamIdentifier, callerTeamID == expectedTeamID else {
      throw PrivilegedAuditRejectionReason.teamIdentifierMismatch
    }
    guard identity.satisfiesDesignatedRequirement else {
      throw PrivilegedAuditRejectionReason.designatedRequirementFailed
    }
    return identity
  }
}
