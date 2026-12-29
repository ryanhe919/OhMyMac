// 提供全仓唯一的严格反向域名 Bundle Identifier 格式安全校验实现。

import Foundation

/// 统一承载 TCC 权限撤销与特权 XPC 签名鉴权共用的严格反向域名包标识符校验器。
public enum BundleIdentifierValidator {
  public static let maxLength = 255  // 允许的最大反向域名 Bundle Identifier 字符长度上限

  /// 校验字符串满足至少两段点分、每段以 ASCII 字母数字开头、仅含安全字符且不超长的反向域名格式。
  public static func isValid(_ bundleID: String) -> Bool {
    guard !bundleID.isEmpty,
      bundleID.count <= maxLength,
      !bundleID.hasPrefix("."),
      !bundleID.hasPrefix("-"),
      !bundleID.hasSuffix("."),
      !bundleID.contains(".."),
      bundleID.contains(".")
    else {
      return false
    }
    let segments = bundleID.split(separator: ".", omittingEmptySubsequences: false)
    guard segments.count >= 2 else { return false }
    for segment in segments {
      guard let first = segment.unicodeScalars.first, isASCIIAlnum(first) else {
        return false
      }
      for scalar in segment.unicodeScalars {
        let valid = isASCIIAlnum(scalar) || scalar == "-" || scalar == "_"
        if !valid {
          return false
        }
      }
    }
    return true
  }

  /// 判断单个 Unicode 标量是否为 ASCII 数字或英文字母。
  private static func isASCIIAlnum(_ scalar: UnicodeScalar) -> Bool {
    (scalar.value >= 48 && scalar.value <= 57)
      || (scalar.value >= 65 && scalar.value <= 90)
      || (scalar.value >= 97 && scalar.value <= 122)
  }
}
