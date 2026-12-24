import Foundation

/// Extensible sidebar registry: future modules (Startup, Snapshot, Monitor)
/// plug in here without coupling to existing features.
public enum AppSection: String, CaseIterable, Identifiable, Hashable, Sendable {
  case software
  case deepCleanup
  case diagnostics

  public var id: String { rawValue }

  public var title: String {
    switch self {
    case .software: "应用管理"
    case .deepCleanup: "深度清理"
    case .diagnostics: "内核诊断"
    }
  }

  public var systemImage: String {
    switch self {
    case .software: "square.grid.2x2"
    case .deepCleanup: "sparkles"
    case .diagnostics: "cpu"
    }
  }
}
