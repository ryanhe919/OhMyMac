import Foundation

/// Extensible sidebar registry: future modules (Startup, Cleanup, Snapshot, Monitor)
/// plug in here without coupling to existing features.
public enum AppSection: String, CaseIterable, Identifiable, Hashable, Sendable {
    case software
    case uninstaller
    case diagnostics

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .software: "软件总览"
        case .uninstaller: "安全卸载"
        case .diagnostics: "内核诊断"
        }
    }

    public var systemImage: String {
        switch self {
        case .software: "square.grid.2x2"
        case .uninstaller: "checkmark.shield"
        case .diagnostics: "cpu"
        }
    }
}
