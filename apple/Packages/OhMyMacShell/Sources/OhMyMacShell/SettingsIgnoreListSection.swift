// 偏好设置页跨模块全局忽略清单管理分区，支持按作用域筛选、搜索、新增、移除及跨模块双向同步。

import AppKit
import Observation
import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 忽略清单作用域筛选选项枚举。
private enum IgnoreScopeFilter: Hashable, Identifiable, CaseIterable {
  case all
  case scope(IgnoreScope)

  static var allCases: [IgnoreScopeFilter] {
    [.all] + IgnoreScope.allCases.map { .scope($0) }
  }

  var id: String {
    switch self {
    case .all: return "all"
    case .scope(let scope): return scope.rawValue
    }
  }

  var displayName: String {
    switch self {
    case .all: return L10n.tr("settings.ignoreScopeAll")
    case .scope(let scope): return scope.displayName
    }
  }
}

/// 驱动偏好设置忽略清单双向跨模块同步、规则增删与错误反馈的可观测视图模型。
@Observable
@MainActor
final class SettingsIgnoreListModel {
  private let engine: any OhMyMacEngineProtocol
  private let mutationBus: WorkspaceMutationBus
  var rules: [IgnoreRule]
  var errorMessage: String?

  /// 使用核心引擎与变更总线初始化忽略清单状态模型并自动订阅外部规则变更。
  init(
    engine: any OhMyMacEngineProtocol,
    mutationBus: WorkspaceMutationBus = .shared
  ) {
    self.engine = engine
    self.mutationBus = mutationBus
    self.rules = (try? engine.listIgnoreRules(scope: nil)) ?? []
    subscribeToWorkspaceMutations()
  }

  /// 从底层持久化引擎重新加载全部忽略规则。
  func reloadRules() {
    do {
      rules = try engine.listIgnoreRules(scope: nil)
      errorMessage = nil
    } catch {
      errorMessage = L10n.tr("settings.ignoreLoadFailed", error.localizedDescription)
    }
  }

  /// 提交新规则写入持久化存储、刷新列表并广播带作用域与来源的忽略规则更新事件。
  @discardableResult
  func addRule(
    scope: IgnoreScope,
    matchKind: IgnoreMatchKind,
    target: String,
    note: String
  ) -> Bool {
    let trimmedTarget = target.trimmingCharacters(in: .whitespacesAndNewlines)
    let trimmedNote = note.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmedTarget.isEmpty else { return false }
    do {
      _ = try engine.addIgnoreRule(
        NewIgnoreRule(
          scope: scope,
          matchKind: matchKind,
          target: trimmedTarget,
          note: trimmedNote.isEmpty ? nil : trimmedNote
        )
      )
      reloadRules()
      mutationBus.publish(
        .ignoreRulesUpdated(
          source: .settings,
          scope: scope,
          addedTargets: [trimmedTarget],
          removedTargets: []
        )
      )
      return true
    } catch {
      errorMessage = L10n.tr("settings.ignoreAddFailed", error.localizedDescription)
      return false
    }
  }

  /// 按唯一标识移除指定忽略规则、刷新列表并广播移除事件以防其他模块复活已删规则。
  @discardableResult
  func removeRule(_ rule: IgnoreRule) -> Bool {
    do {
      _ = try engine.removeIgnoreRule(id: rule.id)
      reloadRules()
      mutationBus.publish(
        .ignoreRulesUpdated(
          source: .settings,
          scope: rule.scope,
          addedTargets: [],
          removedTargets: [rule.target]
        )
      )
      return true
    } catch {
      errorMessage = L10n.tr("settings.ignoreRemoveFailed", error.localizedDescription)
      return false
    }
  }

  /// 订阅跨模块状态变更总线以实时同步来自深度清理与软件管理等模块的忽略规则增删。
  private func subscribeToWorkspaceMutations() {
    mutationBus.subscribe(owner: self) { [weak self] event in
      self?.handleWorkspaceMutation(event)
    }
  }

  /// 过滤自身来源后响应外部忽略规则变更事件并立即重载列表。
  private func handleWorkspaceMutation(_ event: WorkspaceMutationEvent) {
    switch event {
    case .ignoreRulesChanged:
      reloadRules()
    case .ignoreRulesUpdated(let source, _, _, _):
      guard source != .settings else { return }
      reloadRules()
    default:
      break
    }
  }
}

/// 偏好设置中的全局忽略清单管理视图组件。
struct SettingsIgnoreListSection: View {
  @State private var model: SettingsIgnoreListModel
  @State private var scopeFilter: IgnoreScopeFilter = .all
  @State private var searchText = ""
  @State private var newScope: IgnoreScope = .global
  @State private var newMatchKind: IgnoreMatchKind = .pathPrefix
  @State private var newTarget = ""
  @State private var newNote = ""

  /// 使用指定核心引擎与可选跨模块变更总线初始化忽略清单管理分区。
  init(
    engine: any OhMyMacEngineProtocol,
    mutationBus: WorkspaceMutationBus = .shared
  ) {
    _model = State(initialValue: SettingsIgnoreListModel(engine: engine, mutationBus: mutationBus))
  }

  private var filteredRules: [IgnoreRule] {
    let keyword = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    return model.rules.filter { rule in
      if case .scope(let required) = scopeFilter, rule.scope != required {
        return false
      }
      if keyword.isEmpty { return true }
      let matchesTarget = rule.target.lowercased().contains(keyword)
      let matchesNote = rule.note?.lowercased().contains(keyword) ?? false
      return matchesTarget || matchesNote
    }
  }

  var body: some View {
    VStack(alignment: .leading, spacing: 7) {
      HStack {
        MacSectionTitle(L10n.tr("settings.ignoreSection"))
        Spacer()
        Text(L10n.tr("settings.ignoreCount", model.rules.count))
          .font(.system(size: 11, weight: .medium).monospacedDigit())
          .foregroundStyle(Theme.detail)
      }

      MacGroup {
        VStack(alignment: .leading, spacing: 10) {
          addRuleForm
          MacRule()
          filterBar
          if let errorMessage = model.errorMessage {
            Text(errorMessage)
              .font(.system(size: 11.5))
              .foregroundStyle(Theme.dangerCoral)
              .fixedSize(horizontal: false, vertical: true)
          }
          rulesListView
        }
        .padding(.vertical, 10)
      }
    }
    .onAppear { model.reloadRules() }
  }

  private var addRuleForm: some View {
    VStack(alignment: .leading, spacing: 8) {
      HStack(spacing: 8) {
        Picker(L10n.tr("settings.ignoreSection"), selection: $newScope) {
          ForEach(IgnoreScope.allCases) { scope in
            Text(scope.displayName).tag(scope)
          }
        }
        .labelsHidden()
        .pickerStyle(.menu)
        .frame(width: 120)

        Picker(L10n.tr("settings.ignoreSection"), selection: $newMatchKind) {
          ForEach(IgnoreMatchKind.allCases) { kind in
            Text(kind.displayName).tag(kind)
          }
        }
        .labelsHidden()
        .pickerStyle(.menu)
        .frame(width: 116)

        Spacer(minLength: 4)

        Button(L10n.tr("settings.ignoreChoosePath")) {
          choosePathFromPanel()
        }
        .buttonStyle(MacButtonStyle(.link))
      }

      HStack(spacing: 8) {
        TextField(L10n.tr("settings.ignoreTargetPrompt"), text: $newTarget)
          .textFieldStyle(.roundedBorder)
          .font(.system(size: 12, design: .monospaced))

        Button(L10n.tr("settings.ignoreAdd")) {
          addRule()
        }
        .buttonStyle(MacButtonStyle(.primary))
        .disabled(newTarget.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
      }

      TextField(L10n.tr("settings.ignoreNotePrompt"), text: $newNote)
        .textFieldStyle(.roundedBorder)
        .font(.system(size: 12))
    }
  }

  private var filterBar: some View {
    VStack(alignment: .leading, spacing: 8) {
      ScrollView(.horizontal, showsIndicators: false) {
        HStack(spacing: 6) {
          ForEach(IgnoreScopeFilter.allCases) { filter in
            let selected = scopeFilter == filter
            Button {
              scopeFilter = filter
            } label: {
              Text(filter.displayName)
                .font(.system(size: 11.5, weight: selected ? .semibold : .medium))
                .foregroundStyle(selected ? Theme.accentBlue : Theme.detail)
                .padding(.horizontal, 9)
                .padding(.vertical, 4)
                .background(
                  selected ? Theme.accentBlue.opacity(0.14) : Theme.line.opacity(0.65),
                  in: Capsule()
                )
            }
            .buttonStyle(.plain)
          }
        }
      }

      TextField(L10n.tr("settings.ignoreSearchPrompt"), text: $searchText)
        .textFieldStyle(.roundedBorder)
        .font(.system(size: 12))
    }
  }

  @ViewBuilder
  private var rulesListView: some View {
    if model.rules.isEmpty {
      Text(L10n.tr("settings.ignoreEmpty"))
        .font(.system(size: 11.5))
        .foregroundStyle(Theme.detail)
        .padding(.vertical, 6)
    } else if filteredRules.isEmpty {
      Text(L10n.tr("settings.ignoreNoMatch"))
        .font(.system(size: 11.5))
        .foregroundStyle(Theme.detail)
        .padding(.vertical, 6)
    } else {
      VStack(spacing: 0) {
        ForEach(Array(filteredRules.enumerated()), id: \.element.id) { index, rule in
          if index > 0 {
            MacRule()
          }
          ruleRow(rule)
        }
      }
    }
  }

  /// 渲染单条忽略规则信息与移除操作按钮。
  private func ruleRow(_ rule: IgnoreRule) -> some View {
    HStack(alignment: .center, spacing: 8) {
      VStack(alignment: .leading, spacing: 3) {
        Text(rule.target)
          .font(.system(size: 12, design: .monospaced))
          .foregroundStyle(Theme.ink)
          .lineLimit(1)
          .truncationMode(.middle)
          .help(rule.target)

        HStack(spacing: 6) {
          badgePill(rule.scope.displayName, tint: Theme.accentBlue)
          badgePill(rule.matchKind.displayName, tint: Theme.detail)
          if let note = rule.note, !note.isEmpty {
            Text(note)
              .font(.system(size: 11))
              .foregroundStyle(Theme.detail)
              .lineLimit(1)
              .truncationMode(.tail)
              .help(note)
          }
        }
      }
      Spacer(minLength: 6)
      Button {
        removeRule(rule)
      } label: {
        Image(systemName: "trash")
          .font(.system(size: 12))
          .foregroundStyle(Theme.dangerCoral)
          .frame(width: 24, height: 24)
      }
      .buttonStyle(.plain)
      .help(L10n.tr("settings.ignoreRemove"))
      .accessibilityLabel(L10n.tr("settings.ignoreRemove"))
    }
    .padding(.vertical, 7)
  }

  /// 渲染规则行内的紧凑作用域或匹配方式徽章。
  private func badgePill(_ text: String, tint: Color) -> some View {
    Text(text)
      .font(.system(size: 10.5, weight: .medium))
      .foregroundStyle(tint)
      .padding(.horizontal, 6)
      .padding(.vertical, 2)
      .background(tint.opacity(0.12), in: Capsule())
  }

  /// 提交新规则写入持久化存储并在成功后清空输入框。
  private func addRule() {
    if model.addRule(
      scope: newScope,
      matchKind: newMatchKind,
      target: newTarget,
      note: newNote
    ) {
      newTarget = ""
      newNote = ""
    }
  }

  /// 按唯一标识移除指定忽略规则并同步跨模块状态。
  private func removeRule(_ rule: IgnoreRule) {
    model.removeRule(rule)
  }

  /// 打开系统文件选择面板以填入路径前缀忽略目标。
  private func choosePathFromPanel() {
    let panel = NSOpenPanel()
    panel.title = L10n.tr("settings.ignoreChoosePanelTitle")
    panel.canChooseFiles = true
    panel.canChooseDirectories = true
    panel.allowsMultipleSelection = false
    panel.showsHiddenFiles = true
    if panel.runModal() == .OK, let url = panel.url {
      newMatchKind = .pathPrefix
      newTarget = url.path
    }
  }
}
