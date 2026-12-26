// 全机共享后台服务启停所需的管理员密码授权输入与校验弹窗视图。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 面向性能治理后台项提权切换的管理员密码输入弹窗。
struct PerformanceSudoSheet: View {
  let prompt: PerformancePendingSudoPrompt
  let onSubmit: (String) async -> MacOSHostServices.AdminPasswordValidationResult
  let onCancel: () -> Void

  @State private var password = ""
  @State private var isValidating = false
  @State private var errorMessage: String?
  @FocusState private var fieldFocused: Bool

  var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      HStack(spacing: 12) {
        Image(systemName: "lock.shield.fill")
          .font(.system(size: 22, weight: .semibold))
          .foregroundStyle(Theme.brewAmber)
          .frame(width: 44, height: 44)
          .background(
            Theme.brewAmber.opacity(0.14),
            in: RoundedRectangle(cornerRadius: 12, style: .continuous)
          )
        VStack(alignment: .leading, spacing: 3) {
          Text(L10n.tr("perf.sudo.title"))
            .font(.system(size: 16.5, weight: .semibold))
            .foregroundStyle(Theme.ink)
          Text(prompt.subtitle ?? L10n.tr("perf.sudo.subtitle"))
            .font(.system(size: 12))
            .foregroundStyle(Theme.detail)
        }
        Spacer(minLength: 0)
      }

      VStack(alignment: .leading, spacing: 4) {
        Text(prompt.label)
          .font(.system(size: 13, weight: .semibold))
          .foregroundStyle(Theme.ink)
        TruncatedTooltipText(
          prompt.commandPreview,
          font: .system(size: 11, design: .monospaced),
          color: Theme.detail,
          truncationMode: .middle
        )
      }
      .padding(10)
      .frame(maxWidth: .infinity, alignment: .leading)
      .background(Theme.paper, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
      .overlay {
        RoundedRectangle(cornerRadius: 10, style: .continuous)
          .strokeBorder(Theme.edge, lineWidth: 0.75)
      }

      HStack(spacing: 8) {
        Image(systemName: "key.fill")
          .font(.system(size: 12))
          .foregroundStyle(Theme.detail)
        SecureField(L10n.tr("perf.sudo.placeholder"), text: $password)
          .textFieldStyle(.plain)
          .font(.system(size: 13))
          .focused($fieldFocused)
          .disabled(isValidating)
          .onSubmit { triggerSubmit() }
      }
      .padding(.horizontal, 12)
      .frame(height: 36)
      .background(Theme.paper, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
      .overlay {
        RoundedRectangle(cornerRadius: 10, style: .continuous)
          .strokeBorder(
            errorMessage != nil ? Theme.dangerCoral : Theme.edge,
            lineWidth: errorMessage != nil ? 1.4 : 0.9
          )
      }

      if let errorMessage {
        Text(errorMessage)
          .font(.system(size: 11.5))
          .foregroundStyle(Theme.dangerCoral)
      }

      HStack {
        Spacer()
        Button(L10n.tr("common.cancel")) {
          password = ""
          onCancel()
        }
        .buttonStyle(MacButtonStyle(.secondary))
        .keyboardShortcut(.cancelAction)
        .disabled(isValidating)

        Button {
          triggerSubmit()
        } label: {
          HStack(spacing: 6) {
            if isValidating {
              ProgressView().controlSize(.small)
            }
            Text(isValidating ? L10n.tr("perf.sudo.verifying") : L10n.tr("perf.sudo.submit"))
          }
        }
        .buttonStyle(MacButtonStyle(.primary))
        .keyboardShortcut(.defaultAction)
        .disabled(password.isEmpty || isValidating)
      }
    }
    .padding(20)
    .frame(width: 440)
    .interactiveDismissDisabled(isValidating)
    .onAppear {
      fieldFocused = true
    }
  }

  /// 触发异步管理员密码校验并更新界面错误反馈状态。
  private func triggerSubmit() {
    guard !password.isEmpty, !isValidating else { return }
    let submitted = password
    isValidating = true
    errorMessage = nil
    Task { @MainActor in
      let result = await onSubmit(submitted)
      isValidating = false
      switch result {
      case .valid:
        password = ""
      case .incorrectPassword:
        password = ""
        errorMessage = L10n.tr("perf.sudo.incorrect")
      case .notAdminAccount:
        password = ""
        errorMessage = L10n.tr("perf.sudo.notAdmin")
      case .failed(let message):
        password = ""
        errorMessage = message
      }
    }
  }
}
