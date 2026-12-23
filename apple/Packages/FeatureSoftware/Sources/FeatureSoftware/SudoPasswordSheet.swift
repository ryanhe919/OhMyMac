import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// Native macOS 26 Liquid Glass administrator password sheet bridged to `SUDO_ASKPASS`.
public struct SudoPasswordSheet: View {
    let prompt: PendingSudoPrompt
    let onSubmit: (String, Bool) async -> MacOSHostServices.AdminPasswordValidationResult
    let onCancel: () -> Void
    let onOpenInTerminal: () -> Void

    @State private var password = ""
    // Audit P0 fix: default opt-in OFF for session password reuse
    @State private var rememberForQueue = false
    @State private var isValidating = false
    @State private var errorMessage: String?
    @FocusState private var fieldFocused: Bool

    public init(
        prompt: PendingSudoPrompt,
        onSubmit: @escaping (String, Bool) async -> MacOSHostServices.AdminPasswordValidationResult,
        onCancel: @escaping () -> Void,
        onOpenInTerminal: @escaping () -> Void
    ) {
        self.prompt = prompt
        self.onSubmit = onSubmit
        self.onCancel = onCancel
        self.onOpenInTerminal = onOpenInTerminal
    }

    public var body: some View {
        let preview = prompt.commandPreview
            ?? prompt.item.brewToken.map { "brew upgrade --cask \($0)" }
            ?? prompt.item.installPath

        return VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 14) {
                ZStack {
                    RoundedRectangle(cornerRadius: 14, style: .continuous)
                        .fill(Theme.brewAmber.opacity(0.14))
                        .frame(width: 48, height: 48)
                    Image(systemName: "lock.shield.fill")
                        .font(.system(size: 24))
                        .foregroundStyle(Theme.brewAmber)
                }

                VStack(alignment: .leading, spacing: 4) {
                    Text("需要管理员权限以继续操作")
                        .font(.system(size: 17.5, weight: .semibold))
                    Text("该系统级安装或控制命令需要通过 sudo 验证管理员身份")
                        .font(.system(size: 12.5))
                        .foregroundStyle(Theme.detail)
                }
                Spacer()
            }
            .padding(.bottom, 16)

            // Target package summary card
            HStack(spacing: 12) {
                SoftwareIcon(item: prompt.item, size: 38)
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text(prompt.item.name)
                            .font(.system(size: 13.5, weight: .semibold))
                            .lineLimit(1)
                        Text(prompt.item.source.displayName)
                            .font(.system(size: 10.5, weight: .medium))
                            .foregroundStyle(Theme.detail)
                            .padding(.horizontal, 6.5)
                            .padding(.vertical, 1.5)
                            .background(Theme.field, in: Capsule())
                    }
                    Text(preview)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(Theme.detail)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .help(preview)
                }
                Spacer()
            }
            .padding(12)
            .background(Theme.paper, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous).strokeBorder(Theme.edge, lineWidth: 0.8))
            .padding(.bottom, 16)

            VStack(alignment: .leading, spacing: 8) {
                Text("当前 macOS 账户密码（\(NSUserName())）")
                    .font(.system(size: 12.5, weight: .medium))
                    .foregroundStyle(Theme.ink)

                HStack(spacing: 8) {
                    Image(systemName: "key.fill")
                        .font(.system(size: 12.5))
                        .foregroundStyle(Theme.detail)
                    SecureField("请输入登录密码", text: $password)
                        .textFieldStyle(.plain)
                        .font(.system(size: 13.5))
                        .focused($fieldFocused)
                        .disabled(isValidating)
                        .onSubmit { triggerSubmit() }
                }
                .padding(.horizontal, 12)
                .frame(height: 36)
                .background(Theme.paper, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .strokeBorder(
                            errorMessage != nil ? Theme.dangerCoral : (fieldFocused ? Theme.accentBlue : Theme.edge),
                            lineWidth: fieldFocused || errorMessage != nil ? 1.5 : 1
                        )
                )

                if let errorMessage {
                    Label(errorMessage, systemImage: "exclamationmark.circle.fill")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(Theme.dangerCoral)
                        .padding(.top, 2)
                } else if prompt.isRetry {
                    Label("上一次授权校验未通过，请重新输入管理员密码", systemImage: "exclamationmark.triangle.fill")
                        .font(.system(size: 12))
                        .foregroundStyle(Theme.brewAmber)
                        .padding(.top, 2)
                }

                if prompt.allowsSessionRemember {
                    Toggle("本次队列内记住授权（仅存内存，完成立即清零）", isOn: $rememberForQueue)
                        .toggleStyle(.checkbox)
                        .font(.system(size: 12))
                        .foregroundStyle(Theme.detail)
                        .padding(.top, 4)
                } else {
                    Text("高敏感操作（.pkg / 覆写纳管 / 系统服务）要求单次独立授权，不缓存密码。")
                        .font(.system(size: 11.5))
                        .foregroundStyle(Theme.detail)
                        .padding(.top, 2)
                }
            }
            .padding(.bottom, 14)

            HStack(spacing: 7) {
                Image(systemName: "checkmark.shield")
                    .font(.system(size: 12))
                    .foregroundStyle(Theme.safeEmerald)
                Text("密码仅通过本机私有 0700 Socket 传递给本次 sudo，绝不落盘、不写入环境变量或日志。")
                    .font(.system(size: 11.5))
                    .foregroundStyle(Theme.detail)
            }
            .padding(10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Theme.safeEmerald.opacity(0.08), in: RoundedRectangle(cornerRadius: 10, style: .continuous))

            MacRule()
                .padding(.top, 16)

            HStack(spacing: 10) {
                if prompt.allowsTerminalFallback {
                    Button {
                        onOpenInTerminal()
                    } label: {
                        HStack(spacing: 4) {
                            Image(systemName: "terminal")
                                .font(.system(size: 11.5))
                            Text("在终端中升级 ↗")
                        }
                        .font(.system(size: 12, weight: .medium))
                    }
                    .buttonStyle(MacButtonStyle(.link))
                    .disabled(isValidating)
                }

                Spacer()

                Button("取消", action: onCancel)
                    .buttonStyle(MacButtonStyle(.secondary))
                    .keyboardShortcut(.cancelAction)
                    .disabled(isValidating)

                Button {
                    triggerSubmit()
                } label: {
                    HStack(spacing: 6) {
                        if isValidating { ProgressView().controlSize(.small) }
                        Text(isValidating ? "正在校验…" : "授权并继续")
                    }
                }
                .buttonStyle(MacButtonStyle(.primary))
                .keyboardShortcut(.defaultAction)
                .disabled(password.isEmpty || isValidating)
            }
            .padding(.top, 14)
        }
        .padding(.horizontal, 24)
        .padding(.top, 22)
        .padding(.bottom, 18)
        .frame(width: 510)
        .macSheetSurface()
        .interactiveDismissDisabled(isValidating)
        .overlay(alignment: .topTrailing) {
            MacIconButton("关闭", symbol: "xmark", style: .close, action: onCancel)
                .padding(14)
                .disabled(isValidating)
        }
        .onAppear {
            fieldFocused = true
        }
    }

    private func triggerSubmit() {
        guard !password.isEmpty, !isValidating else { return }
        let candidate = password
        isValidating = true
        errorMessage = nil

        Task { @MainActor in
            let result = await onSubmit(candidate, prompt.allowsSessionRemember && rememberForQueue)
            isValidating = false
            switch result {
            case .valid:
                password = ""
            case .incorrectPassword:
                password = ""
                errorMessage = "管理员密码不正确，请重新输入"
                fieldFocused = true
            case .notAdminAccount:
                password = ""
                errorMessage = "当前 macOS 账户没有管理员（sudo）权限，请切换管理员账户或改用终端升级"
                fieldFocused = true
            case .failed(let detail):
                errorMessage = detail
                fieldFocused = true
            }
        }
    }
}
