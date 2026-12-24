//! 提供 UniFFI 跨语言绑定代码生成的命令行入口。

/// 启动 UniFFI 绑定生成器主流程。
fn main() {
    uniffi::uniffi_bindgen_main();
}
