//! 扫描用户级与系统级 Audio Units、VST 与 VST3 音频插件目录并提取包元信息。

use omm_domain::ExtensionCategory;

use crate::system_plugins::{
    ExtensionScanRoots, PluginDirSpec, PluginScanOutput, scan_specs_in_roots,
};

pub(crate) const AUDIO_PLUGIN_SPECS: &[PluginDirSpec] = &[
    // Audio Units、VST 与 VST3 音频插件目录扫描规格表
    PluginDirSpec {
        relative_subdir: "Audio/Plug-Ins/Components",
        category: ExtensionCategory::AudioPlugin,
        extensions: &["component"],
        extension_point: Some("Audio Unit"),
    },
    PluginDirSpec {
        relative_subdir: "Audio/Plug-Ins/VST",
        category: ExtensionCategory::AudioPlugin,
        extensions: &["vst"],
        extension_point: Some("VST"),
    },
    PluginDirSpec {
        relative_subdir: "Audio/Plug-Ins/VST3",
        category: ExtensionCategory::AudioPlugin,
        extensions: &["vst3"],
        extension_point: Some("VST3"),
    },
    PluginDirSpec {
        relative_subdir: "Audio/Plug-Ins/CLAP",
        category: ExtensionCategory::AudioPlugin,
        extensions: &["clap"],
        extension_point: Some("CLAP"),
    },
];

/// 扫描注入根目录下的用户级与系统级 Audio Units、VST 与 VST3 音频插件。
pub fn scan_audio_plugins_in_roots(roots: &ExtensionScanRoots) -> PluginScanOutput {
    scan_specs_in_roots(roots, AUDIO_PLUGIN_SPECS)
}
