fn main() {
    hide_bundle_only_files();
    tauri_build::build()
}

/// `bundle.externalBin` (the native host) and `bundle.resources` (the
/// unpacked extension) are only for the installer, and only exist after
/// `scripts/bundle-extras.mjs` runs as `beforeBuildCommand`. tauri-build would
/// otherwise demand them for every `cargo build`/`cargo test`, and copy a stale
/// sidecar over the `hideos-native-host.exe` that cargo builds into the same
/// target folder. The bundler reads `tauri.conf.json` itself, so the
/// installer still gets both.
fn hide_bundle_only_files() {
    let mut patch: serde_json::Value = std::env::var("TAURI_CONFIG")
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .filter(serde_json::Value::is_object)
        .unwrap_or_else(|| serde_json::json!({}));
    if !patch["bundle"].is_object() {
        patch["bundle"] = serde_json::json!({});
    }
    // A merge patch: null removes the key.
    patch["bundle"]["externalBin"] = serde_json::Value::Null;
    patch["bundle"]["resources"] = serde_json::Value::Null;
    // SAFETY: the build script is single-threaded at this point.
    unsafe { std::env::set_var("TAURI_CONFIG", patch.to_string()) };
}
