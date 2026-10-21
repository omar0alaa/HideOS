// No webview commands: the app's Rust code calls the Kotlin side directly
// (`run_mobile_plugin`), so nothing here is reachable from JavaScript.
const COMMANDS: &[&str] = &[];

fn main() {
    tauri_plugin::Builder::new(COMMANDS)
        .android_path("android")
        .build();
}
