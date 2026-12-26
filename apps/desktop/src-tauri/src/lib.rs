//! Tauri v2 Studio shell for Symbiosis.
//!
//! Security boundary: this UI process communicates with `symbiosis-broker` exclusively
//! over the authenticated `127.0.0.1` loopback API and cannot mint `ReviewApproval`
//! tokens or invoke raw OS input drivers.

#[tauri::command]
fn studio_metadata() -> serde_json::Value {
    serde_json::json!({
        "app": "Symbiosis Studio",
        "version": env!("CARGO_PKG_VERSION"),
        "loopback_only": true,
        "can_forge_approval": false
    })
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![studio_metadata])
        .run(tauri::generate_context!())
        .expect("error while running Symbiosis Studio");
}
