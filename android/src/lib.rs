pub mod app;
pub mod biometric;
#[cfg(target_os = "android")]
pub mod clipboard;
pub mod filepick;
pub mod fonts;
pub mod scanner;
pub mod theme;

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub fn android_main(app: android_activity::AndroidApp) {
    use std::path::PathBuf;

    let vault_path = app
        .internal_data_path()
        .unwrap_or_else(|| PathBuf::from("/data/local/tmp"))
        .join("vault.json");

    let options = eframe::NativeOptions {
        android_app: Some(app.clone()),
        renderer: eframe::Renderer::Glow,
        ..Default::default()
    };
    let platform_app = app.clone();
    if let Err(err) = eframe::run_native(
        "极光令牌",
        options,
        Box::new(move |cc| {
            Ok(Box::new(app::OtpApp::new(
                cc,
                vault_path,
                Some(platform_app),
            )))
        }),
    ) {
        eprintln!("eframe error: {err}");
    }
}
