//! 中文字体：嵌入 Noto Sans SC 子集（SIL OFL 1.1），确保各设备显示一致。

use std::sync::Arc;

use eframe::egui::{self, FontData, FontDefinitions, FontFamily};

/// 子集化的 Noto Sans SC（包含 ASCII、常用标点与 GB2312 汉字）。
const NOTO_SC: &[u8] = include_bytes!("../assets/NotoSansSC-subset.otf");

pub fn install(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    fonts.font_data.insert(
        "noto_sc".to_owned(),
        Arc::new(FontData::from_static(NOTO_SC)),
    );
    fonts
        .families
        .entry(FontFamily::Proportional)
        .or_default()
        .insert(0, "noto_sc".to_owned());
    fonts
        .families
        .entry(FontFamily::Monospace)
        .or_default()
        .push("noto_sc".to_owned());
    ctx.set_fonts(fonts);
}
