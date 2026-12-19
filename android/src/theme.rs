//! 深色「午夜极光」主题：配色、全局样式与自绘组件（渐变背景、进度环、头像、按钮等）。

use eframe::egui::{
    self, Align2, Color32, CornerRadius, FontFamily, FontId, Margin, Pos2, Rect, Response,
    RichText, Sense, Stroke, StrokeKind, TextStyle, Vec2,
};

// ----------------------------------------------------------------------
// 配色
// ----------------------------------------------------------------------

pub const BG_TOP: Color32 = Color32::from_rgb(0x0B, 0x13, 0x27);
pub const BG_BOTTOM: Color32 = Color32::from_rgb(0x05, 0x08, 0x13);
pub const BG: Color32 = Color32::from_rgb(0x08, 0x0E, 0x1C);
pub const CARD: Color32 = Color32::from_rgb(0x11, 0x1C, 0x32);
pub const CARD_HI: Color32 = Color32::from_rgb(0x16, 0x25, 0x40);
pub const FIELD: Color32 = Color32::from_rgb(0x0B, 0x14, 0x27);
pub const BORDER: Color32 = Color32::from_rgb(0x26, 0x38, 0x5A);
pub const BORDER_SOFT: Color32 = Color32::from_rgb(0x1B, 0x29, 0x44);
pub const CHIP_BG: Color32 = Color32::from_rgb(0x17, 0x2A, 0x45);
pub const TEXT: Color32 = Color32::from_rgb(0xF2, 0xF6, 0xFC);
pub const MUTED: Color32 = Color32::from_rgb(0x8E, 0x9F, 0xBD);
pub const FAINT: Color32 = Color32::from_rgb(0x5E, 0x70, 0x90);
pub const ACCENT: Color32 = Color32::from_rgb(0x52, 0xD7, 0xFF);
pub const ACCENT_BTN: Color32 = Color32::from_rgb(0x35, 0xC8, 0xF8);
pub const ACCENT_DARK: Color32 = Color32::from_rgb(0x04, 0x18, 0x28);
pub const ACCENT_SOFT: Color32 = Color32::from_rgb(0x15, 0x31, 0x4B);
pub const VIOLET: Color32 = Color32::from_rgb(0x8B, 0x9C, 0xFF);
pub const GREEN: Color32 = Color32::from_rgb(0x34, 0xD3, 0x99);
pub const YELLOW: Color32 = Color32::from_rgb(0xFB, 0xBF, 0x24);
pub const RED: Color32 = Color32::from_rgb(0xFB, 0x71, 0x85);
pub const TRACK: Color32 = Color32::from_rgb(0x1C, 0x2A, 0x45);
pub const GREEN_BG: Color32 = Color32::from_rgb(0x0D, 0x2B, 0x26);
pub const RED_BG: Color32 = Color32::from_rgb(0x36, 0x13, 0x1D);
pub const YELLOW_BG: Color32 = Color32::from_rgb(0x2E, 0x24, 0x0C);

/// 给颜色套一个不透明度。
pub fn alpha(c: Color32, a: u8) -> Color32 {
    Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), a)
}

// ----------------------------------------------------------------------
// 全局样式
// ----------------------------------------------------------------------

/// 应用深色主题与字体尺寸。
pub fn apply(ctx: &egui::Context) {
    let mut v = egui::Visuals::dark();
    v.panel_fill = Color32::TRANSPARENT;
    v.window_fill = CARD;
    v.window_stroke = Stroke::new(1.0, BORDER);
    v.override_text_color = Some(TEXT);
    v.extreme_bg_color = FIELD;
    v.text_edit_bg_color = Some(FIELD);
    v.faint_bg_color = CARD;
    v.hyperlink_color = ACCENT;
    v.selection.bg_fill = Color32::from_rgb(0x17, 0x45, 0x6B);
    v.selection.stroke = Stroke::new(1.0, TEXT);

    let radius = CornerRadius::same(12);
    for w in [
        &mut v.widgets.inactive,
        &mut v.widgets.hovered,
        &mut v.widgets.active,
        &mut v.widgets.open,
    ] {
        w.corner_radius = radius;
    }
    v.widgets.noninteractive.corner_radius = radius;

    // 文本框 / 下拉等输入控件
    v.widgets.inactive.bg_fill = FIELD;
    v.widgets.inactive.weak_bg_fill = FIELD;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0, BORDER_SOFT);
    v.widgets.inactive.fg_stroke = Stroke::new(1.0, TEXT);

    v.widgets.hovered.bg_fill = CARD_HI;
    v.widgets.hovered.weak_bg_fill = CARD_HI;
    v.widgets.hovered.bg_stroke = Stroke::new(1.0, BORDER);
    v.widgets.hovered.fg_stroke = Stroke::new(1.0, TEXT);

    v.widgets.active.bg_fill = Color32::from_rgb(0x10, 0x1D, 0x36);
    v.widgets.active.weak_bg_fill = Color32::from_rgb(0x10, 0x1D, 0x36);
    v.widgets.active.bg_stroke = Stroke::new(1.3, ACCENT);
    v.widgets.active.fg_stroke = Stroke::new(1.0, TEXT);

    v.widgets.noninteractive.bg_fill = CARD;
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER_SOFT);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, TEXT);

    ctx.set_theme(egui::ThemePreference::Dark);
    ctx.set_visuals_of(egui::Theme::Dark, v);

    ctx.all_styles_mut(|style| {
        style.spacing.item_spacing = Vec2::new(10.0, 10.0);
        style.spacing.button_padding = Vec2::new(14.0, 9.0);
        style.spacing.interact_size.y = 42.0;
        style.text_styles = [
            (
                TextStyle::Heading,
                FontId::new(24.0, FontFamily::Proportional),
            ),
            (TextStyle::Body, FontId::new(15.0, FontFamily::Proportional)),
            (
                TextStyle::Button,
                FontId::new(15.0, FontFamily::Proportional),
            ),
            (
                TextStyle::Small,
                FontId::new(12.5, FontFamily::Proportional),
            ),
            (
                TextStyle::Monospace,
                FontId::new(14.5, FontFamily::Monospace),
            ),
        ]
        .into();
    });
}

// ----------------------------------------------------------------------
// 背景与容器
// ----------------------------------------------------------------------

/// 在整屏上绘制渐变背景与柔和的极光光晕（需在内容之前调用）。
pub fn paint_background(ui: &egui::Ui) {
    let rect = ui.ctx().content_rect();
    let painter = ui.painter_at(rect);

    // 纵向渐变（三段）
    let mut mesh = egui::Mesh::default();
    let rows = [
        (0.0_f32, BG_TOP),
        (0.55_f32, Color32::from_rgb(0x08, 0x0D, 0x1B)),
        (1.0_f32, BG_BOTTOM),
    ];
    let mut prev: Option<[u32; 2]> = None;
    for (t, col) in rows {
        let y = rect.top() + rect.height() * t;
        let i = mesh.vertices.len() as u32;
        mesh.colored_vertex(Pos2::new(rect.left(), y), col);
        mesh.colored_vertex(Pos2::new(rect.right(), y), col);
        let cur = [i, i + 1];
        if let Some(p) = prev {
            mesh.add_triangle(p[0], p[1], cur[0]);
            mesh.add_triangle(p[1], cur[1], cur[0]);
        }
        prev = Some(cur);
    }
    painter.add(egui::Shape::mesh(mesh));

    // 光晕：右上青色、左侧靛紫、底部微弱蓝
    glow(
        &painter,
        Pos2::new(rect.right() - 30.0, rect.top() + 10.0),
        300.0,
        Color32::from_rgb(0x22, 0xB8, 0xF0),
        0.20,
    );
    glow(
        &painter,
        Pos2::new(rect.left() - 10.0, rect.top() + rect.height() * 0.30),
        280.0,
        Color32::from_rgb(0x5B, 0x5B, 0xF0),
        0.14,
    );
    glow(
        &painter,
        Pos2::new(rect.center().x, rect.bottom() + 40.0),
        340.0,
        Color32::from_rgb(0x1E, 0x64, 0xC8),
        0.10,
    );
}

/// 由多层半透明同心圆叠加出的径向光晕。
fn glow(painter: &egui::Painter, center: Pos2, radius: f32, color: Color32, strength: f32) {
    const STEPS: usize = 24;
    let each = strength / STEPS as f32;
    for i in 1..=STEPS {
        let t = i as f32 / STEPS as f32;
        let r = radius * t;
        let a = (each * 255.0).clamp(1.0, 255.0) as u8;
        painter.circle_filled(center, r, alpha(color, a));
    }
}

/// 卡片容器：圆角 22、深蓝底、细边框。
pub fn card_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(CARD)
        .stroke(Stroke::new(1.0, BORDER_SOFT))
        .corner_radius(CornerRadius::same(22))
        .inner_margin(Margin::same(16))
}

/// 小徽标（例如发行方标签）：按文字宽度精确自绘，避免 Wrap 布局问题。
pub fn chip(ui: &mut egui::Ui, text: &str, fg: Color32, bg: Color32) {
    let font = FontId::new(10.5, FontFamily::Proportional);
    let galley = ui
        .painter()
        .layout_no_wrap(text.to_owned(), font.clone(), fg);
    let size = Vec2::new(galley.size().x + 15.0, 20.0);
    let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, CornerRadius::same(7), bg);
    p.text(rect.center(), Align2::CENTER_CENTER, text, font, fg);
}

/// 令牌卡片内的紧凑徽标（更小的字号与高度）。
pub fn chip_compact(ui: &mut egui::Ui, text: &str, fg: Color32, bg: Color32) {
    let font = FontId::new(9.5, FontFamily::Proportional);
    let galley = ui
        .painter()
        .layout_no_wrap(text.to_owned(), font.clone(), fg);
    let size = Vec2::new(galley.size().x + 10.0, 16.0);
    let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, CornerRadius::same(6), bg);
    p.text(rect.center(), Align2::CENTER_CENTER, text, font, fg);
}

/// 带文字的细分隔线。
pub fn divider_text(ui: &mut egui::Ui, text: &str) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 8.0;
        let total = ui.available_width();
        let tw = ui
            .painter()
            .layout_no_wrap(
                text.to_owned(),
                FontId::new(11.5, FontFamily::Proportional),
                FAINT,
            )
            .size()
            .x;
        let line_w = ((total - tw - 16.0) * 0.5).max(0.0);
        let (r1, _) = ui.allocate_exact_size(Vec2::new(line_w, 16.0), Sense::hover());
        ui.painter()
            .hline(r1.x_range(), r1.center().y, Stroke::new(1.0, BORDER_SOFT));
        ui.label(RichText::new(text).size(11.5).color(FAINT));
        let (r2, _) = ui.allocate_exact_size(Vec2::new(line_w, 16.0), Sense::hover());
        ui.painter()
            .hline(r2.x_range(), r2.center().y, Stroke::new(1.0, BORDER_SOFT));
    });
}

/// 提示条（信息 / 错误 / 警告 / 成功）。
pub enum Banner {
    Info,
    Error,
    Warn,
    Ok,
}

/// 圆角提示条，占满可用宽度。
pub fn banner(ui: &mut egui::Ui, text: &str, kind: Banner) {
    let (fg, bg, bd) = match kind {
        Banner::Info => (ACCENT, alpha(ACCENT, 16), alpha(ACCENT, 64)),
        Banner::Error => (RED, alpha(RED, 18), alpha(RED, 72)),
        Banner::Warn => (YELLOW, alpha(YELLOW, 14), alpha(YELLOW, 60)),
        Banner::Ok => (GREEN, alpha(GREEN, 16), alpha(GREEN, 64)),
    };
    egui::Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0, bd))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::symmetric(12, 9))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(text).size(12.5).color(fg));
        });
}

// ----------------------------------------------------------------------
// 品牌标识与头像
// ----------------------------------------------------------------------

/// 应用内嵌的启动图标（与 APK 图标同一母版，256×256 RGBA，见 `tools/make_icon.py`）。
const BRAND_ICON_DIM: usize = 256;
static BRAND_ICON_RGBA: &[u8] = include_bytes!("brand_icon_256.rgba");

/// 首次使用时把内嵌图标上传为纹理，之后复用缓存句柄。
fn brand_texture(ctx: &egui::Context) -> egui::TextureHandle {
    let id = egui::Id::unique("aurora-brand-mark-texture");
    if let Some(tex) = ctx.data(|d| d.get_temp::<egui::TextureHandle>(id)) {
        return tex;
    }
    // 先加载纹理再写缓存：load_texture 内部也会访问 ctx 数据，不能在 data_mut 闭包里调用
    let img =
        egui::ColorImage::from_rgba_unmultiplied([BRAND_ICON_DIM, BRAND_ICON_DIM], BRAND_ICON_RGBA);
    let tex = ctx.load_texture("aurora-brand-mark", img, egui::TextureOptions::LINEAR);
    ctx.data_mut(|d| d.insert_temp(id, tex.clone()));
    tex
}

/// 绘制应用标识：直接使用与 APK 启动图标相同的图像资源，保证主界面与桌面图标一致。
pub fn brand_mark(ui: &mut egui::Ui, size: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    paint_brand(ui, rect.center(), size);
}

/// 以指定中心与边长绘制品牌图标（不占用布局空间），供手工对齐的顶部栏使用。
pub fn paint_brand(ui: &egui::Ui, center: Pos2, size: f32) {
    let tex = brand_texture(ui.ctx());
    ui.painter().image(
        tex.id(),
        Rect::from_center_size(center, Vec2::splat(size)),
        Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
        Color32::WHITE,
    );
}

// ----------------------------------------------------------------------
// 进度环
// ----------------------------------------------------------------------

/// 圆形倒计时进度环：外圈剩余比例 + 中心秒数。
pub fn timer_ring(ui: &mut egui::Ui, frac: f32, seconds: u64, color: Color32, size: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    paint_ring(ui.painter(), rect.center(), frac, seconds, color, size);
}

/// 供自由布局调用的进度环绘制。
pub fn paint_ring(
    painter: &egui::Painter,
    center: Pos2,
    frac: f32,
    seconds: u64,
    color: Color32,
    size: f32,
) {
    let sw = (size * 0.125).clamp(2.2, 4.5);
    let r = size * 0.5 - sw * 0.5 - 1.0;
    painter.circle_filled(center, size * 0.5, alpha(color, 14));
    painter.circle_stroke(center, r, Stroke::new(sw, TRACK));
    let frac = frac.clamp(0.0, 1.0);
    if frac > 0.004 {
        let start = -std::f32::consts::FRAC_PI_2;
        let sweep = std::f32::consts::TAU * frac;
        let segs = ((48.0 * frac).ceil() as usize).max(2);
        let mut pts = Vec::with_capacity(segs + 1);
        for i in 0..=segs {
            let a = start + sweep * i as f32 / segs as f32;
            pts.push(center + Vec2::new(a.cos(), a.sin()) * r);
        }
        painter.add(egui::Shape::line(pts, Stroke::new(sw, color)));
        // 圆头端点
        let p0 = center + Vec2::new(start.cos(), start.sin()) * r;
        painter.circle_filled(p0, sw * 0.5, color);
        let a1 = start + sweep;
        let p1 = center + Vec2::new(a1.cos(), a1.sin()) * r;
        painter.circle_filled(p1, sw * 0.5, color);
    }
    painter.text(
        center,
        Align2::CENTER_CENTER,
        format!("{seconds}"),
        FontId::new((size * 0.34).max(9.5), FontFamily::Monospace),
        color,
    );
}

// ----------------------------------------------------------------------
// 按钮
// ----------------------------------------------------------------------

/// 按钮配色方案。
#[derive(Clone, Copy)]
pub struct Btn {
    pub fill: Color32,
    pub hover: Color32,
    pub press: Color32,
    pub fg: Color32,
    pub stroke: Option<Color32>,
    pub glow: Option<Color32>,
}

impl Btn {
    /// 主操作：亮青色实心按钮。
    pub fn primary() -> Self {
        Self {
            fill: ACCENT_BTN,
            hover: Color32::from_rgb(0x66, 0xDC, 0xFF),
            press: Color32::from_rgb(0x1E, 0xA8, 0xDD),
            fg: ACCENT_DARK,
            stroke: None,
            glow: Some(ACCENT_BTN),
        }
    }
    /// 次操作：深色底 + 细边框。
    pub fn secondary() -> Self {
        Self {
            fill: Color32::from_rgb(0x15, 0x24, 0x3F),
            hover: Color32::from_rgb(0x1C, 0x31, 0x53),
            press: Color32::from_rgb(0x0F, 0x1A, 0x30),
            fg: TEXT,
            stroke: Some(BORDER),
            glow: None,
        }
    }
    /// 弱操作：透明底，悬停时才出现底色。
    pub fn ghost() -> Self {
        Self {
            fill: Color32::TRANSPARENT,
            hover: alpha(Color32::WHITE, 12),
            press: alpha(Color32::WHITE, 22),
            fg: MUTED,
            stroke: None,
            glow: None,
        }
    }
    /// 柔和强调：淡青底 + 青色文字。
    pub fn soft() -> Self {
        Self {
            fill: alpha(ACCENT, 14),
            hover: alpha(ACCENT, 26),
            press: alpha(ACCENT, 38),
            fg: ACCENT,
            stroke: Some(alpha(ACCENT, 62)),
            glow: None,
        }
    }
    /// 危险操作：淡红底 + 红字。
    pub fn danger() -> Self {
        Self {
            fill: RED_BG,
            hover: Color32::from_rgb(0x46, 0x19, 0x26),
            press: Color32::from_rgb(0x2A, 0x0E, 0x17),
            fg: RED,
            stroke: Some(alpha(RED, 150)),
            glow: None,
        }
    }
    /// 不可用状态。
    pub fn disabled() -> Self {
        Self {
            fill: FIELD,
            hover: FIELD,
            press: FIELD,
            fg: FAINT,
            stroke: Some(BORDER_SOFT),
            glow: None,
        }
    }
    pub fn with_fg(mut self, fg: Color32) -> Self {
        self.fg = fg;
        self
    }
}

/// 自绘圆角按钮。
///
/// `min_size.x`：`< 0` 表示占满可用宽度；`0` 表示按文字自适应宽度；`> 0` 为最小宽度。
pub fn button(
    ui: &mut egui::Ui,
    label: &str,
    font_size: f32,
    min_size: Vec2,
    style: Btn,
) -> Response {
    button_enabled(ui, label, font_size, min_size, style, true)
}

/// 带可用状态的按钮。
pub fn button_enabled(
    ui: &mut egui::Ui,
    label: &str,
    font_size: f32,
    min_size: Vec2,
    style: Btn,
    enabled: bool,
) -> Response {
    let style = if enabled { style } else { Btn::disabled() };
    let galley = ui.painter().layout_no_wrap(
        label.to_owned(),
        FontId::new(font_size, FontFamily::Proportional),
        style.fg,
    );
    let pad_x = if font_size <= 12.0 { 10.0 } else { 15.0 };
    let width = if min_size.x < 0.0 {
        ui.available_width()
    } else if min_size.x > 0.0 {
        min_size.x.max(galley.size().x + pad_x * 2.0)
    } else {
        galley.size().x + pad_x * 2.0
    };
    let vpad = if font_size <= 12.0 { 6.0 } else { 14.0 };
    let height = min_size.y.max(galley.size().y + vpad).max(22.0);
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), sense);
    if !ui.is_rect_visible(rect) {
        return resp;
    }

    let hover_t = if enabled {
        ui.ctx()
            .animate_bool_with_time(resp.id.with("hover"), resp.hovered(), 0.12)
    } else {
        0.0
    };
    let pressed = enabled && resp.is_pointer_button_down_on();
    let radius = CornerRadius::same((height * 0.5).min(16.0) as u8);
    let draw_rect = if pressed {
        rect.translate(Vec2::new(0.0, 1.0))
    } else {
        rect
    };
    let painter = ui.painter();

    // 主按钮的柔光
    if let Some(glow) = style.glow {
        if enabled {
            let g = 0.3 + 0.7 * hover_t;
            painter.rect_filled(
                draw_rect.expand(3.0),
                CornerRadius::same(radius.nw.saturating_add(3)),
                alpha(glow, (14.0 * g) as u8),
            );
            painter.rect_filled(
                draw_rect.expand(1.5),
                CornerRadius::same(radius.nw.saturating_add(2)),
                alpha(glow, (24.0 * g) as u8),
            );
        }
    }

    let fill = if pressed {
        style.press
    } else if hover_t > 0.5 {
        style.hover
    } else {
        style.fill
    };
    painter.rect_filled(draw_rect, radius, fill);
    if let Some(stroke) = style.stroke {
        painter.rect_stroke(
            draw_rect,
            radius,
            Stroke::new(1.0, stroke),
            StrokeKind::Inside,
        );
    }
    // 顶部高光细线
    if style.glow.is_some() && enabled {
        let x0 = draw_rect.left() + radius.nw.max(8) as f32;
        let x1 = draw_rect.right() - radius.ne.max(8) as f32;
        painter.line_segment(
            [
                Pos2::new(x0, draw_rect.top() + 0.75),
                Pos2::new(x1, draw_rect.top() + 0.75),
            ],
            Stroke::new(1.0, Color32::from_rgba_unmultiplied(255, 255, 255, 70)),
        );
    }

    painter.text(
        draw_rect.center(),
        Align2::CENTER_CENTER,
        label,
        FontId::new(font_size, FontFamily::Proportional),
        style.fg,
    );
    resp
}

/// 纯图标按钮类型（设置齿轮 / 添加加号）。
#[derive(Clone, Copy)]
pub enum IconKind {
    Gear,
    Plus,
}

/// 自绘圆角方形纯图标按钮，配色、悬停/按压反馈与 `button` 保持一致。
pub fn icon_button(ui: &mut egui::Ui, kind: IconKind, style: Btn, size: f32) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::click());
    if !ui.is_rect_visible(rect) {
        return resp;
    }
    let hover_t = ui
        .ctx()
        .animate_bool_with_time(resp.id.with("hover"), resp.hovered(), 0.12);
    let pressed = resp.is_pointer_button_down_on();
    let radius = CornerRadius::same((size * 0.5).min(16.0) as u8);
    let draw_rect = if pressed {
        rect.translate(Vec2::new(0.0, 1.0))
    } else {
        rect
    };
    let painter = ui.painter();

    if let Some(glow) = style.glow {
        let g = 0.3 + 0.7 * hover_t;
        painter.rect_filled(
            draw_rect.expand(3.0),
            CornerRadius::same(radius.nw.saturating_add(3)),
            alpha(glow, (14.0 * g) as u8),
        );
        painter.rect_filled(
            draw_rect.expand(1.5),
            CornerRadius::same(radius.nw.saturating_add(2)),
            alpha(glow, (24.0 * g) as u8),
        );
    }
    let fill = if pressed {
        style.press
    } else if hover_t > 0.5 {
        style.hover
    } else {
        style.fill
    };
    painter.rect_filled(draw_rect, radius, fill);
    if let Some(stroke) = style.stroke {
        painter.rect_stroke(
            draw_rect,
            radius,
            Stroke::new(1.0, stroke),
            StrokeKind::Inside,
        );
    }
    if style.glow.is_some() {
        let x0 = draw_rect.left() + radius.nw.max(8) as f32;
        let x1 = draw_rect.right() - radius.ne.max(8) as f32;
        painter.line_segment(
            [
                Pos2::new(x0, draw_rect.top() + 0.75),
                Pos2::new(x1, draw_rect.top() + 0.75),
            ],
            Stroke::new(1.0, Color32::from_rgba_unmultiplied(255, 255, 255, 70)),
        );
    }

    let c = draw_rect.center();
    let fg = style.fg;
    match kind {
        IconKind::Plus => {
            let len = size * 0.44;
            let th = (size * 0.075).max(2.0);
            let r = CornerRadius::same((th * 0.5).round() as u8);
            painter.rect_filled(Rect::from_center_size(c, Vec2::new(len, th)), r, fg);
            painter.rect_filled(Rect::from_center_size(c, Vec2::new(th, len)), r, fg);
        }
        IconKind::Gear => {
            let body_r = size * 0.155;
            let th = (size * 0.062).max(1.8);
            let tooth_w = (size * 0.115).max(2.4);
            let inner = body_r * 0.72;
            let outer = size * 0.245;
            for i in 0..8 {
                let a = i as f32 * std::f32::consts::TAU / 8.0 + std::f32::consts::FRAC_PI_8;
                let dir = Vec2::angled(a);
                painter.line_segment([c + dir * inner, c + dir * outer], Stroke::new(tooth_w, fg));
            }
            painter.circle_stroke(c, body_r, Stroke::new(th, fg));
        }
    }
    resp
}

/// 胶囊选项按钮（单选），返回是否被点击。
pub fn choice(ui: &mut egui::Ui, label: &str, selected: bool) -> bool {
    let font_size = 13.0;
    let galley = ui.painter().layout_no_wrap(
        label.to_owned(),
        FontId::new(font_size, FontFamily::Proportional),
        MUTED,
    );
    let size = Vec2::new(galley.size().x + 26.0, 34.0);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    let hovered = resp.hovered();
    let (fill, stroke, fg) = if selected {
        (
            alpha(ACCENT, 32),
            Stroke::new(1.0, alpha(ACCENT, 180)),
            ACCENT,
        )
    } else if hovered {
        (CARD_HI, Stroke::new(1.0, BORDER), TEXT)
    } else {
        (FIELD, Stroke::new(1.0, BORDER_SOFT), MUTED)
    };
    let p = ui.painter();
    p.rect_filled(rect, CornerRadius::same(11), fill);
    p.rect_stroke(rect, CornerRadius::same(11), stroke, StrokeKind::Inside);
    p.text(
        rect.center(),
        Align2::CENTER_CENTER,
        label,
        FontId::new(font_size, FontFamily::Proportional),
        fg,
    );
    resp.clicked()
}

/// 顶部标签页按钮（等宽），返回是否被点击。
pub fn tab(ui: &mut egui::Ui, label: &str, selected: bool, width: f32) -> bool {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 40.0), Sense::click());
    let hovered = resp.hovered();
    let p = ui.painter();
    let radius = CornerRadius::same(13);
    if selected {
        // 选中：亮青实心 + 柔光
        p.rect_filled(
            rect.expand(2.0),
            CornerRadius::same(15),
            alpha(ACCENT_BTN, 20),
        );
        p.rect_filled(rect, radius, ACCENT_BTN);
        p.line_segment(
            [
                Pos2::new(rect.left() + 12.0, rect.top() + 0.75),
                Pos2::new(rect.right() - 12.0, rect.top() + 0.75),
            ],
            Stroke::new(1.0, Color32::from_rgba_unmultiplied(255, 255, 255, 70)),
        );
    } else {
        p.rect_filled(
            rect,
            radius,
            if hovered { CARD_HI } else { alpha(FIELD, 200) },
        );
        p.rect_stroke(
            rect,
            radius,
            Stroke::new(1.0, if hovered { BORDER } else { BORDER_SOFT }),
            StrokeKind::Inside,
        );
    }
    p.text(
        rect.center(),
        Align2::CENTER_CENTER,
        label,
        FontId::new(13.5, FontFamily::Proportional),
        if selected {
            ACCENT_DARK
        } else if hovered {
            TEXT
        } else {
            MUTED
        },
    );
    resp.clicked()
}
