//! OTPVault 应用界面与状态机（egui）。

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, FontFamily, FontId, Frame, Id, Layout, Margin,
    Pos2, Rect, Response, RichText, ScrollArea, Sense, Stroke, StrokeKind, TextEdit, UiBuilder,
    Vec2,
};
use otpvault_core::import::{self, EncryptedImport, ImportBatch, ImportOutcome};
use otpvault_core::otp::Kind;
use otpvault_core::vault::{Token, TokenCode, Vault};
use zeroize::Zeroizing;

use crate::biometric::{self, BioResult};
use crate::filepick::{self, PickResult};
use crate::scanner::{self, ScanEvent, Scanner};
use crate::theme;

/// 「选择文件」导入时的最大文件体积
const MAX_IMPORT_BYTES: usize = 4 * 1024 * 1024;

#[cfg(target_os = "android")]
pub type PlatformApp = android_activity::AndroidApp;
#[cfg(not(target_os = "android"))]
pub type PlatformApp = ();

#[derive(PartialEq, Eq, Clone, Copy)]
enum Screen {
    /// 首次使用：设置主密码
    Setup,
    /// 保险库已存在：输入主密码解锁
    Locked,
    /// 已解锁
    Unlocked,
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum View {
    List,
    /// 输入激活码 / 导入第三方备份
    ImportUri,
    Scan,
    Settings,
}

/// 底部弹出面板中的图标 / 动作类型。
#[derive(Clone, Copy, PartialEq, Eq)]
enum SheetOption {
    Scan,
    Key,
    Password,
    Export,
    Fingerprint,
    Lock,
}

/// 设置页中点击条目后在底部弹出的面板。
#[derive(Clone, Copy, PartialEq, Eq)]
enum SettingsSheet {
    ChangePassword,
    Export,
    LockConfirm,
    Biometric,
}

/// 正在等待结果的指纹验证用途。
#[derive(Clone, Copy, PartialEq, Eq)]
enum BioAction {
    /// 在设置页验证指纹并加密保存主密码
    Enable,
    /// 在锁定页验证指纹并解锁
    Unlock,
}

/// 扫码会话：持有后台相机扫描线程、预览纹理与状态。
struct ScanSession {
    scanner: Option<Scanner>,
    /// 正在等待用户授权相机权限
    waiting_permission: bool,
    /// 会话创建时间（用于等待权限超时）
    created: Instant,
    texture: Option<egui::TextureHandle>,
    error: Option<String>,
}

struct Unlocked {
    vault: Vault,
    /// 持有主密码用于保存时重新加密（Zeroizing：释放时清零）
    password: Zeroizing<String>,
}

struct Toast {
    text: String,
    error: bool,
    at: Instant,
}

#[derive(Clone, Default)]
struct AddForm {
    uri_text: String,
    /// 第三方加密备份（Aegis / 2FAS / andOTP）的解密密码
    import_password: String,
    error: Option<String>,
    info: Option<String>,
}

enum ListAction {
    Hotp(usize),
    Delete(usize),
}

pub struct OtpApp {
    #[allow(dead_code)]
    ctx: egui::Context,
    vault_path: PathBuf,
    #[allow(dead_code)]
    platform: Option<PlatformApp>,
    screen: Screen,
    vault: Option<Unlocked>,
    view: View,
    pw1: String,
    pw2: String,
    pw: String,
    auth_error: Option<String>,
    form: AddForm,
    toast: Option<Toast>,
    pending_delete: Option<((String, String), Instant)>,
    /// 每个 HOTP 令牌最近一次生成的结果：(计数器, 未分组验证码, 分组验证码)
    hotp_last: HashMap<(String, String), (u64, String, String)>,
    scan: Option<ScanSession>,
    /// 已识别但尚未解密的第三方加密备份
    encrypted_import: Option<EncryptedImport>,
    /// 已发起「选择文件」的时间（用于轮询系统选择器结果与超时）
    file_pick_started: Option<Instant>,
    /// 「添加」底部弹出面板是否打开
    add_sheet: bool,
    /// 「添加」面板开始上滑的时间（用于自底部缓慢升起的缓动动画）
    add_sheet_at: Instant,
    /// 设置页当前打开的子面板
    settings_sheet: Option<SettingsSheet>,
    /// 设置子面板开始上滑的时间
    settings_sheet_at: Instant,
    /// 设置页：修改主密码表单
    settings_old: String,
    settings_new: String,
    settings_new2: String,
    settings_error: Option<String>,
    settings_info: Option<String>,
    /// 指纹解锁：加密保存主密码的文件路径与状态
    bio_path: PathBuf,
    bio_enabled: bool,
    bio_available: bool,
    bio_supported: bool,
    bio_pending: Option<BioAction>,
    bio_error: Option<String>,
}

impl OtpApp {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        vault_path: PathBuf,
        platform: Option<PlatformApp>,
    ) -> Self {
        crate::fonts::install(&cc.egui_ctx);
        theme::apply(&cc.egui_ctx);
        let screen = if vault_path.exists() {
            Screen::Locked
        } else {
            Screen::Setup
        };
        let bio_path = vault_path.with_file_name("bio.json");
        let bio_enabled = biometric::is_enabled(&bio_path);
        let (bio_supported, bio_available) = match &platform {
            Some(app) => (biometric::supported(app), biometric::available(app)),
            None => (false, false),
        };
        Self {
            ctx: cc.egui_ctx.clone(),
            vault_path,
            platform,
            screen,
            vault: None,
            view: View::List,
            pw1: String::new(),
            pw2: String::new(),
            pw: String::new(),
            auth_error: None,
            form: AddForm::default(),
            toast: None,
            pending_delete: None,
            hotp_last: HashMap::new(),
            scan: None,
            encrypted_import: None,
            file_pick_started: None,
            add_sheet: false,
            add_sheet_at: Instant::now(),
            settings_sheet: None,
            settings_sheet_at: Instant::now(),
            settings_old: String::new(),
            settings_new: String::new(),
            settings_new2: String::new(),
            settings_error: None,
            settings_info: None,
            bio_path,
            bio_enabled,
            bio_available,
            bio_supported,
            bio_pending: None,
            bio_error: None,
        }
    }

    /// 清除第三方导入的临时状态（加密备份、文件选择等待）。
    fn clear_import_pending(&mut self) {
        self.encrypted_import = None;
        self.file_pick_started = None;
    }

    /// 清空设置页（修改主密码）的输入与提示。
    fn clear_settings(&mut self) {
        self.settings_old.clear();
        self.settings_new.clear();
        self.settings_new2.clear();
        self.settings_error = None;
        self.settings_info = None;
    }

    // ------------------------------------------------------------------
    // 状态操作
    // ------------------------------------------------------------------

    fn set_toast(&mut self, text: impl Into<String>, error: bool) {
        self.toast = Some(Toast {
            text: text.into(),
            error,
            at: Instant::now(),
        });
    }

    /// 写入系统剪贴板。
    fn write_clipboard(&self, text: &str) -> Result<(), String> {
        #[cfg(target_os = "android")]
        {
            if let Some(app) = &self.platform {
                return crate::clipboard::copy(app, text);
            }
            let _ = text;
            Err("没有可用的 Android 应用上下文".to_string())
        }
        #[cfg(not(target_os = "android"))]
        {
            self.ctx.copy_text(text.to_string());
            Ok(())
        }
    }

    fn copy_with_toast(&mut self, text: &str, message: impl Into<String>) {
        match self.write_clipboard(text) {
            Ok(()) => self.set_toast(message, false),
            Err(e) => self.set_toast(format!("复制失败：{e}"), true),
        }
    }

    fn do_setup(&mut self) {
        let pw = std::mem::take(&mut self.pw1);
        let pw2 = std::mem::take(&mut self.pw2);
        if pw.chars().count() < 8 {
            self.auth_error = Some("主密码至少需要 8 个字符".to_string());
            self.pw1 = pw;
            self.pw2 = pw2;
            return;
        }
        if pw != pw2 {
            self.auth_error = Some("两次输入的密码不一致".to_string());
            self.pw1 = pw;
            self.pw2 = pw2;
            return;
        }
        if let Err(e) = Vault::init(&self.vault_path, &pw) {
            self.auth_error = Some(format!("创建保险库失败: {e}"));
            return;
        }
        match Vault::open(&self.vault_path, &pw) {
            Ok(vault) => {
                self.vault = Some(Unlocked {
                    vault,
                    password: Zeroizing::new(pw),
                });
                self.auth_error = None;
                self.screen = Screen::Unlocked;
                self.view = View::List;
                self.set_toast("保险库已创建，欢迎使用极光令牌", false);
            }
            Err(e) => self.auth_error = Some(format!("{e}")),
        }
    }

    fn do_unlock(&mut self) {
        let pw = std::mem::take(&mut self.pw);
        if pw.is_empty() {
            self.auth_error = Some("请输入主密码".to_string());
            return;
        }
        match Vault::open(&self.vault_path, &pw) {
            Ok(vault) => {
                self.vault = Some(Unlocked {
                    vault,
                    password: Zeroizing::new(pw),
                });
                self.auth_error = None;
                self.screen = Screen::Unlocked;
                self.view = View::List;
            }
            Err(e) => {
                self.auth_error = Some(format!("{e}"));
                self.pw.clear();
            }
        }
    }

    fn lock(&mut self) {
        self.scan = None;
        self.clear_import_pending();
        self.vault = None;
        self.view = View::List;
        self.form = AddForm::default();
        self.pw.clear();
        self.pw1.clear();
        self.pw2.clear();
        self.auth_error = None;
        self.pending_delete = None;
        self.add_sheet = false;
        self.settings_sheet = None;
        self.bio_pending = None;
        self.bio_error = None;
        self.clear_settings();
        if let Some(app) = &self.platform {
            self.bio_available = biometric::available(app);
            self.bio_supported = biometric::supported(app);
        }
        self.screen = Screen::Locked;
    }

    fn open_sheet(&mut self) {
        self.pending_delete = None;
        self.add_sheet = true;
        self.add_sheet_at = Instant::now();
    }

    /// 处理底部「添加」面板里选择的入口。
    fn apply_sheet_action(&mut self, action: SheetOption) {
        self.add_sheet = false;
        self.form = AddForm::default();
        self.clear_import_pending();
        self.scan = None;
        match action {
            SheetOption::Scan => {
                self.view = View::Scan;
                self.start_scan();
            }
            SheetOption::Key
            | SheetOption::Password
            | SheetOption::Export
            | SheetOption::Fingerprint
            | SheetOption::Lock => {
                self.view = View::ImportUri;
            }
        }
    }

    fn open_settings(&mut self) {
        self.clear_settings();
        self.settings_sheet = None;
        self.bio_error = None;
        if let Some(app) = &self.platform {
            self.bio_available = biometric::available(app);
            self.bio_supported = biometric::supported(app);
        }
        self.view = View::Settings;
    }

    fn open_settings_sheet(&mut self, sheet: SettingsSheet) {
        self.settings_error = None;
        self.settings_info = None;
        self.bio_error = None;
        if sheet == SettingsSheet::ChangePassword {
            self.settings_old.clear();
            self.settings_new.clear();
            self.settings_new2.clear();
        }
        if sheet == SettingsSheet::Biometric {
            if let Some(app) = &self.platform {
                self.bio_available = biometric::available(app);
                self.bio_supported = biometric::supported(app);
            }
        }
        self.settings_sheet = Some(sheet);
        self.settings_sheet_at = Instant::now();
    }

    /// 设置页：校验并修改主密码（用新密码重新加密保险库）。
    fn submit_change_password(&mut self) {
        self.settings_error = None;
        self.settings_info = None;
        let old = self.settings_old.clone();
        let new = self.settings_new.clone();
        let new2 = self.settings_new2.clone();
        if old.is_empty() {
            self.settings_error = Some("请输入当前主密码".to_string());
            return;
        }
        if new.chars().count() < 8 {
            self.settings_error = Some("新主密码至少需要 8 个字符".to_string());
            return;
        }
        if new == old {
            self.settings_error = Some("新主密码不能与当前主密码相同".to_string());
            return;
        }
        if new != new2 {
            self.settings_error = Some("两次输入的新密码不一致".to_string());
            return;
        }
        let Some(unlocked) = &mut self.vault else {
            self.settings_error = Some("保险库未解锁，请重新解锁后再试".to_string());
            return;
        };
        if old != unlocked.password.as_str() {
            self.settings_error = Some("当前主密码不正确".to_string());
            return;
        }
        match unlocked.vault.save(&new) {
            Ok(()) => {
                unlocked.password = Zeroizing::new(new.clone());
                self.settings_old.clear();
                self.settings_new.clear();
                self.settings_new2.clear();
                self.settings_info = Some("主密码已更新，保险库已用新密码重新加密。".to_string());
                // 已开启指纹解锁时同步更新加密保存的主密码
                let mut bio_note = String::new();
                if self.bio_enabled {
                    match self
                        .platform
                        .as_ref()
                        .map(|app| biometric::save_password(app, &self.bio_path, &new))
                    {
                        Some(Ok(())) => {}
                        Some(Err(e)) => {
                            biometric::clear(&self.bio_path);
                            self.bio_enabled = false;
                            bio_note = format!("；指纹解锁数据同步失败（{e}），已关闭指纹解锁");
                        }
                        None => {
                            biometric::clear(&self.bio_path);
                            self.bio_enabled = false;
                        }
                    }
                }
                self.settings_info = Some(format!(
                    "主密码已更新，保险库已用新密码重新加密。{bio_note}"
                ));
                self.set_toast("主密码已更新", false);
            }
            Err(e) => {
                self.settings_error = Some(format!("更新失败：{e}"));
            }
        }
    }

    // ------------------------------------------------------------------
    // 指纹解锁
    // ------------------------------------------------------------------

    fn can_bio_unlock(&self) -> bool {
        self.bio_enabled && self.bio_available
    }

    fn start_biometric(&mut self, action: BioAction) {
        let Some(app) = &self.platform else {
            let msg = "当前环境不支持指纹解锁（请在 Android 设备上使用）".to_string();
            self.bio_error = Some(msg.clone());
            self.set_toast(msg, true);
            return;
        };
        let (title, subtitle) = match action {
            BioAction::Enable => ("开启指纹解锁", "验证指纹以加密保存主密码"),
            BioAction::Unlock => ("指纹解锁", "验证指纹以解锁极光令牌"),
        };
        match biometric::prompt(app, title, subtitle) {
            Ok(()) => {
                self.bio_pending = Some(action);
                self.bio_error = None;
            }
            Err(e) => {
                self.bio_error = Some(e.clone());
                self.set_toast(format!("无法启动指纹验证：{e}"), true);
            }
        }
    }

    fn poll_biometric(&mut self) {
        let Some(action) = self.bio_pending else {
            return;
        };
        let Some(app) = &self.platform else {
            self.bio_pending = None;
            return;
        };
        match biometric::take_result(app) {
            BioResult::Pending => {}
            BioResult::Succeeded => {
                self.bio_pending = None;
                match action {
                    BioAction::Enable => self.finish_enable_biometric(),
                    BioAction::Unlock => self.unlock_with_biometric(),
                }
            }
            BioResult::Error(e) => {
                self.bio_pending = None;
                self.bio_error = Some(e.clone());
                self.set_toast(format!("指纹验证失败：{e}"), true);
            }
        }
    }

    fn finish_enable_biometric(&mut self) {
        let Some(password) = self.vault.as_ref().map(|u| u.password.clone()) else {
            self.bio_error = Some("保险库未解锁，无法开启指纹解锁".to_string());
            return;
        };
        let Some(app) = &self.platform else {
            self.bio_error = Some("当前环境不支持指纹解锁".to_string());
            return;
        };
        match biometric::save_password(app, &self.bio_path, &password) {
            Ok(()) => {
                self.bio_enabled = true;
                self.bio_error = None;
                self.settings_sheet = None;
                self.set_toast("已开启指纹解锁", false);
            }
            Err(e) => {
                let msg = format!("开启指纹解锁失败：{e}");
                self.bio_error = Some(msg.clone());
                self.set_toast(msg, true);
            }
        }
    }

    fn unlock_with_biometric(&mut self) {
        let Some(app) = &self.platform else {
            return;
        };
        match biometric::load_password(app, &self.bio_path) {
            Ok(pw) => match Vault::open(&self.vault_path, &pw) {
                Ok(vault) => {
                    self.vault = Some(Unlocked {
                        vault,
                        password: Zeroizing::new(pw),
                    });
                    self.auth_error = None;
                    self.bio_error = None;
                    self.screen = Screen::Unlocked;
                    self.view = View::List;
                    self.pw.clear();
                    self.set_toast("指纹验证通过，已解锁", false);
                }
                Err(_) => {
                    // 主密码已变更或数据损坏：清除失效的指纹数据，要求输入主密码
                    biometric::clear(&self.bio_path);
                    self.bio_enabled = false;
                    self.auth_error = Some("指纹解锁数据已失效，请输入主密码解锁".to_string());
                }
            },
            Err(e) => {
                let msg = format!("指纹解锁失败：{e}");
                self.bio_error = Some(msg.clone());
                self.set_toast(msg, true);
            }
        }
    }

    fn disable_biometric(&mut self) {
        biometric::clear(&self.bio_path);
        self.bio_enabled = false;
        self.bio_error = None;
        self.settings_sheet = None;
        self.set_toast("已关闭指纹解锁", false);
    }

    /// 把解析出的第三方令牌查重后合并进保险库并保存。
    /// 成功：清空表单、返回列表并弹出结果提示；失败：返回错误文案（不改动保险库）。
    fn apply_import_batch(&mut self, batch: ImportBatch) -> Result<(), String> {
        let ImportBatch {
            source,
            tokens,
            notes,
            errors,
        } = batch;
        if tokens.is_empty() {
            let reason = errors
                .first()
                .cloned()
                .or_else(|| notes.first().cloned())
                .unwrap_or_else(|| "没有可导入的令牌".to_string());
            return Err(format!("未能从 {source} 导入任何令牌：{reason}"));
        }
        let added: usize;
        let mut skipped = 0usize;
        let mut new_tokens: Vec<Token> = Vec::new();
        {
            let Some(unlocked) = &mut self.vault else {
                return Err("保险库未解锁".to_string());
            };
            for token in tokens {
                let same = |t: &Token| {
                    t.name.eq_ignore_ascii_case(&token.name)
                        && t.issuer.eq_ignore_ascii_case(&token.issuer)
                };
                if unlocked.vault.data.tokens.iter().any(same) || new_tokens.iter().any(same) {
                    skipped += 1;
                } else {
                    new_tokens.push(token);
                }
            }
            if new_tokens.is_empty() {
                let mut msg = format!("{source} 中的 {skipped} 个令牌均已存在，没有新增。");
                if let Some(note) = notes.first() {
                    msg.push_str(&format!("（{note}）"));
                }
                return Err(msg);
            }
            added = new_tokens.len();
            let before = unlocked.vault.data.tokens.len();
            unlocked.vault.data.tokens.extend(new_tokens);
            if let Err(e) = unlocked.vault.save(&unlocked.password) {
                unlocked.vault.data.tokens.truncate(before);
                return Err(format!("保存失败：{e}"));
            }
        }
        let failed = errors.len();
        let mut msg = format!("{source} 导入完成：新增 {added} 个");
        if skipped > 0 {
            msg.push_str(&format!("，跳过重复 {skipped} 个"));
        }
        if failed > 0 {
            msg.push_str(&format!("，失败 {failed} 个"));
        }
        self.form = AddForm::default();
        self.clear_import_pending();
        self.view = View::List;
        self.set_toast(msg, failed > 0);
        Ok(())
    }

    fn submit_import(&mut self) {
        self.form.error = None;
        self.form.info = None;

        // 1) 已识别为加密备份：用用户输入的密码解密
        if let Some(enc) = self.encrypted_import.take() {
            let password = self.form.import_password.clone();
            match enc.decrypt(&password) {
                Ok(batch) => {
                    if let Err(e) = self.apply_import_batch(batch) {
                        self.form.error = Some(e);
                    }
                }
                Err(e) => {
                    self.form.error = Some(e);
                    self.encrypted_import = Some(enc);
                }
            }
            return;
        }

        // 2) 解析文本区：otpauth 链接 / Google 迁移链接 / 第三方 JSON 备份
        let text = self.form.uri_text.clone();
        match import::parse_import_text(&text) {
            Ok(ImportOutcome::Ready(batch)) => {
                if let Err(e) = self.apply_import_batch(batch) {
                    self.form.error = Some(e);
                }
            }
            Ok(ImportOutcome::Encrypted(enc)) => {
                let label = enc.source_label();
                self.encrypted_import = Some(enc);
                self.form.import_password.clear();
                self.form.info = Some(format!(
                    "检测到加密的 {label} 备份，请输入导出时设置的密码后点击「解密并导入」。"
                ));
            }
            Err(e) => self.form.error = Some(e),
        }
    }

    /// 处理「选择文件」读到的字节：文本直接解析，二进制识别为 andOTP 加密备份。
    fn handle_import_bytes(&mut self, bytes: &[u8]) {
        self.form.error = None;
        self.form.info = None;
        match import::parse_import_bytes(bytes) {
            Ok(ImportOutcome::Ready(batch)) => {
                if let Err(e) = self.apply_import_batch(batch) {
                    self.form.error = Some(e);
                }
            }
            Ok(ImportOutcome::Encrypted(enc)) => {
                let label = enc.source_label();
                // 不把整份 JSON 塞进文本框：保持页面紧凑，让密码输入框直接可见
                self.form.uri_text.clear();
                self.encrypted_import = Some(enc);
                self.form.import_password.clear();
                self.form.info = Some(format!(
                    "已读取加密的 {label} 备份，请输入导出时设置的密码后点击「解密并导入」。"
                ));
            }
            Err(e) => {
                let msg = format!("读取的文件无法识别：{e}");
                self.set_toast(msg.clone(), true);
                self.form.error = Some(msg);
            }
        }
    }

    fn start_file_picker(&mut self) {
        self.form.error = None;
        self.form.info = None;
        let Some(app) = &self.platform else {
            self.form.error = Some(
                "当前环境不支持选择文件（请在 Android 设备上使用，或直接粘贴备份内容）".to_string(),
            );
            return;
        };
        match filepick::pick(app) {
            Ok(()) => self.file_pick_started = Some(Instant::now()),
            Err(e) => self.form.error = Some(e),
        }
    }

    /// 轮询系统文件选择器结果（每帧调用，非阻塞）。
    fn poll_file_picker(&mut self) {
        let Some(started) = self.file_pick_started else {
            return;
        };
        let Some(app) = &self.platform else {
            self.file_pick_started = None;
            return;
        };
        match filepick::take_result(app) {
            PickResult::Pending => {
                if started.elapsed() > Duration::from_secs(120) {
                    self.file_pick_started = None;
                    self.form.error = Some("选择文件超时，请重试".to_string());
                }
            }
            PickResult::Cancelled => {
                self.file_pick_started = None;
            }
            PickResult::Error(e) => {
                self.file_pick_started = None;
                self.form.error = Some(format!("无法打开文件选择器：{e}"));
            }
            PickResult::Uri(uri) => {
                self.file_pick_started = None;
                let read = {
                    let Some(app) = &self.platform else {
                        return;
                    };
                    filepick::read_uri(app, &uri, MAX_IMPORT_BYTES)
                };
                match read {
                    Ok(bytes) => self.handle_import_bytes(&bytes),
                    Err(e) => self.form.error = Some(e),
                }
            }
        }
    }

    fn consume_hotp(&mut self, idx: usize) {
        let now = unix_now();
        let Some(unlocked) = &mut self.vault else {
            return;
        };
        let Some(token) = unlocked.vault.data.tokens.get(idx) else {
            return;
        };
        let tc = match token.code_at(now) {
            Ok(tc) => tc,
            Err(e) => {
                self.set_toast(format!("生成失败: {e}"), true);
                return;
            }
        };
        let code = tc.code;
        let grouped = tc.grouped;
        let used_counter = token.counter;
        let key = (token.issuer.clone(), token.name.clone());
        unlocked.vault.data.tokens[idx].counter += 1;
        match unlocked.vault.save(&unlocked.password) {
            Ok(()) => {
                self.hotp_last.insert(key, (used_counter, code, grouped));
                self.set_toast(format!("已生成验证码（HOTP #{used_counter}）"), false);
            }
            Err(e) => {
                unlocked.vault.data.tokens[idx].counter -= 1;
                self.set_toast(format!("保存失败: {e}"), true);
            }
        }
    }

    fn delete_click(&mut self, idx: usize) {
        let Some(unlocked) = &mut self.vault else {
            return;
        };
        let Some(token) = unlocked.vault.data.tokens.get(idx) else {
            return;
        };
        let key = (token.issuer.clone(), token.name.clone());
        let confirming = self
            .pending_delete
            .as_ref()
            .is_some_and(|(k, at)| k == &key && at.elapsed() < Duration::from_secs(3));
        if !confirming {
            self.pending_delete = Some((key, Instant::now()));
            self.set_toast("再点一次「确认删除」即可删除", false);
            return;
        }
        let display = token.display_name();
        let removed = unlocked.vault.data.tokens.remove(idx);
        match unlocked.vault.save(&unlocked.password) {
            Ok(()) => {
                self.hotp_last.remove(&key);
                self.set_toast(format!("已删除 {display}"), false);
            }
            Err(e) => {
                // 保存失败：把令牌放回原位，保持内存与磁盘一致
                unlocked.vault.data.tokens.insert(idx, removed);
                self.set_toast(format!("删除失败: {e}"), true);
            }
        }
        self.pending_delete = None;
    }

    // ------------------------------------------------------------------
    // 界面：公共组件
    // ------------------------------------------------------------------

    fn toast_overlay(&mut self, ctx: &egui::Context) {
        let Some(t) = &self.toast else {
            return;
        };
        if t.at.elapsed() > Duration::from_secs(3) {
            self.toast = None;
            return;
        }
        let (dot, border) = if t.error {
            (theme::RED, theme::alpha(theme::RED, 120))
        } else {
            (theme::GREEN, theme::alpha(theme::GREEN, 110))
        };
        egui::Area::new(Id::unique("toast"))
            .anchor(Align2::CENTER_BOTTOM, Vec2::new(0.0, -104.0))
            .interactable(false)
            .show(ctx, |ui| {
                Frame::new()
                    .fill(Color32::from_rgb(0x0E, 0x1A, 0x2E))
                    .stroke(Stroke::new(1.0, border))
                    .corner_radius(CornerRadius::same(24))
                    .inner_margin(Margin::symmetric(16, 11))
                    .shadow(egui::epaint::Shadow {
                        offset: [0, 6],
                        blur: 22,
                        spread: 0,
                        color: Color32::from_black_alpha(110),
                    })
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 9.0;
                            let (dot_rect, _) =
                                ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
                            ui.painter().circle_filled(dot_rect.center(), 4.0, dot);
                            ui.label(RichText::new(&t.text).size(13.5).color(theme::TEXT));
                        });
                    });
            });
    }

    // ------------------------------------------------------------------
    // 界面：各页面
    // ------------------------------------------------------------------

    fn ui_setup(&mut self, ui: &mut egui::Ui) {
        let mut submit = false;
        ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.add_space(36.0);
                ui.vertical_centered(|ui| {
                    theme::brand_mark(ui, 64.0);
                    ui.add_space(14.0);
                    ui.label(RichText::new("极光令牌").size(30.0).color(theme::TEXT));
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("本地加密的 OTP 令牌保险库")
                            .size(13.5)
                            .color(theme::MUTED),
                    );
                });
                ui.add_space(26.0);

                theme::card_frame().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.spacing_mut().item_spacing.y = 8.0;
                    ui.label(RichText::new("设置主密码").size(18.0).color(theme::TEXT));
                    ui.label(
                        RichText::new(
                            "首次使用请设置主密码。保险库使用 Argon2id + AES-256-GCM 加密，只保存在本机，主密码不会上传到任何地方。",
                        )
                        .size(12.5)
                        .color(theme::MUTED),
                    );
                    ui.add_space(6.0);
                    field_label(ui, "主密码");
                    text_field(ui, &mut self.pw1, "至少 8 位字符", true);
                    ui.add_space(2.0);
                    field_label(ui, "确认主密码");
                    text_field(ui, &mut self.pw2, "再次输入主密码", true);
                    if let Some(err) = &self.auth_error {
                        ui.add_space(8.0);
                        theme::banner(ui, err, theme::Banner::Error);
                    }
                    ui.add_space(10.0);
                    if primary_button(ui, "创建保险库") {
                        submit = true;
                    }
                });
                ui.add_space(18.0);
                ui.vertical_centered(|ui| {
                    ui.label(
                        RichText::new("主密码忘记后无法恢复任何令牌，请务必牢记")
                            .size(11.5)
                            .color(theme::FAINT),
                    );
                });
                ui.add_space(12.0);
            });
        if submit {
            self.do_setup();
        }
    }

    fn ui_locked(&mut self, ui: &mut egui::Ui) {
        let mut submit = false;
        let mut bio_start = false;
        let can_bio = self.can_bio_unlock();
        let bio_pending = self.bio_pending == Some(BioAction::Unlock);
        ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.add_space(72.0);
                ui.vertical_centered(|ui| {
                    theme::brand_mark(ui, 72.0);
                    ui.add_space(14.0);
                    ui.label(RichText::new("极光令牌").size(30.0).color(theme::TEXT));
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(if can_bio {
                            "已锁定 · 输入主密码或使用指纹解锁"
                        } else {
                            "已锁定 · 输入主密码解锁"
                        })
                        .size(13.5)
                        .color(theme::MUTED),
                    );
                });
                ui.add_space(24.0);

                theme::card_frame().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.spacing_mut().item_spacing.y = 8.0;
                    field_label(ui, "主密码");
                    let resp = text_field(ui, &mut self.pw, "输入主密码解锁", true);
                    let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    if let Some(err) = &self.auth_error {
                        ui.add_space(8.0);
                        theme::banner(ui, err, theme::Banner::Error);
                    }
                    ui.add_space(10.0);
                    if primary_button(ui, "解锁") || enter {
                        submit = true;
                    }
                    if can_bio {
                        ui.add_space(8.0);
                        if bio_pending {
                            theme::button_enabled(
                                ui,
                                "等待指纹验证…",
                                14.0,
                                Vec2::new(-1.0, 46.0),
                                theme::Btn::secondary(),
                                false,
                            );
                        } else if theme::button(
                            ui,
                            "指纹解锁",
                            14.0,
                            Vec2::new(-1.0, 46.0),
                            theme::Btn::secondary(),
                        )
                        .clicked()
                        {
                            bio_start = true;
                        }
                    }
                });
                ui.add_space(14.0);
                ui.vertical_centered(|ui| {
                    ui.label(
                        RichText::new("数据仅保存在本机 · Argon2id + AES-256-GCM 加密")
                            .size(11.5)
                            .color(theme::FAINT),
                    );
                });
                ui.add_space(12.0);
            });
        if bio_start {
            self.start_biometric(BioAction::Unlock);
        } else if submit {
            self.do_unlock();
        }
    }

    fn ui_unlocked(&mut self, ui: &mut egui::Ui) {
        let mut add_now = false;
        let mut settings_now = false;
        let mut back_now = false;

        if self.view == View::List {
            // 顶部栏：图标、文案块与右侧两个按钮共用同一条垂直中心线。
            // 手工放置避免 egui 嵌套布局（vertical / right_to_left）带来的垂直偏移。
            let count = self
                .vault
                .as_ref()
                .map(|v| v.vault.data.tokens.len())
                .unwrap_or(0);
            let row_h = 38.0;
            let (rect, _) =
                ui.allocate_exact_size(Vec2::new(ui.available_width(), row_h), Sense::hover());
            let cy = rect.center().y;
            theme::paint_brand(ui, Pos2::new(rect.left() + 17.0, cy), 34.0);

            {
                let p = ui.painter();
                let title = p.layout_no_wrap(
                    "极光令牌".to_owned(),
                    FontId::new(20.0, FontFamily::Proportional),
                    theme::TEXT,
                );
                let sub = p.layout_no_wrap(
                    format!("本地加密 · {count} 个令牌"),
                    FontId::new(10.5, FontFamily::Proportional),
                    theme::MUTED,
                );
                let tx = rect.left() + 34.0 + 11.0;
                // 收紧标题与副标题间距，使两者墨迹上下沿与 34pt 图标上下沿严格齐平
                let gap = -2.7;
                let title_h = title.size().y;
                let text_h = title_h + gap + sub.size().y;
                let top = cy - text_h * 0.5 - 2.21;
                p.galley(Pos2::new(tx, top), title, theme::TEXT);
                p.galley(Pos2::new(tx, top + title_h + gap), sub, theme::MUTED);
            }

            let plus_rect =
                Rect::from_center_size(Pos2::new(rect.right() - 18.0, cy), Vec2::splat(36.0));
            let gear_rect = Rect::from_center_size(
                Pos2::new(rect.right() - 36.0 - 6.0 - 18.0, cy),
                Vec2::splat(36.0),
            );
            if ui
                .scope_builder(UiBuilder::new().max_rect(plus_rect), |ui| {
                    theme::icon_button(ui, theme::IconKind::Plus, theme::Btn::primary(), 36.0)
                })
                .inner
                .on_hover_text("添加")
                .clicked()
            {
                add_now = true;
            }
            if ui
                .scope_builder(UiBuilder::new().max_rect(gear_rect), |ui| {
                    theme::icon_button(ui, theme::IconKind::Gear, theme::Btn::secondary(), 36.0)
                })
                .inner
                .on_hover_text("设置")
                .clicked()
            {
                settings_now = true;
            }
        } else {
            ui.horizontal(|ui| {
                if theme::button(
                    ui,
                    "← 返回",
                    13.0,
                    Vec2::new(0.0, 36.0),
                    theme::Btn::secondary(),
                )
                .clicked()
                {
                    back_now = true;
                }
                ui.add_space(2.0);
                let title = match self.view {
                    View::ImportUri => "输入激活码",
                    View::Scan => "扫描二维码",
                    View::Settings => "设置",
                    View::List => "",
                };
                ui.label(RichText::new(title).size(19.0).color(theme::TEXT));
            });
        }

        if add_now {
            self.open_sheet();
        }
        if settings_now {
            self.open_settings();
        }
        if back_now {
            self.scan = None;
            self.clear_import_pending();
            self.form = AddForm::default();
            self.clear_settings();
            self.settings_sheet = None;
            self.bio_error = None;
            self.add_sheet = false;
            self.view = View::List;
            return;
        }
        ui.add_space(12.0);

        match self.view {
            View::List => self.ui_list(ui),
            View::ImportUri => self.ui_import_view(ui),
            View::Scan => self.ui_scan_view(ui),
            View::Settings => self.ui_settings(ui),
        }
    }

    fn ui_list(&mut self, ui: &mut egui::Ui) {
        let pending = self.pending_delete.as_ref().map(|(k, _)| k.clone());
        let mut actions: Vec<ListAction> = Vec::new();
        let mut empty_add = false;

        {
            let Some(unlocked) = &self.vault else {
                return;
            };
            let tokens = &unlocked.vault.data.tokens;
            if tokens.is_empty() {
                draw_empty_state(ui, &mut empty_add);
            } else {
                let now = unix_now();
                ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.add_space(2.0);
                        for (idx, token) in tokens.iter().enumerate() {
                            let key = (token.issuer.clone(), token.name.clone());
                            let confirming = pending.as_ref() == Some(&key);
                            let last = self.hotp_last.get(&key);
                            draw_token_card(ui, idx, token, now, confirming, last, &mut actions);
                            ui.add_space(6.0);
                        }
                        ui.add_space(2.0);
                        ui.vertical_centered(|ui| {
                            ui.label(
                                RichText::new("数据仅保存在本机 · 验证码每 30 秒自动刷新")
                                    .size(11.5)
                                    .color(theme::FAINT),
                            );
                        });
                        ui.add_space(10.0);
                    });
            }
        }

        if empty_add {
            self.open_sheet();
        }
        for action in actions {
            match action {
                ListAction::Hotp(idx) => self.consume_hotp(idx),
                ListAction::Delete(idx) => self.delete_click(idx),
            }
        }
    }

    // ------------------------------------------------------------------
    // 扫码添加
    // ------------------------------------------------------------------

    /// 新建扫码会话：已有权限直接启动相机；没有权限则弹出系统授权框等待轮询。
    fn new_scan_session(&self) -> ScanSession {
        let mut sess = ScanSession {
            scanner: None,
            waiting_permission: false,
            created: Instant::now(),
            texture: None,
            error: None,
        };
        match &self.platform {
            None => {
                sess.error = Some("当前环境不支持相机扫描（请在 Android 设备上使用）".to_string())
            }
            Some(app) => {
                if scanner::has_camera_permission(app) {
                    sess.scanner = Some(Scanner::start());
                } else {
                    sess.waiting_permission = true;
                    if let Err(e) = scanner::request_camera_permission(app) {
                        sess.waiting_permission = false;
                        sess.error = Some(e);
                    }
                }
            }
        }
        sess
    }

    fn start_scan(&mut self) {
        self.scan = Some(self.new_scan_session());
    }

    fn scan_message(&mut self, msg: impl Into<String>, is_error: bool) {
        self.scan = Some(ScanSession {
            scanner: None,
            waiting_permission: false,
            created: Instant::now(),
            texture: None,
            error: if is_error { Some(msg.into()) } else { None },
        });
    }

    /// 处理识别到的二维码内容：解析 otpauth:// 链接并保存令牌。
    fn handle_scan_text(&mut self, raw: String) {
        let text = raw.trim().to_string();
        match import::parse_import_text(&text) {
            Ok(ImportOutcome::Ready(batch)) => {
                self.scan = None;
                if let Err(e) = self.apply_import_batch(batch) {
                    self.scan_message(e, true);
                }
            }
            Ok(ImportOutcome::Encrypted(_)) => {
                self.scan_message(
                    "二维码对应的是加密备份，请改用「导入」页选择备份文件并输入密码".to_string(),
                    true,
                );
            }
            Err(e) => {
                let preview: String = text.chars().take(40).collect();
                self.scan_message(format!("无法识别二维码内容（{e}）：{preview}"), true);
            }
        }
    }

    fn ui_scan_view(&mut self, ui: &mut egui::Ui) {
        // 1) 等待授权轮询；2) 收取相机事件（预览帧 / 识别结果 / 错误）
        let mut found: Option<String> = None;
        let mut latest_frame: Option<(usize, usize, Vec<u8>)> = None;
        if let Some(sess) = &mut self.scan {
            if sess.waiting_permission {
                let granted = self
                    .platform
                    .as_ref()
                    .is_some_and(|app| scanner::has_camera_permission(app));
                if granted {
                    sess.waiting_permission = false;
                    sess.scanner = Some(Scanner::start());
                } else if sess.created.elapsed() > Duration::from_secs(30) {
                    // 用户拒绝或关闭了系统授权框：停止等待并提示
                    sess.waiting_permission = false;
                    sess.error = Some(
                        "未获得相机权限，无法使用扫码。可在系统设置中为极光令牌开启相机权限后重试。"
                            .to_string(),
                    );
                }
            }
            let mut events: Vec<ScanEvent> = Vec::new();
            if let Some(sc) = &sess.scanner {
                while let Some(ev) = sc.try_recv() {
                    events.push(ev);
                }
            }
            let mut camera_failed = false;
            for ev in events {
                match ev {
                    ScanEvent::Frame {
                        width,
                        height,
                        gray,
                    } => latest_frame = Some((width, height, gray)),
                    ScanEvent::Found(text) => {
                        found = Some(text);
                        break;
                    }
                    ScanEvent::Error(e) => {
                        sess.error = Some(e);
                        camera_failed = true;
                    }
                }
            }
            if camera_failed {
                sess.scanner = None;
            }
            if let Some((w, h, gray)) = latest_frame {
                let image = egui::ColorImage::from_gray([w, h], &gray);
                match &mut sess.texture {
                    Some(tex) => {
                        tex.set(image, egui::TextureOptions::LINEAR);
                    }
                    None => {
                        sess.texture = Some(self.ctx.load_texture(
                            "scan-preview",
                            image,
                            egui::TextureOptions::LINEAR,
                        ));
                    }
                }
            }
        }

        if let Some(text) = found {
            self.scan = None; // 停止并释放相机
            self.handle_scan_text(text);
            return;
        }

        // 渲染：预览（或占位框）+ 状态 + 操作按钮
        let mut request_start = false;
        let mut request_stop = false;
        let has_session = self.scan.is_some();
        let mut waiting = false;
        let mut scanning = false;
        let mut error: Option<String> = None;
        let mut preview: Option<(egui::TextureId, Vec2)> = None;
        if let Some(sess) = &self.scan {
            waiting = sess.waiting_permission;
            scanning = sess.scanner.is_some();
            error = sess.error.clone();
            if let Some(tex) = &sess.texture {
                let ts = tex.resolution_vec2();
                let aspect = if ts.x > 0.0 { ts.y / ts.x } else { 0.75 };
                let avail_w = ui.available_width();
                let mut w = avail_w;
                let mut h = w * aspect;
                if h > 420.0 {
                    h = 420.0;
                    w = h / aspect;
                }
                preview = Some((tex.id(), Vec2::new(w, h)));
            }
        }

        match preview {
            Some((id, size)) => {
                ui.vertical_centered(|ui| {
                    Frame::new()
                        .fill(theme::FIELD)
                        .stroke(Stroke::new(1.0, theme::alpha(theme::ACCENT, 80)))
                        .corner_radius(CornerRadius::same(22))
                        .inner_margin(Margin::same(3))
                        .show(ui, |ui| {
                            ui.add(
                                egui::Image::new(egui::load::SizedTexture::new(id, size))
                                    .corner_radius(CornerRadius::same(19)),
                            );
                        });
                });
            }
            None => {
                let (title, hint) = if waiting {
                    ("等待相机权限", "请在弹出的系统对话框中点击「允许」")
                } else if !has_session {
                    ("相机未开启", "点击下方按钮打开相机，对准 otpauth:// 二维码")
                } else if error.is_some() {
                    ("无法扫描", "请查看下方提示后重试")
                } else {
                    ("正在启动相机…", "首次启动可能需要一两秒")
                };
                scan_placeholder(ui, title, hint);
            }
        }
        ui.add_space(12.0);

        if let Some(err) = &error {
            theme::banner(ui, err, theme::Banner::Error);
            ui.add_space(10.0);
        }
        let (status, status_color) = if waiting {
            ("请在系统弹窗中允许使用相机权限…".to_string(), theme::YELLOW)
        } else if scanning {
            (
                "将二维码放入取景框，识别后自动添加".to_string(),
                theme::GREEN,
            )
        } else {
            (
                "仅在本机识别二维码，图像不会保存或上传".to_string(),
                theme::FAINT,
            )
        };
        ui.horizontal(|ui| {
            let (dot, _) = ui.allocate_exact_size(Vec2::splat(7.0), Sense::hover());
            ui.painter().circle_filled(dot.center(), 3.5, status_color);
            ui.label(RichText::new(status).size(12.0).color(theme::MUTED));
        });
        ui.add_space(12.0);

        if scanning {
            if theme::button(
                ui,
                "停止扫描",
                14.5,
                Vec2::new(-1.0, 46.0),
                theme::Btn::secondary(),
            )
            .clicked()
            {
                request_stop = true;
            }
        } else if waiting {
            // 等待用户在系统弹窗中做选择：按钮置灰，避免重复触发
            theme::button_enabled(
                ui,
                "等待系统授权…",
                15.0,
                Vec2::new(-1.0, 48.0),
                theme::Btn::primary(),
                false,
            );
        } else if has_session || error.is_some() {
            let label = if error.is_some() {
                "重新扫描"
            } else {
                "开始扫描"
            };
            if primary_button(ui, label) {
                request_start = true;
            }
        } else if primary_button(ui, "开始扫描") {
            request_start = true;
        }

        if request_stop {
            self.scan = None;
        }
        if request_start {
            self.start_scan();
        }

        // 调试构建（非 release）下提供模拟识别入口，便于在没有真实摄像头的模拟器上验证
        // 「识别成功 → 解析 → 保存 → 返回列表」整条链路；release 包不包含此按钮。
        #[cfg(debug_assertions)]
        {
            ui.add_space(10.0);
            ui.vertical_centered(|ui| {
                if ui.button("【调试】模拟识别二维码").clicked() {
                    self.scan = None;
                    self.handle_scan_text(
                        "otpauth://totp/DebugScan:demo?secret=JBSWY3DPEHPK3PXP&issuer=DebugScan"
                            .to_string(),
                    );
                }
            });
        }
    }

    fn ui_import_view(&mut self, ui: &mut egui::Ui) {
        self.poll_file_picker();

        let mut submit = false;
        let mut clear = false;
        let mut pick_file = false;
        let mut cancel_enc = false;
        let picking = self.file_pick_started.is_some();
        let has_encrypted = self.encrypted_import.is_some();
        let encrypted_label = self
            .encrypted_import
            .as_ref()
            .map(|e| e.source_label())
            .unwrap_or("");
        ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if has_encrypted {
                    // 已识别为加密备份：只展示解密卡片，密码框直接可见
                    theme::card_frame().show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.spacing_mut().item_spacing.y = 8.0;
                        theme::chip(ui, "加密备份", theme::YELLOW, theme::alpha(theme::YELLOW, 24));
                        ui.label(
                            RichText::new(format!("{encrypted_label} 加密备份"))
                                .size(17.0)
                                .color(theme::TEXT),
                        );
                        ui.label(
                            RichText::new(
                                "已读取备份内容。请输入导出时设置的密码进行解密；密码只用于本次解密，不会被保存。",
                            )
                            .size(12.5)
                            .color(theme::MUTED),
                        );
                        ui.add_space(2.0);
                        field_label(ui, "备份密码");
                        text_field(
                            ui,
                            &mut self.form.import_password,
                            "导出时设置的密码",
                            true,
                        );
                        if let Some(err) = &self.form.error {
                            theme::banner(ui, err, theme::Banner::Error);
                        }
                        ui.add_space(8.0);
                        if primary_button(ui, "解密并导入") {
                            submit = true;
                        }
                        ui.add_space(2.0);
                        if theme::button(
                            ui,
                            "取消并返回",
                            13.0,
                            Vec2::new(-1.0, 40.0),
                            theme::Btn::ghost(),
                        )
                        .clicked()
                        {
                            cancel_enc = true;
                        }
                    });
                    ui.add_space(10.0);
                } else {
                    ui.label(
                        RichText::new(
                            "粘贴激活码链接（otpauth://）、Google 迁移链接或认证器备份内容；也可以直接选择备份文件。",
                        )
                        .size(12.5)
                        .color(theme::MUTED),
                    );
                    ui.add_space(10.0);

                    field_label(ui, "激活码 / 备份内容 / otpauth:// 链接");
                    let resp = ui.add(
                        TextEdit::multiline(&mut self.form.uri_text)
                            .desired_rows(5)
                            .desired_width(f32::INFINITY)
                            .hint_text(
                                RichText::new(
                                    "粘贴 otpauth:// 激活码链接 / otpauth-migration://... / JSON 备份",
                                )
                                .color(theme::FAINT)
                                .size(13.0),
                            )
                            .margin(Margin::symmetric(12, 12)),
                    );
                    if resp.changed() {
                        // 内容被编辑：之前识别出的加密备份与当前文本不再对应
                        self.encrypted_import = None;
                        self.form.error = None;
                        self.form.info = None;
                    }
                    if let Some(err) = &self.form.error {
                        ui.add_space(10.0);
                        theme::banner(ui, err, theme::Banner::Error);
                    }
                    ui.add_space(12.0);
                    if primary_button(ui, "导入") {
                        submit = true;
                    }
                    ui.add_space(4.0);
                    if theme::button(
                        ui,
                        "清空输入",
                        12.5,
                        Vec2::new(-1.0, 38.0),
                        theme::Btn::ghost(),
                    )
                    .clicked()
                    {
                        clear = true;
                    }
                    ui.add_space(12.0);
                    theme::divider_text(ui, "或选择备份文件");
                    ui.add_space(4.0);

                    // 选择备份文件（Android SAF 文件选择器）
                    if picker_card(ui, picking) {
                        pick_file = true;
                    }
                    ui.add_space(10.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = Vec2::new(6.0, 6.0);
                        for src in [
                            "Google Authenticator",
                            "Aegis",
                            "2FAS",
                            "andOTP",
                            "Ente Auth",
                            "FreeOTP+",
                            "Bitwarden",
                        ] {
                            theme::chip(ui, src, theme::MUTED, theme::alpha(theme::CHIP_BG, 230));
                        }
                    });
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("以上来源均支持明文备份；Aegis / 2FAS / andOTP 还支持加密备份")
                            .size(11.0)
                            .color(theme::FAINT),
                    );
                    ui.add_space(10.0);
                }
            });
        if clear {
            self.form.uri_text.clear();
            self.form.import_password.clear();
            self.form.error = None;
            self.form.info = None;
            self.encrypted_import = None;
        }
        if cancel_enc {
            self.form.uri_text.clear();
            self.form.import_password.clear();
            self.form.error = None;
            self.form.info = None;
            self.encrypted_import = None;
        }
        if pick_file {
            self.start_file_picker();
        }
        if submit {
            self.submit_import();
            // 普通导入视图的错误提示在下方，首屏可能看不到：同时用 toast 提醒
            if self.encrypted_import.is_none() {
                if let Some(err) = self.form.error.clone() {
                    self.set_toast(err, true);
                }
            }
        }
    }

    /// 导出全部令牌为 otpauth:// 链接文本。
    fn export_links_text(&self) -> String {
        let Some(unlocked) = &self.vault else {
            return String::new();
        };
        let mut uris: Vec<String> = unlocked
            .vault
            .data
            .tokens
            .iter()
            .map(|t| t.to_uri())
            .collect();
        uris.sort();
        uris.join("\n")
    }

    /// 设置页：列出条目，点击后从底部弹出对应的设置面板。
    fn ui_settings(&mut self, ui: &mut egui::Ui) {
        let bio_sub = if !self.bio_supported {
            "当前系统版本不支持指纹解锁".to_string()
        } else if self.bio_enabled && self.bio_available {
            "已开启 · 可用系统指纹快速解锁".to_string()
        } else if self.bio_enabled {
            "已开启 · 当前设备未录入指纹".to_string()
        } else if self.bio_available {
            "未开启 · 点击验证并开启".to_string()
        } else {
            "设备未录入指纹或系统不支持".to_string()
        };
        let mut chosen: Option<SettingsSheet> = None;
        ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.label(RichText::new("安全与备份").size(12.0).color(theme::FAINT));
                ui.add_space(6.0);
                if sheet_option(ui, SheetOption::Fingerprint, "指纹解锁", &bio_sub) {
                    chosen = Some(SettingsSheet::Biometric);
                }
                ui.add_space(8.0);
                if sheet_option(
                    ui,
                    SheetOption::Password,
                    "修改主密码",
                    "重新加密保险库，旧密码立即失效",
                ) {
                    chosen = Some(SettingsSheet::ChangePassword);
                }
                ui.add_space(8.0);
                if sheet_option(
                    ui,
                    SheetOption::Export,
                    "导出备份链接",
                    "生成 otpauth:// 链接（含明文密钥）",
                ) {
                    chosen = Some(SettingsSheet::Export);
                }
                ui.add_space(8.0);
                if sheet_option(
                    ui,
                    SheetOption::Lock,
                    "立即锁定",
                    "清除内存中的明文令牌与密钥",
                ) {
                    chosen = Some(SettingsSheet::LockConfirm);
                }
                ui.add_space(16.0);
                ui.vertical_centered(|ui| {
                    ui.label(
                        RichText::new(concat!(
                            "极光令牌 v",
                            env!("CARGO_PKG_VERSION"),
                            " · 本地加密 · 数据不会离开本机"
                        ))
                        .size(11.0)
                        .color(theme::FAINT),
                    );
                });
                ui.add_space(12.0);
            });
        if let Some(sheet) = chosen {
            self.open_settings_sheet(sheet);
        }
    }

    /// 设置页的底部弹出面板：修改主密码 / 导出备份 / 锁定确认 / 指纹解锁。
    fn ui_settings_sheet(&mut self, ctx: &egui::Context) {
        let Some(sheet) = self.settings_sheet else {
            return;
        };
        let screen = ctx.content_rect();
        let t = sheet_progress(self.settings_sheet_at);
        if t < 1.0 {
            ctx.request_repaint_after(Duration::from_millis(16));
        }

        let mut close = false;
        let mut submit_pw = false;
        let mut lock_now = false;
        let mut copy_export = false;
        let mut start_bio: Option<BioAction> = None;
        let mut disable_bio = false;

        // 半透明遮罩：点击空白处关闭
        egui::Area::new(Id::unique("settings-sheet-backdrop"))
            .order(egui::Order::Middle)
            .fixed_pos(screen.min)
            .show(ctx, |ui| {
                let (rect, resp) = ui.allocate_exact_size(screen.size(), Sense::click());
                ui.painter()
                    .rect_filled(rect, 0.0, Color32::from_black_alpha((140.0 * t) as u8));
                if resp.clicked() {
                    close = true;
                }
            });

        let export_text = if sheet == SettingsSheet::Export {
            self.export_links_text()
        } else {
            String::new()
        };
        let bio_pending = self.bio_pending == Some(BioAction::Enable);
        let sheet_h = match sheet {
            SettingsSheet::ChangePassword => 452.0,
            SettingsSheet::Export => 470.0,
            SettingsSheet::LockConfirm => 250.0,
            SettingsSheet::Biometric => 336.0,
        };

        egui::Area::new(Id::unique("settings-sheet"))
            .order(egui::Order::Foreground)
            .anchor(Align2::CENTER_BOTTOM, Vec2::new(0.0, (1.0 - t) * sheet_h))
            .constrain(false)
            .show(ctx, |ui| {
                Frame::new()
                    .fill(Color32::from_rgb(0x0E, 0x1A, 0x30))
                    .stroke(Stroke::new(1.0, theme::BORDER))
                    .corner_radius(CornerRadius {
                        nw: 26,
                        ne: 26,
                        sw: 0,
                        se: 0,
                    })
                    .inner_margin(Margin {
                        left: 18,
                        right: 18,
                        top: 10,
                        bottom: 16,
                    })
                    .show(ui, |ui| {
                        ui.set_width(screen.width() - 36.0);
                        // 顶部拖动条
                        let (bar, _) = ui.allocate_exact_size(
                            Vec2::new(ui.available_width(), 16.0),
                            Sense::hover(),
                        );
                        ui.painter().rect_filled(
                            Rect::from_center_size(bar.center(), Vec2::new(36.0, 4.0)),
                            CornerRadius::same(2),
                            theme::BORDER,
                        );
                        ui.add_space(2.0);
                        let title = match sheet {
                            SettingsSheet::ChangePassword => "修改主密码",
                            SettingsSheet::Export => "导出备份链接",
                            SettingsSheet::LockConfirm => "锁定保险库",
                            SettingsSheet::Biometric => "指纹解锁",
                        };
                        ui.vertical_centered(|ui| {
                            ui.label(RichText::new(title).size(17.0).color(theme::TEXT));
                        });
                        ui.add_space(10.0);

                        match sheet {
                            SettingsSheet::ChangePassword => {
                                field_label(ui, "当前主密码");
                                text_field(
                                    ui,
                                    &mut self.settings_old,
                                    "输入当前使用的主密码",
                                    true,
                                );
                                ui.add_space(2.0);
                                field_label(ui, "新主密码");
                                text_field(ui, &mut self.settings_new, "至少 8 位字符", true);
                                ui.add_space(2.0);
                                field_label(ui, "确认新主密码");
                                text_field(
                                    ui,
                                    &mut self.settings_new2,
                                    "再次输入新主密码",
                                    true,
                                );
                                if let Some(err) = &self.settings_error {
                                    ui.add_space(8.0);
                                    theme::banner(ui, err, theme::Banner::Error);
                                }
                                if let Some(info) = &self.settings_info {
                                    ui.add_space(8.0);
                                    theme::banner(ui, info, theme::Banner::Ok);
                                }
                                ui.add_space(10.0);
                                if primary_button(ui, "更新主密码") {
                                    submit_pw = true;
                                }
                                ui.add_space(6.0);
                                if theme::button(
                                    ui,
                                    "取消",
                                    13.0,
                                    Vec2::new(-1.0, 42.0),
                                    theme::Btn::ghost(),
                                )
                                .clicked()
                                {
                                    close = true;
                                }
                            }
                            SettingsSheet::Export => {
                                theme::banner(
                                    ui,
                                    "链接包含明文密钥，请勿发给他人；复制后请尽快粘贴到安全位置，并清空剪贴板。",
                                    theme::Banner::Warn,
                                );
                                ui.add_space(8.0);
                                if export_text.is_empty() {
                                    ui.add_space(26.0);
                                    ui.vertical_centered(|ui| {
                                        ui.label(
                                            RichText::new("保险库为空，没有可导出的链接")
                                                .size(13.5)
                                                .color(theme::MUTED),
                                        );
                                    });
                                    ui.add_space(26.0);
                                } else {
                                    field_label(
                                        ui,
                                        &format!(
                                            "全部链接（{} 条）",
                                            export_text.lines().count()
                                        ),
                                    );
                                    ScrollArea::vertical()
                                        .max_height(222.0)
                                        .auto_shrink([false, false])
                                        .show(ui, |ui| {
                                            let mut buf = export_text.clone();
                                            ui.add(
                                                TextEdit::multiline(&mut buf)
                                                    .desired_rows(5)
                                                    .desired_width(f32::INFINITY)
                                                    .interactive(false)
                                                    .margin(Margin::symmetric(12, 10))
                                                    .font(egui::TextStyle::Monospace),
                                            );
                                        });
                                    ui.add_space(10.0);
                                    if primary_button(ui, "复制全部链接") {
                                        copy_export = true;
                                    }
                                    ui.add_space(6.0);
                                }
                                if theme::button(
                                    ui,
                                    "关闭",
                                    13.0,
                                    Vec2::new(-1.0, 42.0),
                                    theme::Btn::ghost(),
                                )
                                .clicked()
                                {
                                    close = true;
                                }
                            }
                            SettingsSheet::LockConfirm => {
                                ui.label(
                                    RichText::new(
                                        "立即清除内存中的明文令牌与密钥，并返回解锁页面。",
                                    )
                                    .size(13.0)
                                    .color(theme::MUTED),
                                );
                                ui.add_space(12.0);
                                if theme::button(
                                    ui,
                                    "立即锁定",
                                    14.5,
                                    Vec2::new(-1.0, 46.0),
                                    theme::Btn::danger(),
                                )
                                .clicked()
                                {
                                    lock_now = true;
                                }
                                ui.add_space(6.0);
                                if theme::button(
                                    ui,
                                    "取消",
                                    13.0,
                                    Vec2::new(-1.0, 42.0),
                                    theme::Btn::ghost(),
                                )
                                .clicked()
                                {
                                    close = true;
                                }
                            }
                            SettingsSheet::Biometric => {
                                if !self.bio_supported {
                                    theme::banner(
                                        ui,
                                        "当前系统版本不支持指纹解锁（需要 Android 9 及以上）。",
                                        theme::Banner::Warn,
                                    );
                                    ui.add_space(8.0);
                                } else if !self.bio_available {
                                    theme::banner(
                                        ui,
                                        "当前设备未检测到已录入的指纹。请先在系统设置中录入指纹后再开启。",
                                        theme::Banner::Warn,
                                    );
                                    ui.add_space(8.0);
                                    #[cfg(debug_assertions)]
                                    if theme::button(
                                        ui,
                                        "【调试】测试系统指纹验证框",
                                        13.0,
                                        Vec2::new(-1.0, 42.0),
                                        theme::Btn::secondary(),
                                    )
                                    .clicked()
                                    {
                                        start_bio = Some(BioAction::Enable);
                                    }
                                } else if self.bio_enabled {
                                    theme::banner(
                                        ui,
                                        "已开启：锁屏页可使用系统指纹快速解锁。主密码由 Android Keystore 加密保存在本机。",
                                        theme::Banner::Ok,
                                    );
                                    ui.add_space(10.0);
                                    if theme::button(
                                        ui,
                                        "关闭指纹解锁",
                                        14.0,
                                        Vec2::new(-1.0, 46.0),
                                        theme::Btn::danger(),
                                    )
                                    .clicked()
                                    {
                                        disable_bio = true;
                                    }
                                    ui.add_space(6.0);
                                } else {
                                    theme::banner(
                                        ui,
                                        "开启后，主密码会由 Android Keystore 中不可导出的 AES-256-GCM 密钥加密保存在本机；每次解锁需先通过系统指纹验证。保险库文件本身仍由主密码保护。",
                                        theme::Banner::Info,
                                    );
                                    ui.add_space(10.0);
                                    if bio_pending {
                                        theme::button_enabled(
                                            ui,
                                            "等待指纹验证…",
                                            14.0,
                                            Vec2::new(-1.0, 46.0),
                                            theme::Btn::primary(),
                                            false,
                                        );
                                    } else if primary_button(ui, "验证指纹并开启") {
                                        start_bio = Some(BioAction::Enable);
                                    }
                                    ui.add_space(6.0);
                                }
                                if let Some(err) = &self.bio_error {
                                    theme::banner(ui, err, theme::Banner::Error);
                                    ui.add_space(8.0);
                                }
                                if theme::button(
                                    ui,
                                    "取消",
                                    13.0,
                                    Vec2::new(-1.0, 42.0),
                                    theme::Btn::ghost(),
                                )
                                .clicked()
                                {
                                    close = true;
                                }
                            }
                        }
                    });
            });

        if let Some(action) = start_bio {
            self.start_biometric(action);
        } else if disable_bio {
            self.disable_biometric();
        } else if submit_pw {
            self.submit_change_password();
        } else if copy_export {
            self.copy_with_toast(&export_text, "已复制全部 otpauth:// 链接");
        } else if lock_now {
            self.settings_sheet = None;
            self.lock();
        } else if close {
            self.settings_sheet = None;
        }
    }

    /// 「添加」底部弹出面板：半透明遮罩 + 自底部滑入的选项卡片。
    fn ui_add_sheet(&mut self, ctx: &egui::Context) {
        let screen = ctx.content_rect();
        let t = sheet_progress(self.add_sheet_at);
        if t < 1.0 {
            ctx.request_repaint_after(Duration::from_millis(16));
        }

        // 遮罩：点击空白处关闭
        let mut close = false;
        egui::Area::new(Id::unique("add-sheet-backdrop"))
            .order(egui::Order::Middle)
            .fixed_pos(screen.min)
            .show(ctx, |ui| {
                let (rect, resp) = ui.allocate_exact_size(screen.size(), Sense::click());
                ui.painter()
                    .rect_filled(rect, 0.0, Color32::from_black_alpha((140.0 * t) as u8));
                if resp.clicked() {
                    close = true;
                }
            });

        let sheet_h = 292.0;
        let mut chosen: Option<SheetOption> = None;
        egui::Area::new(Id::unique("add-sheet"))
            .order(egui::Order::Foreground)
            .anchor(Align2::CENTER_BOTTOM, Vec2::new(0.0, (1.0 - t) * sheet_h))
            .constrain(false)
            .show(ctx, |ui| {
                Frame::new()
                    .fill(Color32::from_rgb(0x0E, 0x1A, 0x30))
                    .stroke(Stroke::new(1.0, theme::BORDER))
                    .corner_radius(CornerRadius {
                        nw: 26,
                        ne: 26,
                        sw: 0,
                        se: 0,
                    })
                    .inner_margin(Margin {
                        left: 18,
                        right: 18,
                        top: 10,
                        bottom: 16,
                    })
                    .show(ui, |ui| {
                        ui.set_width(screen.width() - 36.0);
                        // 顶部拖动条
                        let (bar, _) = ui.allocate_exact_size(
                            Vec2::new(ui.available_width(), 16.0),
                            Sense::hover(),
                        );
                        ui.painter().rect_filled(
                            Rect::from_center_size(bar.center(), Vec2::new(36.0, 4.0)),
                            CornerRadius::same(2),
                            theme::BORDER,
                        );
                        ui.add_space(2.0);
                        ui.vertical_centered(|ui| {
                            ui.label(RichText::new("添加令牌").size(17.0).color(theme::TEXT));
                        });
                        ui.add_space(10.0);
                        if sheet_option(
                            ui,
                            SheetOption::Scan,
                            "扫描二维码",
                            "用相机扫描 otpauth:// 二维码自动添加",
                        ) {
                            chosen = Some(SheetOption::Scan);
                        }
                        ui.add_space(8.0);
                        if sheet_option(
                            ui,
                            SheetOption::Key,
                            "输入激活码",
                            "粘贴激活码链接或认证器备份内容",
                        ) {
                            chosen = Some(SheetOption::Key);
                        }
                        ui.add_space(10.0);
                        if theme::button(
                            ui,
                            "取消",
                            13.5,
                            Vec2::new(-1.0, 42.0),
                            theme::Btn::ghost(),
                        )
                        .clicked()
                        {
                            close = true;
                        }
                    });
            });

        if let Some(action) = chosen {
            self.apply_sheet_action(action);
        } else if close {
            self.add_sheet = false;
        }
    }
}

impl eframe::App for OtpApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        if let Some(t) = &self.toast {
            if t.at.elapsed() > Duration::from_secs(3) {
                self.toast = None;
            }
        }
        if let Some((_, at)) = &self.pending_delete {
            if at.elapsed() > Duration::from_secs(3) {
                self.pending_delete = None;
            }
        }
        self.poll_biometric();

        egui::CentralPanel::default()
            .frame(
                Frame::new()
                    .fill(Color32::TRANSPARENT)
                    // 顶部留出一行空白（避开系统状态栏并让整体界面向下留白）
                    .inner_margin(Margin {
                        left: 18,
                        right: 18,
                        top: 46,
                        bottom: 16,
                    }),
            )
            .show(ui, |ui| {
                theme::paint_background(ui);
                match self.screen {
                    Screen::Setup => self.ui_setup(ui),
                    Screen::Locked => self.ui_locked(ui),
                    Screen::Unlocked => self.ui_unlocked(ui),
                }
            });

        if self.screen == Screen::Unlocked && self.add_sheet {
            self.ui_add_sheet(&ctx);
        }
        if self.screen == Screen::Unlocked && self.settings_sheet.is_some() {
            self.ui_settings_sheet(&ctx);
        }
        self.toast_overlay(&ctx);

        if self.screen == Screen::Unlocked || self.toast.is_some() || self.bio_pending.is_some() {
            ctx.request_repaint_after(Duration::from_millis(150));
        }
        if self.scan.is_some() {
            ctx.request_repaint_after(Duration::from_millis(50));
        }
    }
}

fn scan_placeholder(ui: &mut egui::Ui, title: &str, hint: &str) {
    Frame::new()
        .fill(theme::FIELD)
        .stroke(Stroke::new(1.0, theme::BORDER_SOFT))
        .corner_radius(CornerRadius::same(22))
        .inner_margin(Margin::same(18))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.set_min_height(214.0);
            ui.vertical_centered(|ui| {
                ui.add_space(26.0);
                // 取景框图标
                let (rect, _) = ui.allocate_exact_size(Vec2::new(104.0, 88.0), Sense::hover());
                let p = ui.painter();
                let c = rect.center();
                p.circle_filled(c, 40.0, theme::alpha(theme::ACCENT, 12));
                p.circle_stroke(c, 40.0, Stroke::new(1.0, theme::alpha(theme::ACCENT, 36)));
                let half = 23.0;
                let len = 11.0;
                let stroke = Stroke::new(2.6, theme::ACCENT);
                for (sx, sy) in [(-1.0_f32, -1.0_f32), (1.0, -1.0), (-1.0, 1.0), (1.0, 1.0)] {
                    let corner = c + Vec2::new(sx * half, sy * half);
                    p.line_segment([corner, corner - Vec2::new(sx * len, 0.0)], stroke);
                    p.line_segment([corner, corner - Vec2::new(0.0, sy * len)], stroke);
                }
                // 中心镜头
                p.circle_stroke(c, 9.0, Stroke::new(2.2, theme::alpha(theme::ACCENT, 200)));
                p.circle_filled(c, 3.2, theme::ACCENT);
                ui.add_space(14.0);
                ui.label(RichText::new(title).size(16.5).color(theme::TEXT));
                ui.add_space(6.0);
                ui.label(RichText::new(hint).size(12.5).color(theme::MUTED));
            });
        });
}

// ----------------------------------------------------------------------
// 自由函数组件
// ----------------------------------------------------------------------

/// 底部面板自下而上滑入的时长（秒）与缓动进度。
const SHEET_RISE_SECS: f32 = 0.50;

/// 0→1 的上滑进度：缓出三次曲线（起步轻快、接近顶部时慢慢落定）。
fn sheet_progress(at: Instant) -> f32 {
    let x = (at.elapsed().as_secs_f32() / SHEET_RISE_SECS).clamp(0.0, 1.0);
    1.0 - (1.0 - x).powi(3)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn text_field(ui: &mut egui::Ui, value: &mut String, hint: &str, password: bool) -> Response {
    ui.add(
        TextEdit::singleline(value)
            .password(password)
            .hint_text(RichText::new(hint).color(theme::FAINT).size(14.0))
            .desired_width(f32::INFINITY)
            .margin(Margin::symmetric(14, 12)),
    )
}

fn field_label(ui: &mut egui::Ui, text: &str) {
    ui.label(RichText::new(text).size(12.0).color(theme::MUTED));
}

fn primary_button(ui: &mut egui::Ui, text: &str) -> bool {
    theme::button(ui, text, 16.0, Vec2::new(-1.0, 50.0), theme::Btn::primary()).clicked()
}

/// 与 `theme::button` 一致的小按钮宽度估算（字号 ≤ 12 时左右内边距各 10）。
fn compact_button_width(ui: &egui::Ui, label: &str, font_size: f32) -> f32 {
    let galley = ui.painter().layout_no_wrap(
        label.to_owned(),
        FontId::new(font_size, FontFamily::Proportional),
        theme::TEXT,
    );
    galley.size().x + 20.0
}

fn draw_token_card(
    ui: &mut egui::Ui,
    idx: usize,
    token: &Token,
    now: u64,
    confirming_delete: bool,
    hotp_last: Option<&(u64, String, String)>,
    actions: &mut Vec<ListAction>,
) {
    Frame::new()
        .fill(theme::CARD)
        .corner_radius(CornerRadius::same(16))
        .inner_margin(Margin {
            left: 10,
            right: 10,
            top: 5,
            bottom: 5,
        })
        .stroke(Stroke::new(
            1.0,
            if confirming_delete {
                theme::alpha(theme::RED, 130)
            } else {
                theme::BORDER_SOFT
            },
        ))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing = Vec2::new(6.0, 2.0);
            // egui 的 horizontal 默认以 interact_size.y（全局 42pt）作为最小行高，
            // 会把卡片的头部行与验证码行都撑高；卡片内无需点击热区，收紧为内容高度。
            ui.spacing_mut().interact_size.y = 0.0;

            // 第一行（单行紧凑头部）：发行方/HOTP 徽标 + 名称（过长省略） + 删除
            let delete_label = if confirming_delete {
                "确认删除"
            } else {
                "删除"
            };
            let delete_w = compact_button_width(ui, delete_label, 10.5);
            // 固定行高 22pt，让 16pt 徽标、12.5pt 名称与 22pt 删除按钮共用同一垂直中线
            ui.allocate_ui_with_layout(
                Vec2::new(ui.available_width(), 22.0),
                Layout::left_to_right(Align::Center),
                |ui| {
                    ui.spacing_mut().item_spacing.x = 5.0;
                    if !token.issuer.is_empty() {
                        theme::chip_compact(ui, &token.issuer, theme::ACCENT, theme::CHIP_BG);
                    }
                    if token.kind == Kind::Hotp {
                        theme::chip_compact(
                            ui,
                            "HOTP",
                            theme::YELLOW,
                            theme::alpha(theme::YELLOW, 24),
                        );
                    }
                    let name_w = (ui.available_width() - delete_w - 5.0).max(24.0);
                    ui.allocate_ui_with_layout(
                        Vec2::new(name_w, 20.0),
                        Layout::left_to_right(Align::Center),
                        |ui| {
                            ui.set_max_width(name_w);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(&token.name).size(12.5).color(theme::TEXT),
                                )
                                .truncate(),
                            );
                        },
                    );
                    let gap = (ui.available_width() - delete_w).max(0.0);
                    ui.add_space(gap);
                    let style = if confirming_delete {
                        theme::Btn::danger()
                    } else {
                        theme::Btn::ghost().with_fg(theme::FAINT)
                    };
                    if theme::button(ui, delete_label, 10.5, Vec2::new(0.0, 22.0), style).clicked()
                    {
                        actions.push(ListAction::Delete(idx));
                    }
                },
            );

            let tc: TokenCode = match token.code_at(now) {
                Ok(tc) => tc,
                Err(e) => {
                    ui.label(
                        RichText::new(format!("生成验证码失败: {e}"))
                            .size(12.0)
                            .color(theme::RED),
                    );
                    return;
                }
            };

            match token.kind {
                Kind::Totp => {
                    let frac = (tc.remaining as f32 / tc.period.max(1) as f32).clamp(0.0, 1.0);
                    let color = if frac > 0.5 {
                        theme::GREEN
                    } else if frac > 0.2 {
                        theme::YELLOW
                    } else {
                        theme::RED
                    };
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 0.0;
                        ui.label(
                            RichText::new(&tc.grouped)
                                .font(FontId::new(32.0, FontFamily::Monospace))
                                .line_height(Some(34.0))
                                .color(theme::TEXT),
                        );
                        let gap = (ui.available_width() - 27.0).max(0.0);
                        ui.add_space(gap);
                        theme::timer_ring(ui, frac, tc.remaining, color, 27.0);
                    });
                }
                Kind::Hotp => {
                    // 若本令牌刚生成过验证码（计数器已 +1），展示刚生成的那一个
                    let fresh = hotp_last.filter(|(used, _, _)| used + 1 == token.counter);
                    let shown = match fresh {
                        Some((_, _, grouped)) => grouped.as_str(),
                        None => tc.grouped.as_str(),
                    };
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 0.0;
                        ui.label(
                            RichText::new(shown)
                                .font(FontId::new(32.0, FontFamily::Monospace))
                                .line_height(Some(34.0))
                                .color(theme::TEXT),
                        );
                        let btn_w = compact_button_width(ui, "生成验证码", 10.5);
                        let gap = (ui.available_width() - btn_w).max(0.0);
                        ui.add_space(gap);
                        if theme::button(
                            ui,
                            "生成验证码",
                            10.5,
                            Vec2::new(0.0, 22.0),
                            theme::Btn::primary(),
                        )
                        .clicked()
                        {
                            actions.push(ListAction::Hotp(idx));
                        }
                    });
                }
            }
        });
}

/// 首页空状态：插画 + 「添加令牌」入口按钮。
fn draw_empty_state(ui: &mut egui::Ui, add: &mut bool) {
    ui.add_space(46.0);
    ui.vertical_centered(|ui| {
        let (rect, _) = ui.allocate_exact_size(Vec2::new(132.0, 132.0), Sense::hover());
        let c = rect.center();
        let p = ui.painter();
        p.circle_filled(c, 62.0, theme::alpha(theme::ACCENT, 8));
        p.circle_filled(c, 48.0, theme::alpha(theme::ACCENT, 12));
        p.circle_stroke(c, 48.0, Stroke::new(1.0, theme::alpha(theme::ACCENT, 44)));
        // 钥匙孔
        p.circle_filled(c + Vec2::new(0.0, -9.0), 9.5, theme::ACCENT);
        p.rect_filled(
            Rect::from_center_size(c + Vec2::new(0.0, 11.0), Vec2::new(7.5, 19.0)),
            CornerRadius::same(4),
            theme::ACCENT,
        );
        // 星点
        p.circle_filled(
            c + Vec2::new(36.0, -32.0),
            2.6,
            theme::alpha(theme::VIOLET, 220),
        );
        p.circle_filled(
            c + Vec2::new(-40.0, 24.0),
            2.0,
            theme::alpha(theme::ACCENT, 180),
        );
        p.circle_filled(
            c + Vec2::new(-30.0, -38.0),
            1.6,
            theme::alpha(theme::ACCENT, 140),
        );
        ui.add_space(10.0);
        ui.label(RichText::new("还没有令牌").size(20.0).color(theme::TEXT));
        ui.add_space(6.0);
        ui.label(
            RichText::new("扫描二维码或输入激活码，添加你的第一个令牌")
                .size(12.5)
                .color(theme::MUTED),
        );
    });
    ui.add_space(26.0);
    let w = ui.available_width().min(300.0);
    ui.vertical_centered(|ui| {
        ui.allocate_ui_with_layout(Vec2::new(w, 60.0), Layout::top_down(Align::Center), |ui| {
            ui.set_width(w);
            if theme::button(
                ui,
                "＋ 添加令牌",
                14.5,
                Vec2::new(-1.0, 48.0),
                theme::Btn::primary(),
            )
            .clicked()
            {
                *add = true;
            }
        });
    });
}

/// 「添加」底部面板的选项卡片（图标 + 标题 + 说明 + 箭头）。返回是否被点击。
fn sheet_option(ui: &mut egui::Ui, action: SheetOption, title: &str, subtitle: &str) -> bool {
    let width = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 78.0), Sense::click());
    if !ui.is_rect_visible(rect) {
        return resp.clicked();
    }
    let hovered = resp.hovered();
    let p = ui.painter();
    let radius = CornerRadius::same(18);
    p.rect_filled(
        rect,
        radius,
        if hovered { theme::CARD_HI } else { theme::CARD },
    );
    p.rect_stroke(
        rect,
        radius,
        Stroke::new(
            1.0,
            if hovered {
                theme::alpha(theme::ACCENT, 150)
            } else {
                theme::BORDER_SOFT
            },
        ),
        StrokeKind::Inside,
    );

    // 左侧圆形图标底
    let icon_rect = Rect::from_center_size(
        Pos2::new(rect.left() + 41.0, rect.center().y),
        Vec2::splat(44.0),
    );
    p.rect_filled(
        icon_rect,
        CornerRadius::same(14),
        theme::alpha(theme::ACCENT, if hovered { 34 } else { 20 }),
    );
    let ic = icon_rect.center();
    let stroke = Stroke::new(2.0, theme::ACCENT);
    match action {
        SheetOption::Scan => {
            // 取景框四角 + 中心点
            let half = 8.5;
            let len = 5.0;
            for (sx, sy) in [(-1.0_f32, -1.0_f32), (1.0, -1.0), (-1.0, 1.0), (1.0, 1.0)] {
                let corner = ic + Vec2::new(sx * half, sy * half);
                p.line_segment([corner, corner - Vec2::new(sx * len, 0.0)], stroke);
                p.line_segment([corner, corner - Vec2::new(0.0, sy * len)], stroke);
            }
            p.circle_filled(ic, 2.4, theme::ACCENT);
        }
        SheetOption::Key | SheetOption::Password => {
            // 钥匙：圆环 + 钥匙杆 + 齿
            p.circle_stroke(Pos2::new(ic.x - 4.6, ic.y), 5.2, stroke);
            p.line_segment(
                [Pos2::new(ic.x + 0.4, ic.y), Pos2::new(ic.x + 9.6, ic.y)],
                stroke,
            );
            p.line_segment(
                [
                    Pos2::new(ic.x + 9.6, ic.y),
                    Pos2::new(ic.x + 9.6, ic.y + 4.2),
                ],
                stroke,
            );
            p.line_segment(
                [
                    Pos2::new(ic.x + 5.8, ic.y),
                    Pos2::new(ic.x + 5.8, ic.y + 3.2),
                ],
                stroke,
            );
        }
        SheetOption::Export => {
            // 托盘 + 向上箭头
            p.line_segment(
                [Pos2::new(ic.x, ic.y + 5.5), Pos2::new(ic.x, ic.y - 7.5)],
                stroke,
            );
            p.line_segment(
                [
                    Pos2::new(ic.x - 5.5, ic.y - 2.0),
                    Pos2::new(ic.x, ic.y - 7.5),
                ],
                stroke,
            );
            p.line_segment(
                [
                    Pos2::new(ic.x + 5.5, ic.y - 2.0),
                    Pos2::new(ic.x, ic.y - 7.5),
                ],
                stroke,
            );
            let tray = vec![
                Pos2::new(ic.x - 9.5, ic.y + 4.0),
                Pos2::new(ic.x - 9.5, ic.y + 10.0),
                Pos2::new(ic.x + 9.5, ic.y + 10.0),
                Pos2::new(ic.x + 9.5, ic.y + 4.0),
            ];
            p.add(egui::Shape::line(tray, Stroke::new(2.0, theme::ACCENT)));
        }
        SheetOption::Fingerprint => {
            // 三道同心指纹弧
            p.circle_stroke(ic, 10.2, Stroke::new(1.8, theme::ACCENT));
            p.circle_stroke(ic, 6.2, Stroke::new(1.8, theme::ACCENT));
            p.circle_stroke(
                ic + Vec2::new(0.0, 1.0),
                2.4,
                Stroke::new(1.8, theme::ACCENT),
            );
            p.line_segment(
                [Pos2::new(ic.x, ic.y + 2.4), Pos2::new(ic.x, ic.y + 9.5)],
                Stroke::new(1.8, theme::ACCENT),
            );
        }
        SheetOption::Lock => {
            // 挂锁：锁梁 + 锁体
            p.circle_stroke(
                Pos2::new(ic.x, ic.y - 3.0),
                5.6,
                Stroke::new(2.0, theme::ACCENT),
            );
            p.rect_filled(
                Rect::from_center_size(Pos2::new(ic.x, ic.y + 4.2), Vec2::new(15.0, 11.0)),
                CornerRadius::same(3),
                theme::ACCENT,
            );
        }
    }

    p.text(
        Pos2::new(rect.left() + 76.0, rect.center().y - 10.0),
        Align2::LEFT_CENTER,
        title,
        FontId::new(15.0, FontFamily::Proportional),
        theme::TEXT,
    );
    p.text(
        Pos2::new(rect.left() + 76.0, rect.center().y + 11.0),
        Align2::LEFT_CENTER,
        subtitle,
        FontId::new(10.5, FontFamily::Proportional),
        theme::MUTED,
    );
    p.text(
        Pos2::new(rect.right() - 18.0, rect.center().y),
        Align2::RIGHT_CENTER,
        "→",
        FontId::new(16.0, FontFamily::Proportional),
        if hovered { theme::ACCENT } else { theme::FAINT },
    );
    resp.clicked()
}

/// 「选择备份文件」卡片按钮（Android SAF）。返回是否被点击。
fn picker_card(ui: &mut egui::Ui, picking: bool) -> bool {
    let width = ui.available_width();
    let sense = if picking {
        Sense::hover()
    } else {
        Sense::click()
    };
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 78.0), sense);
    let hovered = !picking && resp.hovered();
    let p = ui.painter();
    let radius = CornerRadius::same(18);
    p.rect_filled(
        rect,
        radius,
        if hovered { theme::CARD_HI } else { theme::CARD },
    );
    p.rect_stroke(
        rect,
        radius,
        Stroke::new(
            1.0,
            if hovered {
                theme::alpha(theme::ACCENT, 150)
            } else {
                theme::BORDER
            },
        ),
        egui::StrokeKind::Inside,
    );

    // 左侧图标：圆角方块 + 上传箭头 + 托盘
    let icon_rect = Rect::from_center_size(
        Pos2::new(rect.left() + 40.0, rect.center().y),
        Vec2::splat(42.0),
    );
    p.rect_filled(
        icon_rect,
        CornerRadius::same(13),
        theme::alpha(theme::ACCENT, 22),
    );
    let ic = icon_rect.center();
    let arrow = if picking { theme::FAINT } else { theme::ACCENT };
    let st = Stroke::new(2.0, arrow);
    p.line_segment(
        [Pos2::new(ic.x, ic.y + 5.0), Pos2::new(ic.x, ic.y - 7.0)],
        st,
    );
    p.line_segment(
        [
            Pos2::new(ic.x - 5.5, ic.y - 1.5),
            Pos2::new(ic.x, ic.y - 7.0),
        ],
        st,
    );
    p.line_segment(
        [
            Pos2::new(ic.x + 5.5, ic.y - 1.5),
            Pos2::new(ic.x, ic.y - 7.0),
        ],
        st,
    );
    let tray = vec![
        Pos2::new(ic.x - 9.5, ic.y + 4.0),
        Pos2::new(ic.x - 9.5, ic.y + 10.0),
        Pos2::new(ic.x + 9.5, ic.y + 10.0),
        Pos2::new(ic.x + 9.5, ic.y + 4.0),
    ];
    p.add(egui::Shape::line(tray, Stroke::new(2.0, arrow)));

    let (title, sub, title_color) = if picking {
        (
            "正在等待选择文件…",
            "请在弹出的系统窗口中选择备份文件",
            theme::FAINT,
        )
    } else {
        ("选择备份文件", "明文或加密备份 · 最大 4 MB", theme::TEXT)
    };
    p.text(
        Pos2::new(rect.left() + 72.0, rect.center().y - 10.0),
        Align2::LEFT_CENTER,
        title,
        FontId::new(14.5, FontFamily::Proportional),
        title_color,
    );
    p.text(
        Pos2::new(rect.left() + 72.0, rect.center().y + 11.0),
        Align2::LEFT_CENTER,
        sub,
        FontId::new(11.0, FontFamily::Proportional),
        theme::FAINT,
    );
    if !picking {
        p.text(
            Pos2::new(rect.right() - 18.0, rect.center().y),
            Align2::RIGHT_CENTER,
            "→",
            FontId::new(16.0, FontFamily::Proportional),
            if hovered { theme::ACCENT } else { theme::FAINT },
        );
    }
    resp.clicked()
}
