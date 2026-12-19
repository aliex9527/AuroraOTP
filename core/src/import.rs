//! 第三方认证器备份导入。
//!
//! 支持的主流格式：
//! - **Google Authenticator**：`otpauth-migration://offline?data=...` 迁移二维码/链接（protobuf）
//! - **Aegis Authenticator**：明文 JSON 与加密 JSON（scrypt + AES-256-GCM 槽位）
//! - **2FAS**：明文 `.2fas` / JSON 与加密备份（PBKDF2-HMAC-SHA256 + AES-256-GCM）
//! - **andOTP**：明文 JSON 与密码保护二进制备份（PBKDF2-HMAC-SHA1 + AES-256-GCM）
//! - **Ente Auth**：明文导出（`otpauth://` 文本列表）
//! - **FreeOTP / FreeOTP+**：JSON 导出（`tokens` 数组）
//! - **Bitwarden / Bitwarden Authenticator**：未加密 JSON 导出（`login.totp`）
//! - 任意包含 `otpauth://` 链接的文本/JSON（通用兜底）

use aes_gcm::aead::{Aead, KeyInit, Payload, consts::U12};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use serde_json::Value;
use sha1::Sha1;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::otp::{Algorithm, Kind, encode_base32, normalize_base32};
use crate::vault::Token;

/// 一次导入解析出的令牌集合与诊断信息。
#[derive(Debug, Clone, Default)]
pub struct ImportBatch {
    /// 来源显示名，例如 `Aegis`、`Google Authenticator`
    pub source: String,
    /// 成功解析的令牌
    pub tokens: Vec<Token>,
    /// 跳过/告警（例如不支持 Steam 令牌）
    pub notes: Vec<String>,
    /// 单条解析失败的原因
    pub errors: Vec<String>,
}

impl ImportBatch {
    fn new(source: &str) -> Self {
        Self {
            source: source.to_string(),
            ..Self::default()
        }
    }

    fn note(&mut self, msg: impl Into<String>) {
        if self.notes.len() < 12 {
            self.notes.push(msg.into());
        }
    }

    fn error(&mut self, msg: impl Into<String>) {
        if self.errors.len() < 12 {
            self.errors.push(msg.into());
        }
    }

    fn push_token(&mut self, label: &str, res: Result<Token, String>) {
        match res {
            Ok(token) => self.tokens.push(token),
            Err(e) => self.error(format!("{label}：{e}")),
        }
    }
}

/// 解析结果：要么可直接导入，要么需要用户输入备份密码。
pub enum ImportOutcome {
    Ready(ImportBatch),
    Encrypted(EncryptedImport),
}

impl ImportOutcome {
    fn ready_or_err(batch: ImportBatch) -> Result<Self, String> {
        if batch.tokens.is_empty() && batch.errors.is_empty() {
            if let Some(note) = batch.notes.first() {
                return Err(format!("{} 备份中没有可导入的令牌（{note}）", batch.source));
            }
            return Err(format!("{} 备份中没有可导入的令牌", batch.source));
        }
        Ok(ImportOutcome::Ready(batch))
    }
}

/// 需要密码解密的第三方加密备份。
pub struct EncryptedImport {
    source: &'static str,
    inner: EncryptedInner,
}

enum EncryptedInner {
    Aegis {
        db_b64: String,
        nonce: Vec<u8>,
        tag: Vec<u8>,
        slots: Vec<AegisSlot>,
    },
    TwoFas {
        /// 密文 + 末尾 16 字节 GCM tag
        ciphertext: Vec<u8>,
        salt: Vec<u8>,
        iv: Vec<u8>,
    },
    AndOtp {
        iterations: u32,
        salt: [u8; 12],
        iv: [u8; 12],
        ciphertext: Vec<u8>,
    },
}

struct AegisSlot {
    n: u64,
    r: u32,
    p: u32,
    salt: Vec<u8>,
    key: Vec<u8>,
    nonce: Vec<u8>,
    tag: Vec<u8>,
}

impl EncryptedImport {
    /// 来源显示名，例如 `Aegis`
    pub fn source_label(&self) -> &'static str {
        self.source
    }

    /// 解密并解析出令牌。
    pub fn decrypt(&self, password: &str) -> Result<ImportBatch, String> {
        if password.is_empty() {
            return Err("请输入导出时设置的备份密码".to_string());
        }
        match &self.inner {
            EncryptedInner::Aegis {
                db_b64,
                nonce,
                tag,
                slots,
            } => decrypt_aegis(password, db_b64, nonce, tag, slots),
            EncryptedInner::TwoFas {
                ciphertext,
                salt,
                iv,
            } => decrypt_twofas(password, ciphertext, salt, iv),
            EncryptedInner::AndOtp {
                iterations,
                salt,
                iv,
                ciphertext,
            } => decrypt_andotp(password, *iterations, salt, iv, ciphertext),
        }
    }
}

/// 解析文本形式的导入内容（粘贴的链接/JSON、选择文件读取的文本）。
pub fn parse_import_text(input: &str) -> Result<ImportOutcome, String> {
    let text = input.strip_prefix('\u{feff}').unwrap_or(input).trim();
    if text.is_empty() {
        return Err("导入内容为空".to_string());
    }
    let first = text.as_bytes()[0];
    if first == b'{' || first == b'[' {
        // JSON 备份
        let value: Value = serde_json::from_str(text).map_err(|e| format!("JSON 解析失败：{e}"))?;
        return dispatch_json(&value);
    }
    // 其余按链接文本处理：otpauth:// 链接列表，或 Google Authenticator 迁移链接
    let links = extract_links(text);
    if links.is_empty() {
        return Err(
            "未找到可导入的内容。请粘贴 otpauth:// 链接、Google Authenticator 迁移链接，或 Aegis / 2FAS / andOTP / Bitwarden 等导出的 JSON。"
                .to_string(),
        );
    }
    parse_links(&links)
}

/// 解析任意字节的导入内容（用于「选择文件」）：文本走 [`parse_import_text`]，
/// 非 UTF-8 的二进制文件会识别为 andOTP 密码保护备份（`.json.aes`）。
pub fn parse_import_bytes(bytes: &[u8]) -> Result<ImportOutcome, String> {
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    match std::str::from_utf8(bytes) {
        Ok(text) => parse_import_text(text),
        Err(_) => parse_andotp_encrypted_bytes(bytes),
    }
}

// ---------------------------------------------------------------------------
// 链接与 Google Authenticator 迁移码
// ---------------------------------------------------------------------------

fn extract_links(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    loop {
        let lower = rest.to_ascii_lowercase();
        let Some(pos) = lower.find("otpauth") else {
            break;
        };
        let tail = &rest[pos..];
        let lower_tail = &lower[pos..];
        let is_migration = lower_tail.starts_with("otpauth-migration://");
        let is_uri = lower_tail.starts_with("otpauth://");
        if is_migration || is_uri {
            let end = tail
                .find(|c: char| {
                    c.is_whitespace()
                        || matches!(c, '"' | '\'' | '<' | '>' | '`' | ')' | ']' | '}' | ',')
                })
                .unwrap_or(tail.len());
            let link = tail[..end].trim_end_matches(['.', ';', '。', '，', '、']);
            if link.len() > "otpauth://".len() {
                out.push(link.to_string());
            }
            rest = &tail[end..];
        } else {
            rest = &tail["otpauth".len()..];
        }
        if rest.is_empty() {
            break;
        }
    }
    out
}

fn parse_links(links: &[String]) -> Result<ImportOutcome, String> {
    let has_migration = links
        .iter()
        .any(|l| l.to_ascii_lowercase().starts_with("otpauth-migration://"));
    let mut batch = ImportBatch::new(if has_migration {
        "Google Authenticator"
    } else {
        "otpauth 链接"
    });
    for link in links {
        if link
            .to_ascii_lowercase()
            .starts_with("otpauth-migration://")
        {
            if has_migration {
                batch.source = "Google Authenticator".to_string();
            }
            parse_one_migration(link, &mut batch);
        } else {
            match Token::from_uri(link) {
                Ok(token) => batch.tokens.push(token),
                Err(e) => batch.error(e.to_string()),
            }
        }
    }
    if batch.tokens.is_empty() && batch.errors.is_empty() {
        batch.error("链接中没有可解析的令牌");
    }
    ImportOutcome::ready_or_err(batch)
}

/// 保留 `+` 的百分号解码（迁移链接里的 Base64 可能直接含 `+`）。
fn percent_decode_keep_plus(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

fn extract_migration_data(link: &str) -> Option<String> {
    let (_, query) = link.split_once('?')?;
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if k.eq_ignore_ascii_case("data") {
            // data 值可能被百分号编码；解码后按 ASCII 重新拼成字符串给 Base64 解码
            let raw = percent_decode_keep_plus(v);
            return Some(String::from_utf8_lossy(&raw).into_owned());
        }
    }
    None
}

fn parse_one_migration(link: &str, batch: &mut ImportBatch) {
    let Some(data_text) = extract_migration_data(link) else {
        batch.error("Google Authenticator 迁移链接缺少 data 参数");
        return;
    };
    let cleaned: String = data_text.chars().filter(|c| !c.is_whitespace()).collect();
    let Ok(payload) = b64_decode_any(&cleaned) else {
        batch.error("Google Authenticator 迁移码的 data 不是有效的 Base64");
        return;
    };
    parse_migration_payload(&payload, batch);
}

/// 极简 protobuf 读取器（仅需 varint 与 length-delimited 字段）。
struct Pb<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Pb<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn eof(&self) -> bool {
        self.pos >= self.buf.len()
    }

    fn varint(&mut self) -> Option<u64> {
        let mut result: u64 = 0;
        let mut shift = 0u32;
        loop {
            let b = *self.buf.get(self.pos)?;
            self.pos += 1;
            if shift >= 64 {
                return None;
            }
            result |= ((b & 0x7f) as u64) << shift;
            if b & 0x80 == 0 {
                return Some(result);
            }
            shift += 7;
        }
    }

    fn bytes(&mut self) -> Option<&'a [u8]> {
        let len = self.varint()? as usize;
        let end = self.pos.checked_add(len)?;
        let slice = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }

    fn skip(&mut self, wire: u64) -> Option<()> {
        match wire {
            0 => {
                self.varint()?;
            }
            1 => {
                self.pos = self.pos.checked_add(8)?;
            }
            2 => {
                self.bytes()?;
            }
            5 => {
                self.pos = self.pos.checked_add(4)?;
            }
            _ => return None,
        }
        if self.pos > self.buf.len() {
            return None;
        }
        Some(())
    }
}

fn parse_migration_payload(payload: &[u8], batch: &mut ImportBatch) {
    let mut pb = Pb::new(payload);
    let mut entries: Vec<&[u8]> = Vec::new();
    let mut version: Option<u64> = None;
    while !pb.eof() {
        let Some(key) = pb.varint() else {
            batch.error("Google Authenticator 迁移码数据损坏");
            return;
        };
        let field = key >> 3;
        let wire = key & 0x07;
        match (field, wire) {
            (1, 0) => version = pb.varint(),
            (5, 2) => match pb.bytes() {
                Some(b) => entries.push(b),
                None => {
                    batch.error("Google Authenticator 迁移码数据损坏");
                    return;
                }
            },
            _ => {
                if pb.skip(wire).is_none() {
                    batch.error("Google Authenticator 迁移码数据损坏");
                    return;
                }
            }
        }
    }
    if let Some(v) = version
        && v != 0
        && v != 1
    {
        batch.note(format!("迁移码版本为 {v}，已尝试按版本 1 解析"));
    }
    if entries.is_empty() {
        batch.error("迁移码中没有令牌");
        return;
    }
    for entry in entries {
        match parse_migration_entry(entry) {
            Ok(Some(token)) => batch.tokens.push(token),
            Ok(None) => {} // 已在内部记录跳过原因
            Err(e) => batch.error(format!("Google Authenticator 条目：{e}")),
        }
    }
}

fn parse_migration_entry(entry: &[u8]) -> Result<Option<Token>, String> {
    let mut pb = Pb::new(entry);
    let mut secret: Vec<u8> = Vec::new();
    let mut name = String::new();
    let mut issuer = String::new();
    let mut algorithm: u64 = 0;
    let mut digits_enum: u64 = 0;
    let mut type_enum: u64 = 0;
    let mut counter: u64 = 0;
    while !pb.eof() {
        let key = pb.varint().ok_or("条目数据损坏")?;
        let field = key >> 3;
        let wire = key & 0x07;
        match (field, wire) {
            (1, 2) => secret = pb.bytes().ok_or("secret 字段损坏")?.to_vec(),
            (2, 2) => {
                name = String::from_utf8_lossy(pb.bytes().ok_or("name 字段损坏")?).into_owned();
            }
            (3, 2) => {
                issuer = String::from_utf8_lossy(pb.bytes().ok_or("issuer 字段损坏")?).into_owned();
            }
            (4, 0) => algorithm = pb.varint().ok_or("algorithm 字段损坏")?,
            (5, 0) => digits_enum = pb.varint().ok_or("digits 字段损坏")?,
            (6, 0) => type_enum = pb.varint().ok_or("type 字段损坏")?,
            (7, 0) => counter = pb.varint().ok_or("counter 字段损坏")?,
            _ => pb.skip(wire).ok_or("条目数据损坏")?,
        }
    }
    if secret.is_empty() {
        return Err("缺少 secret".to_string());
    }
    let alg = match algorithm {
        0 | 1 => Algorithm::Sha1,
        2 => Algorithm::Sha256,
        3 => Algorithm::Sha512,
        4 => return Err("不支持 MD5 算法，已跳过".to_string()),
        other => return Err(format!("不支持的算法枚举值 {other}")),
    };
    let digits: u64 = match digits_enum {
        0 | 1 => 6,
        2 => 8,
        other => return Err(format!("不支持的位数枚举值 {other}")),
    };
    let kind = match type_enum {
        0 | 2 => Kind::Totp,
        1 => Kind::Hotp,
        other => return Err(format!("不支持的令牌类型枚举值 {other}")),
    };
    let secret_b32 = encode_base32(&secret);
    let (name, issuer) = clean_names(&name, &issuer);
    if name.is_empty() {
        return Err("缺少账户名称".to_string());
    }
    let period = if kind == Kind::Totp { 30 } else { 30 };
    let token = Token {
        name,
        issuer,
        secret: secret_b32,
        algorithm: alg,
        digits: digits as u32,
        period,
        kind,
        counter: if kind == Kind::Hotp { counter } else { 0 },
    };
    token.validate().map_err(|e| e.to_string())?;
    Ok(Some(token))
}

// ---------------------------------------------------------------------------
// JSON 分派
// ---------------------------------------------------------------------------

fn dispatch_json(root: &Value) -> Result<ImportOutcome, String> {
    match root {
        Value::Object(map) => {
            // Aegis：{ version, header, db }
            if map.contains_key("db") && (map.contains_key("header") || map.contains_key("version"))
            {
                return parse_aegis(root);
            }
            // Ente Auth 加密导出：{ version, kdfParams, encryptedData, encryptionNonce }
            if map.contains_key("encryptedData") && map.contains_key("kdfParams") {
                return Err(
                    "检测到 Ente Auth 加密导出。当前版本暂不支持解密 Ente 加密备份，请在 Ente Auth 的「导出」中选择「明文 (Plain text)」导出 .txt 文件后再导入。"
                        .to_string(),
                );
            }
            // 2FAS：{ services: [...] } 或 { servicesEncrypted: "..." }
            if map.contains_key("services") || map.contains_key("servicesEncrypted") {
                return parse_2fas_root(root);
            }
            // FreeOTP+：{ tokens: [...] }
            if map.contains_key("tokens") {
                return parse_freeotp(root);
            }
            // Bitwarden / Bitwarden Authenticator：{ encrypted, items: [...] }
            if let Some(items) = map.get("items").and_then(|v| v.as_array()) {
                let looks_bitwarden = map.contains_key("encrypted")
                    || map.contains_key("folders")
                    || items.iter().any(|it| it.get("login").is_some());
                if looks_bitwarden {
                    return parse_bitwarden(root);
                }
            }
            // 通用兜底：递归收集 JSON 中的 otpauth 链接
            let mut links = Vec::new();
            collect_links_from_json(root, &mut links);
            if !links.is_empty() {
                return parse_links(&links);
            }
            Err("无法识别的 JSON 备份格式。支持 Aegis、2FAS、andOTP、FreeOTP+、Bitwarden 等导出的 JSON。".to_string())
        }
        Value::Array(arr) => {
            if arr.is_empty() {
                return Err("备份内容为空".to_string());
            }
            let any_2fas = arr
                .iter()
                .any(|v| v.get("otp").map(|o| o.is_object()).unwrap_or(false));
            if any_2fas {
                return parse_2fas_root(root);
            }
            let any_andotp = arr
                .iter()
                .any(|v| v.get("secret").and_then(|s| s.as_str()).is_some());
            if any_andotp {
                let mut batch = ImportBatch::new("andOTP");
                parse_andotp_entries(arr, &mut batch);
                ImportOutcome::ready_or_err(batch)
            } else {
                let mut links = Vec::new();
                collect_links_from_json(root, &mut links);
                if !links.is_empty() {
                    return parse_links(&links);
                }
                Err("无法识别的 JSON 数组备份格式".to_string())
            }
        }
        _ => Err("无法识别的导入内容".to_string()),
    }
}

fn collect_links_from_json(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) => {
            if s.contains("otpauth://") || s.contains("otpauth-migration://") {
                out.extend(extract_links(s));
            }
        }
        Value::Array(arr) => {
            for x in arr {
                collect_links_from_json(x, out);
            }
        }
        Value::Object(map) => {
            for x in map.values() {
                collect_links_from_json(x, out);
            }
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// Aegis
// ---------------------------------------------------------------------------

fn parse_aegis(root: &Value) -> Result<ImportOutcome, String> {
    let db = root.get("db").ok_or("Aegis 备份缺少 db 字段")?;
    if db.is_object() {
        // 明文 Aegis 备份
        let mut batch = ImportBatch::new("Aegis");
        parse_aegis_db(db, &mut batch);
        return ImportOutcome::ready_or_err(batch);
    }
    let db_b64 = db.as_str().ok_or("Aegis 备份的 db 字段格式无效")?;
    let header = root.get("header").ok_or("Aegis 加密备份缺少 header 字段")?;
    let params = header
        .get("params")
        .ok_or("Aegis 加密备份缺少 header.params")?;
    let nonce = hex_decode(jstr(params, "nonce")).map_err(|_| "Aegis 备份的 nonce 无法解码")?;
    let tag = hex_decode(jstr(params, "tag")).map_err(|_| "Aegis 备份的 tag 无法解码")?;
    let slots_v = header
        .get("slots")
        .and_then(|s| s.as_array())
        .ok_or("Aegis 加密备份缺少 header.slots 字段")?;
    let mut slots = Vec::new();
    for slot in slots_v {
        let typ = ju64(slot, "type").unwrap_or(0);
        if typ != 1 {
            // 0 = Raw / 2 = Biometric，无法用密码解密，忽略
            continue;
        }
        let key = hex_decode(jstr(slot, "key")).map_err(|_| "Aegis 密码槽的 key 无法解码")?;
        let kp = slot
            .get("key_params")
            .ok_or("Aegis 密码槽缺少 key_params 字段")?;
        let kp_nonce =
            hex_decode(jstr(kp, "nonce")).map_err(|_| "Aegis 密码槽的 nonce 无法解码")?;
        let kp_tag = hex_decode(jstr(kp, "tag")).map_err(|_| "Aegis 密码槽的 tag 无法解码")?;
        let salt_raw = if !jstr(slot, "salt").is_empty() {
            jstr(slot, "salt").to_string()
        } else if !jstr(slot, "password").is_empty() {
            // 旧版导出字段名为 password，内容为 salt
            jstr(slot, "password").to_string()
        } else {
            return Err("Aegis 密码槽缺少 salt 字段".to_string());
        };
        let salt = hex_decode(&salt_raw).or_else(|_| b64_decode_any(&salt_raw))?;
        let n = ju64(slot, "n").unwrap_or(32768);
        let r = ju64(slot, "r").unwrap_or(8) as u32;
        let p = ju64(slot, "p").unwrap_or(1) as u32;
        slots.push(AegisSlot {
            n,
            r,
            p,
            salt,
            key,
            nonce: kp_nonce,
            tag: kp_tag,
        });
    }
    if slots.is_empty() {
        return Err(
            "该 Aegis 备份没有可用的密码槽（未设置导出密码，或仅使用了生物识别/原始密钥），无法用密码解密。请在 Aegis 中重新导出并设置密码，或导出明文 JSON。"
                .to_string(),
        );
    }
    Ok(ImportOutcome::Encrypted(EncryptedImport {
        source: "Aegis",
        inner: EncryptedInner::Aegis {
            db_b64: db_b64.to_string(),
            nonce,
            tag,
            slots,
        },
    }))
}

fn parse_aegis_db(db: &Value, batch: &mut ImportBatch) {
    let Some(entries) = db.get("entries").and_then(|e| e.as_array()) else {
        batch.error("Aegis 数据库缺少 entries 字段");
        return;
    };
    for entry in entries {
        let typ = jstr(entry, "type").to_ascii_lowercase();
        let entry_name = jstr(entry, "name");
        let issuer = jstr(entry, "issuer");
        let info = entry.get("info").cloned().unwrap_or(Value::Null);
        let label = if issuer.is_empty() {
            entry_name.to_string()
        } else {
            format!("{issuer}:{entry_name}")
        };
        let kind = match typ.as_str() {
            "totp" => Kind::Totp,
            "hotp" => Kind::Hotp,
            "steam" | "yandex" | "motp" | "" => {
                batch.note(format!("跳过不支持的 Aegis 令牌类型 {typ}：{label}"));
                continue;
            }
            other => {
                batch.note(format!("跳过不支持的 Aegis 令牌类型 {other}：{label}"));
                continue;
            }
        };
        let algo_s = jstr(&info, "algo");
        let alg = match parse_algorithm_str(if algo_s.is_empty() { "SHA1" } else { algo_s }) {
            Ok(a) => a,
            Err(e) => {
                batch.error(format!("Aegis {label}：{e}"));
                continue;
            }
        };
        let digits = ju64(&info, "digits").unwrap_or(6);
        let period = ju64(&info, "period").unwrap_or(30);
        let counter = ju64(&info, "counter")
            .or_else(|| ju64(entry, "counter"))
            .unwrap_or(0);
        let token = make_token(
            entry_name,
            issuer,
            jstr(&info, "secret"),
            alg,
            digits,
            period,
            kind,
            counter,
        );
        batch.push_token(&format!("Aegis {label}"), token);
    }
}

fn decrypt_aegis(
    password: &str,
    db_b64: &str,
    nonce: &[u8],
    tag: &[u8],
    slots: &[AegisSlot],
) -> Result<ImportBatch, String> {
    for slot in slots {
        let Ok(derived) = scrypt_derive(password, &slot.salt, slot.n, slot.r, slot.p) else {
            continue;
        };
        let Ok(master) = aes256_gcm_decrypt(&derived, &slot.nonce, &slot.key, &slot.tag) else {
            continue;
        };
        if master.len() != 32 {
            continue;
        }
        let db_ct = b64_decode_any(db_b64).map_err(|_| "Aegis 备份密文无法解码")?;
        let plain = aes256_gcm_decrypt(&master, nonce, &db_ct, tag)
            .map_err(|_| "密码错误，或 Aegis 备份文件已损坏".to_string())?;
        let db: Value =
            serde_json::from_slice(&plain).map_err(|e| format!("Aegis 数据库解析失败：{e}"))?;
        let mut batch = ImportBatch::new("Aegis");
        parse_aegis_db(&db, &mut batch);
        return Ok(batch);
    }
    Err("密码错误，无法解密 Aegis 备份".to_string())
}

fn scrypt_derive(
    password: &str,
    salt: &[u8],
    n: u64,
    r: u32,
    p: u32,
) -> Result<Zeroizing<Vec<u8>>, String> {
    if n < 2 || !n.is_power_of_two() || n > (1u64 << 20) {
        return Err("Aegis 备份的 scrypt 参数 N 不合法".to_string());
    }
    if r == 0 || r > 32 || p == 0 || p > 8 {
        return Err("Aegis 备份的 scrypt 参数 r/p 不合法".to_string());
    }
    // 限制内存占用（128 * N * r 字节）不超过 256 MiB，避免恶意文件拖垮设备
    let mem = 128u64
        .checked_mul(n)
        .and_then(|x| x.checked_mul(r as u64))
        .ok_or("Aegis 备份的 scrypt 参数溢出")?;
    if mem > 256 * 1024 * 1024 {
        return Err("Aegis 备份的 scrypt 内存参数过大，已拒绝".to_string());
    }
    let log_n = n.trailing_zeros() as u8;
    let params = scrypt::Params::new(log_n, r, p).map_err(|_| "scrypt 参数无效".to_string())?;
    let mut out = Zeroizing::new(vec![0u8; 32]);
    scrypt::scrypt(password.as_bytes(), salt, &params, &mut out)
        .map_err(|_| "scrypt 密钥派生失败".to_string())?;
    Ok(out)
}

// ---------------------------------------------------------------------------
// 2FAS
// ---------------------------------------------------------------------------

fn parse_2fas_root(root: &Value) -> Result<ImportOutcome, String> {
    if let Value::Object(map) = root
        && let Some(enc) = map.get("servicesEncrypted").and_then(|v| v.as_str())
    {
        let parts: Vec<&str> = enc.split(':').collect();
        if parts.len() != 3 {
            return Err("2FAS 加密备份的 servicesEncrypted 字段格式无效".to_string());
        }
        let ciphertext = b64_decode_any(parts[0]).map_err(|_| "2FAS 密文无法解码")?;
        let salt = b64_decode_any(parts[1]).map_err(|_| "2FAS salt 无法解码")?;
        let iv = b64_decode_any(parts[2]).map_err(|_| "2FAS iv 无法解码")?;
        if ciphertext.len() <= 16 || iv.len() != 12 {
            return Err("2FAS 加密备份数据长度异常".to_string());
        }
        return Ok(ImportOutcome::Encrypted(EncryptedImport {
            source: "2FAS",
            inner: EncryptedInner::TwoFas {
                ciphertext,
                salt,
                iv,
            },
        }));
    }
    let services = match root {
        Value::Array(arr) => arr,
        Value::Object(map) => match map.get("services") {
            Some(Value::Array(arr)) => arr,
            _ => return Err("不是有效的 2FAS 备份（缺少 services 字段）".to_string()),
        },
        _ => return Err("不是有效的 2FAS 备份".to_string()),
    };
    let mut batch = ImportBatch::new("2FAS");
    parse_2fas_services(services, &mut batch);
    ImportOutcome::ready_or_err(batch)
}

fn parse_2fas_services(services: &[Value], batch: &mut ImportBatch) {
    for svc in services {
        let svc_name = jstr(svc, "name");
        let otp = svc.get("otp").cloned().unwrap_or(Value::Null);
        let token_type = jstr(&otp, "tokenType").to_ascii_uppercase();
        let account = jstr(&otp, "account");
        let label = jstr(&otp, "label");
        let display = if account.is_empty() {
            svc_name.to_string()
        } else {
            format!("{svc_name}:{account}")
        };
        let kind = match token_type.as_str() {
            "" | "TOTP" => Kind::Totp,
            "HOTP" => Kind::Hotp,
            "STEAM" => {
                batch.note(format!("跳过不支持的 2FAS Steam 令牌：{display}"));
                continue;
            }
            other => {
                batch.note(format!("跳过不支持的 2FAS 令牌类型 {other}：{display}"));
                continue;
            }
        };
        let algo_s = jstr(&otp, "algorithm");
        let alg = match parse_algorithm_str(if algo_s.is_empty() { "SHA1" } else { algo_s }) {
            Ok(a) => a,
            Err(e) => {
                batch.error(format!("2FAS {display}：{e}"));
                continue;
            }
        };
        let digits = ju64(&otp, "digits").unwrap_or(6);
        let period = ju64(&otp, "period").unwrap_or(30);
        let counter = ju64(&otp, "counter").unwrap_or(0);
        let name = if !label.is_empty() {
            label
        } else if !account.is_empty() {
            account
        } else {
            svc_name
        };
        let otp_issuer = jstr(&otp, "issuer");
        let issuer = if otp_issuer.is_empty() {
            svc_name
        } else {
            otp_issuer
        };
        let token = make_token(
            name,
            issuer,
            jstr(svc, "secret"),
            alg,
            digits,
            period,
            kind,
            counter,
        );
        batch.push_token(&format!("2FAS {display}"), token);
    }
}

fn decrypt_twofas(
    password: &str,
    ciphertext: &[u8],
    salt: &[u8],
    iv: &[u8],
) -> Result<ImportBatch, String> {
    let key = Zeroizing::new(pbkdf2_hmac_sha256(password.as_bytes(), salt, 10_000, 32));
    let (ct, tag) = ciphertext.split_at(ciphertext.len() - 16);
    let plain = aes256_gcm_decrypt(&key, iv, ct, tag)
        .map_err(|_| "密码错误，或 2FAS 备份文件已损坏".to_string())?;
    let value: Value =
        serde_json::from_slice(&plain).map_err(|e| format!("2FAS 备份解析失败：{e}"))?;
    let mut batch = ImportBatch::new("2FAS");
    match &value {
        Value::Array(arr) => parse_2fas_services(arr, &mut batch),
        Value::Object(map) => {
            let services = map
                .get("services")
                .and_then(|v| v.as_array())
                .ok_or("解密后的 2FAS 数据缺少 services 字段")?;
            parse_2fas_services(services, &mut batch);
        }
        _ => return Err("解密后的 2FAS 数据格式无效".to_string()),
    }
    Ok(batch)
}

// ---------------------------------------------------------------------------
// andOTP
// ---------------------------------------------------------------------------

fn parse_andotp_encrypted_bytes(bytes: &[u8]) -> Result<ImportOutcome, String> {
    // 格式：[iterations: u32 BE][salt: 12][iv: 12][ciphertext + tag(16)]
    if bytes.len() < 4 + 12 + 12 + 16 {
        return Err("无法识别的文件：既不是文本导出，也不是受支持的加密备份".to_string());
    }
    let iterations = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    if iterations == 0 || iterations > 5_000_000 {
        return Err("无法识别的文件：既不是文本导出，也不是受支持的加密备份".to_string());
    }
    let mut salt = [0u8; 12];
    salt.copy_from_slice(&bytes[4..16]);
    let mut iv = [0u8; 12];
    iv.copy_from_slice(&bytes[16..28]);
    Ok(ImportOutcome::Encrypted(EncryptedImport {
        source: "andOTP",
        inner: EncryptedInner::AndOtp {
            iterations,
            salt,
            iv,
            ciphertext: bytes[28..].to_vec(),
        },
    }))
}

fn decrypt_andotp(
    password: &str,
    iterations: u32,
    salt: &[u8; 12],
    iv: &[u8; 12],
    ciphertext: &[u8],
) -> Result<ImportBatch, String> {
    if ciphertext.len() <= 16 {
        return Err("andOTP 加密备份数据长度异常".to_string());
    }
    let key = Zeroizing::new(pbkdf2_hmac_sha1(password.as_bytes(), salt, iterations, 32));
    let (ct, tag) = ciphertext.split_at(ciphertext.len() - 16);
    let plain = aes256_gcm_decrypt(&key, iv, ct, tag)
        .map_err(|_| "密码错误，或 andOTP 备份文件已损坏".to_string())?;
    let value: Value =
        serde_json::from_slice(&plain).map_err(|e| format!("andOTP 备份解析失败：{e}"))?;
    let arr = value.as_array().ok_or("andOTP 备份内容不是 JSON 数组")?;
    let mut batch = ImportBatch::new("andOTP");
    parse_andotp_entries(arr, &mut batch);
    Ok(batch)
}

fn parse_andotp_entries(entries: &[Value], batch: &mut ImportBatch) {
    for entry in entries {
        let label = jstr(entry, "label");
        let issuer = jstr(entry, "issuer");
        let type_s = jstr(entry, "type").to_ascii_uppercase();
        let display = if issuer.is_empty() {
            label.to_string()
        } else {
            format!("{issuer}:{label}")
        };
        let kind = match type_s.as_str() {
            "" | "TOTP" => Kind::Totp,
            "HOTP" => Kind::Hotp,
            other => {
                batch.note(format!("跳过不支持的 andOTP 令牌类型 {other}：{display}"));
                continue;
            }
        };
        let algo_s = jstr(entry, "algorithm");
        let alg = match parse_algorithm_str(if algo_s.is_empty() { "SHA1" } else { algo_s }) {
            Ok(a) => a,
            Err(e) => {
                batch.error(format!("andOTP {display}：{e}"));
                continue;
            }
        };
        let digits = ju64(entry, "digits").unwrap_or(6);
        let period = ju64(entry, "period").unwrap_or(30);
        let counter = ju64(entry, "counter").unwrap_or(0);
        let name = if label.is_empty() { issuer } else { label };
        let token = make_token(
            name,
            issuer,
            jstr(entry, "secret"),
            alg,
            digits,
            period,
            kind,
            counter,
        );
        batch.push_token(&format!("andOTP {display}"), token);
    }
}

// ---------------------------------------------------------------------------
// FreeOTP+ / Bitwarden
// ---------------------------------------------------------------------------

fn parse_freeotp(root: &Value) -> Result<ImportOutcome, String> {
    let tokens = root
        .get("tokens")
        .and_then(|t| t.as_array())
        .ok_or("不是有效的 FreeOTP+ 备份（缺少 tokens 字段）")?;
    let mut batch = ImportBatch::new("FreeOTP+");
    for t in tokens {
        let label = jstr(t, "label");
        let issuer = {
            let a = jstr(t, "issuer");
            if !a.is_empty() {
                a
            } else {
                let b = jstr(t, "issuerExt");
                if !b.is_empty() {
                    b
                } else {
                    jstr(t, "issuerInt")
                }
            }
        };
        let display = if issuer.is_empty() {
            label.to_string()
        } else {
            format!("{issuer}:{label}")
        };
        let typ = jstr(t, "type").to_ascii_lowercase();
        let kind = match typ.as_str() {
            "" | "totp" => Kind::Totp,
            "hotp" => Kind::Hotp,
            other => {
                batch.note(format!("跳过不支持的 FreeOTP+ 令牌类型 {other}：{display}"));
                continue;
            }
        };
        let algo_s = {
            let a = jstr(t, "algo");
            if a.is_empty() {
                jstr(t, "algorithm")
            } else {
                a
            }
        };
        let alg = match parse_algorithm_str(if algo_s.is_empty() { "SHA1" } else { algo_s }) {
            Ok(a) => a,
            Err(e) => {
                batch.error(format!("FreeOTP+ {display}：{e}"));
                continue;
            }
        };
        let digits = ju64(t, "digits").unwrap_or(6);
        let period = ju64(t, "period").unwrap_or(30);
        let counter = ju64(t, "counter").unwrap_or(0);
        let name = if label.is_empty() { issuer } else { label };
        let token = make_token(
            name,
            issuer,
            jstr(t, "secret"),
            alg,
            digits,
            period,
            kind,
            counter,
        );
        batch.push_token(&format!("FreeOTP+ {display}"), token);
    }
    ImportOutcome::ready_or_err(batch)
}

fn parse_bitwarden(root: &Value) -> Result<ImportOutcome, String> {
    let obj = root.as_object().ok_or("不是有效的 Bitwarden 导出文件")?;
    if obj.get("encrypted").and_then(|v| v.as_bool()) == Some(true) && obj.get("items").is_none() {
        return Err(
            "Bitwarden 导出文件是加密的，请在 Bitwarden 中导出未加密的 JSON（.json）后再导入。"
                .to_string(),
        );
    }
    let items = obj
        .get("items")
        .and_then(|v| v.as_array())
        .ok_or("Bitwarden 导出文件缺少 items 字段")?;
    let mut batch = ImportBatch::new("Bitwarden");
    let mut found = 0usize;
    for item in items {
        let Some(totp) = item
            .get("login")
            .and_then(|l| l.get("totp"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        found += 1;
        let item_name = jstr(item, "name");
        if totp.to_ascii_lowercase().starts_with("otpauth://") {
            match Token::from_uri(totp) {
                Ok(token) => batch.tokens.push(token),
                Err(e) => batch.error(format!("Bitwarden {item_name}：{e}")),
            }
            continue;
        }
        // 只存了裸密钥：按默认 TOTP 参数构造；服务名作为发行方，用户名作为账户名
        let username = item
            .get("login")
            .and_then(|l| l.get("username"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        let account = if username.is_empty() {
            item_name
        } else {
            username
        };
        let token = make_token(
            account,
            item_name,
            totp,
            Algorithm::Sha1,
            6,
            30,
            Kind::Totp,
            0,
        );
        batch.push_token(&format!("Bitwarden {item_name}"), token);
    }
    if found == 0 {
        return Err("Bitwarden 导出文件中没有 TOTP 条目".to_string());
    }
    ImportOutcome::ready_or_err(batch)
}

// ---------------------------------------------------------------------------
// 通用工具
// ---------------------------------------------------------------------------

fn jstr<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(|x| x.as_str()).unwrap_or("")
}

fn ju64(v: &Value, key: &str) -> Option<u64> {
    match v.get(key) {
        Some(Value::Number(n)) => n
            .as_u64()
            .or_else(|| n.as_i64().map(|x| x.max(0) as u64))
            .or_else(|| n.as_f64().map(|f| f.max(0.0) as u64)),
        Some(Value::String(s)) => s.trim().parse().ok(),
        _ => None,
    }
}

fn parse_algorithm_str(s: &str) -> Result<Algorithm, String> {
    let norm: String = s
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_uppercase();
    match norm.as_str() {
        "" | "SHA1" | "HMACSHA1" => Ok(Algorithm::Sha1),
        "SHA256" | "HMACSHA256" => Ok(Algorithm::Sha256),
        "SHA512" | "HMACSHA512" => Ok(Algorithm::Sha512),
        "MD5" | "HMACMD5" => Err("不支持 MD5 算法".to_string()),
        other => Err(format!("不支持的算法 {other}")),
    }
}

/// 把 Base32 密钥（也兼容 Base64 编码的密钥）规范为无填充大写 Base32。
fn secret_to_base32(s: &str) -> Result<String, String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err("密钥为空".to_string());
    }
    if let Ok(norm) = normalize_base32(trimmed)
        && !norm.is_empty()
    {
        return Ok(norm);
    }
    if let Ok(raw) = b64_decode_any(trimmed)
        && !raw.is_empty()
    {
        return Ok(encode_base32(&raw));
    }
    Err("无法识别的密钥编码".to_string())
}

/// 规整 `名称 / 发行方`：名称里带 `发行方:` 前缀时去掉前缀，避免显示为 `GitHub:GitHub:alice`。
fn clean_names(name: &str, issuer: &str) -> (String, String) {
    let mut name = name.trim().to_string();
    let mut issuer = issuer.trim().to_string();
    if issuer.is_empty() {
        if let Some((a, b)) = name.split_once(':') {
            let a = a.trim();
            let b = b.trim();
            if !a.is_empty() && !b.is_empty() {
                issuer = a.to_string();
                name = b.to_string();
            }
        }
    } else if let Some(head) = name.get(..issuer.len()) {
        if head.eq_ignore_ascii_case(&issuer)
            && let Some(rest) = name[issuer.len()..].strip_prefix(':')
        {
            let rest = rest.trim();
            if !rest.is_empty() {
                name = rest.to_string();
            }
        }
    }
    (name, issuer)
}

#[allow(clippy::too_many_arguments)]
fn make_token(
    name: &str,
    issuer: &str,
    secret: &str,
    algorithm: Algorithm,
    digits: u64,
    period: u64,
    kind: Kind,
    counter: u64,
) -> Result<Token, String> {
    let (name, issuer) = clean_names(name, issuer);
    let token = Token {
        name,
        issuer,
        secret: secret_to_base32(secret)?,
        algorithm,
        digits: digits as u32,
        period,
        kind,
        counter: if kind == Kind::Hotp { counter } else { 0 },
    };
    token.validate().map_err(|e| e.to_string())?;
    Ok(token)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.len() % 2 != 0 {
        return Err("十六进制字符串长度为奇数".to_string());
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for pair in clean.chunks(2) {
        let hi = hex_val(pair[0]).ok_or("十六进制字符串含非法字符")?;
        let lo = hex_val(pair[1]).ok_or("十六进制字符串含非法字符")?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn b64_decode_any(s: &str) -> Result<Vec<u8>, String> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if s.is_empty() {
        return Err("Base64 内容为空".to_string());
    }
    if let Ok(v) = STANDARD.decode(&s) {
        return Ok(v);
    }
    if let Ok(v) = STANDARD_NO_PAD.decode(&s) {
        return Ok(v);
    }
    if let Ok(v) = URL_SAFE.decode(&s) {
        return Ok(v);
    }
    if let Ok(v) = URL_SAFE_NO_PAD.decode(&s) {
        return Ok(v);
    }
    let padded = format!(
        "{}{}",
        s.trim_end_matches('='),
        "=".repeat((4 - s.trim_end_matches('=').len() % 4) % 4)
    );
    if let Ok(v) = STANDARD.decode(&padded) {
        return Ok(v);
    }
    if let Ok(v) = URL_SAFE.decode(&padded) {
        return Ok(v);
    }
    Err("Base64 解码失败".to_string())
}

/// AES-256-GCM 解密（`ciphertext` 不含 tag，`tag` 单独给出）。
fn aes256_gcm_decrypt(
    key: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
) -> Result<Vec<u8>, String> {
    if key.len() != 32 {
        return Err("AES-256 密钥长度无效".to_string());
    }
    if nonce.len() != 12 {
        return Err("AES-GCM nonce 长度无效".to_string());
    }
    if tag.len() != 16 {
        return Err("AES-GCM tag 长度无效".to_string());
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| "初始化 AES-GCM 失败".to_string())?;
    let nonce_arr: [u8; 12] = nonce.try_into().map_err(|_| "nonce 长度无效".to_string())?;
    let nonce = Nonce::<U12>::from(nonce_arr);
    let mut msg = Vec::with_capacity(ciphertext.len() + tag.len());
    msg.extend_from_slice(ciphertext);
    msg.extend_from_slice(tag);
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &msg,
                aad: b"",
            },
        )
        .map_err(|_| "密码错误，或备份文件已损坏".to_string())
}

fn pbkdf2_hmac_sha1(password: &[u8], salt: &[u8], iterations: u32, out_len: usize) -> Vec<u8> {
    pbkdf2_derive(password, salt, iterations, out_len, |key, data| {
        let mut mac = <Hmac<Sha1> as KeyInit>::new_from_slice(key).expect("HMAC 接受任意长度密钥");
        mac.update(data);
        mac.finalize().into_bytes().to_vec()
    })
}

fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32, out_len: usize) -> Vec<u8> {
    pbkdf2_derive(password, salt, iterations, out_len, |key, data| {
        let mut mac =
            <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC 接受任意长度密钥");
        mac.update(data);
        mac.finalize().into_bytes().to_vec()
    })
}

fn pbkdf2_derive(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    out_len: usize,
    prf: impl Fn(&[u8], &[u8]) -> Vec<u8>,
) -> Vec<u8> {
    let iterations = iterations.max(1);
    let mut out = Vec::with_capacity(out_len);
    let mut block_index: u32 = 1;
    while out.len() < out_len {
        let mut input = Vec::with_capacity(salt.len() + 4);
        input.extend_from_slice(salt);
        input.extend_from_slice(&block_index.to_be_bytes());
        let mut u = prf(password, &input);
        let mut t = u.clone();
        for _ in 1..iterations {
            u = prf(password, &u);
            for (a, b) in t.iter_mut().zip(u.iter()) {
                *a ^= *b;
            }
        }
        out.extend_from_slice(&t);
        block_index = block_index.wrapping_add(1);
    }
    out.truncate(out_len);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIGRATION_LINK: &str = include_str!("../tests/fixtures/migration_link.txt");
    const AEGIS_PLAIN: &str = include_str!("../tests/fixtures/aegis_plain.json");
    const AEGIS_ENCRYPTED: &str = include_str!("../tests/fixtures/aegis_encrypted.json");
    const TWOFAS_PLAIN: &str = include_str!("../tests/fixtures/twofas_plain.2fas");
    const TWOFAS_ENCRYPTED: &str = include_str!("../tests/fixtures/twofas_encrypted.2fas");
    const ANDOTP_PLAIN: &str = include_str!("../tests/fixtures/andotp_plain.json");
    const ANDOTP_ENCRYPTED: &[u8] = include_bytes!("../tests/fixtures/andotp_encrypted.json.aes");
    const ENTE_PLAIN: &str = include_str!("../tests/fixtures/ente_plain.txt");
    const ENTE_ENCRYPTED: &str = include_str!("../tests/fixtures/ente_encrypted.json");
    const FREEOTP_PLUS: &str = include_str!("../tests/fixtures/freeotp_plus.json");
    const BITWARDEN: &str = include_str!("../tests/fixtures/bitwarden.json");

    fn ready(outcome: ImportOutcome) -> ImportBatch {
        match outcome {
            ImportOutcome::Ready(batch) => batch,
            ImportOutcome::Encrypted(_) => {
                panic!("期望无需密码即可解析，但返回了需要密码的加密备份")
            }
        }
    }

    fn encrypted(outcome: ImportOutcome) -> EncryptedImport {
        match outcome {
            ImportOutcome::Encrypted(enc) => enc,
            ImportOutcome::Ready(_) => panic!("期望识别为加密备份，但直接解析成功了"),
        }
    }

    #[test]
    fn google_migration_link_parses_all_entries() {
        let batch = ready(parse_import_text(MIGRATION_LINK).unwrap());
        assert_eq!(batch.source, "Google Authenticator");
        assert!(batch.errors.is_empty(), "errors: {:?}", batch.errors);
        assert_eq!(batch.tokens.len(), 3);

        let t0 = &batch.tokens[0];
        assert_eq!(t0.issuer, "GitHub");
        assert_eq!(t0.name, "alice");
        assert_eq!(t0.secret, "JBSWY3DPEHPK3PXP");
        assert_eq!(t0.algorithm, Algorithm::Sha1);
        assert_eq!(t0.digits, 6);
        assert_eq!(t0.kind, Kind::Totp);
        // RFC 4226 的测试密钥（"Hello!\xde\xad\xbe\xef"）在 time=59（counter=1）的 6 位码为 996554
        assert_eq!(t0.code_at(59).unwrap().code, "996554");

        let t1 = &batch.tokens[1];
        assert_eq!((t1.issuer.as_str(), t1.name.as_str()), ("Corp", "bob"));
        assert_eq!(t1.algorithm, Algorithm::Sha256);
        assert_eq!(t1.digits, 8);
        assert_eq!(t1.kind, Kind::Hotp);
        assert_eq!(t1.counter, 42);

        let t2 = &batch.tokens[2];
        // 名称前缀 "Google:" 与 issuer 重复，应被去重
        assert_eq!((t2.issuer.as_str(), t2.name.as_str()), ("Google", "carol"));
        assert_eq!(t2.algorithm, Algorithm::Sha512);
    }

    #[test]
    fn google_migration_link_is_detected_inside_other_text() {
        let text = format!("扫描结果：\n{MIGRATION_LINK}\n（请勿分享）");
        let batch = ready(parse_import_text(&text).unwrap());
        assert_eq!(batch.source, "Google Authenticator");
        assert_eq!(batch.tokens.len(), 3);
    }

    #[test]
    fn aegis_plain_parses_totp_hotp_and_skips_steam() {
        let batch = ready(parse_import_text(AEGIS_PLAIN).unwrap());
        assert_eq!(batch.source, "Aegis");
        assert_eq!(batch.tokens.len(), 2);
        assert!(batch.errors.is_empty(), "errors: {:?}", batch.errors);
        assert_eq!(batch.notes.len(), 1);
        assert!(batch.notes[0].contains("Steam"));

        assert_eq!(batch.tokens[0].name, "alice@example.com");
        assert_eq!(batch.tokens[0].issuer, "GitHub");
        assert_eq!(batch.tokens[1].kind, Kind::Hotp);
        assert_eq!(batch.tokens[1].counter, 7);
        assert_eq!(batch.tokens[1].digits, 8);
        assert_eq!(batch.tokens[1].algorithm, Algorithm::Sha256);
    }

    #[test]
    fn aegis_encrypted_requires_correct_password() {
        let enc = encrypted(parse_import_text(AEGIS_ENCRYPTED).unwrap());
        assert_eq!(enc.source_label(), "Aegis");
        assert!(enc.decrypt("wrong-password").is_err());
        assert!(enc.decrypt("").is_err());

        let batch = enc.decrypt("aegis-pass-123").unwrap();
        assert_eq!(batch.source, "Aegis");
        assert_eq!(batch.tokens.len(), 2);
        assert_eq!(batch.tokens[0].secret, "JBSWY3DPEHPK3PXP");
        assert_eq!(batch.tokens[1].name, "bob@example.com");
        assert_eq!(batch.tokens[1].kind, Kind::Hotp);
        assert_eq!(batch.tokens[1].counter, 7);
    }

    #[test]
    fn twofas_plain_parses_services() {
        let batch = ready(parse_import_text(TWOFAS_PLAIN).unwrap());
        assert_eq!(batch.source, "2FAS");
        assert_eq!(batch.tokens.len(), 3);
        assert!(batch.errors.is_empty(), "errors: {:?}", batch.errors);
        assert!(batch.notes.iter().any(|n| n.contains("Steam")));

        assert_eq!(
            (
                batch.tokens[0].issuer.as_str(),
                batch.tokens[0].name.as_str()
            ),
            ("GitHub", "alice")
        );
        assert_eq!(batch.tokens[1].digits, 7);
        assert_eq!(batch.tokens[1].period, 60);
        assert_eq!(batch.tokens[1].algorithm, Algorithm::Sha256);
        assert_eq!(batch.tokens[2].kind, Kind::Hotp);
        assert_eq!(batch.tokens[2].counter, 42);
    }

    #[test]
    fn twofas_encrypted_decrypts_with_password() {
        let enc = encrypted(parse_import_text(TWOFAS_ENCRYPTED).unwrap());
        assert_eq!(enc.source_label(), "2FAS");
        assert!(enc.decrypt("bad-password").is_err());

        let batch = enc.decrypt("2fas-pass-123").unwrap();
        assert_eq!(batch.tokens.len(), 3);
        assert_eq!(batch.tokens[0].name, "alice");
        assert_eq!(batch.tokens[2].kind, Kind::Hotp);
        assert_eq!(batch.tokens[2].counter, 42);
    }

    #[test]
    fn andotp_plain_parses_entries() {
        let batch = ready(parse_import_text(ANDOTP_PLAIN).unwrap());
        assert_eq!(batch.source, "andOTP");
        assert_eq!(batch.tokens.len(), 2);
        assert!(batch.errors.is_empty(), "errors: {:?}", batch.errors);
        assert!(batch.notes.iter().any(|n| n.contains("STEAM")));

        assert_eq!(
            (
                batch.tokens[0].issuer.as_str(),
                batch.tokens[0].name.as_str()
            ),
            ("GitHub", "alice")
        );
        assert_eq!(batch.tokens[1].kind, Kind::Hotp);
        assert_eq!(batch.tokens[1].digits, 8);
        assert_eq!(batch.tokens[1].counter, 3);
        assert_eq!(batch.tokens[1].algorithm, Algorithm::Sha256);
    }

    #[test]
    fn andotp_encrypted_binary_decrypts_with_password() {
        let enc = encrypted(parse_import_bytes(ANDOTP_ENCRYPTED).unwrap());
        assert_eq!(enc.source_label(), "andOTP");
        assert!(enc.decrypt("nope").is_err());

        let batch = enc.decrypt("andotp-pass-123").unwrap();
        assert_eq!(batch.tokens.len(), 2);
        assert_eq!(batch.tokens[0].name, "alice");
        assert_eq!(batch.tokens[1].counter, 3);
    }

    #[test]
    fn ente_plaintext_export_parses_links() {
        let batch = ready(parse_import_text(ENTE_PLAIN).unwrap());
        assert_eq!(batch.tokens.len(), 2);
        assert!(batch.errors.is_empty(), "errors: {:?}", batch.errors);
        assert_eq!(
            (
                batch.tokens[0].issuer.as_str(),
                batch.tokens[0].name.as_str()
            ),
            ("GitHub", "alice@example.com")
        );
        assert_eq!(batch.tokens[1].kind, Kind::Hotp);
        assert_eq!(batch.tokens[1].counter, 9);
        assert_eq!(batch.tokens[1].digits, 8);
    }

    #[test]
    fn ente_encrypted_returns_actionable_error() {
        let err = parse_import_text(ENTE_ENCRYPTED).err().unwrap();
        assert!(err.contains("Ente Auth"), "err: {err}");
        assert!(err.contains("明文"), "err: {err}");
    }

    #[test]
    fn freeotp_plus_parses_tokens() {
        let batch = ready(parse_import_text(FREEOTP_PLUS).unwrap());
        assert_eq!(batch.source, "FreeOTP+");
        assert_eq!(batch.tokens.len(), 2);
        assert_eq!(batch.tokens[0].issuer, "GitHub");
        assert_eq!(batch.tokens[0].name, "alice");
        assert_eq!(batch.tokens[1].kind, Kind::Hotp);
        assert_eq!(batch.tokens[1].counter, 2);
    }

    #[test]
    fn bitwarden_parses_uri_and_raw_secret_totp() {
        let batch = ready(parse_import_text(BITWARDEN).unwrap());
        assert_eq!(batch.source, "Bitwarden");
        assert_eq!(batch.tokens.len(), 2);
        assert!(batch.errors.is_empty(), "errors: {:?}", batch.errors);
        assert_eq!(batch.tokens[0].display_name(), "Amazon:alice");
        assert_eq!(batch.tokens[1].display_name(), "GitHub:bob");
        assert_eq!(batch.tokens[1].secret, "JBSWY3DPEHPK3PXP");
    }

    #[test]
    fn unknown_input_reports_helpful_error() {
        let err = parse_import_text("hello world").err().unwrap();
        assert!(err.contains("otpauth://"));
        let err = parse_import_text("{\"foo\":1}").err().unwrap();
        assert!(err.contains("无法识别"), "err: {err}");
        assert!(parse_import_text("   ").is_err());
    }

    #[test]
    fn extract_links_handles_quotes_and_punctuation() {
        let text = r#"链接1("otpauth://totp/A:b?secret=JBSWY3DPEHPK3PXP&issuer=A")，链接2：otpauth://hotp/C:d?secret=GEZDGNBVGY3TQOJQ&counter=5。"#;
        let links = extract_links(text);
        assert_eq!(links.len(), 2);
        assert_eq!(
            links[0],
            "otpauth://totp/A:b?secret=JBSWY3DPEHPK3PXP&issuer=A"
        );
        assert_eq!(
            links[1],
            "otpauth://hotp/C:d?secret=GEZDGNBVGY3TQOJQ&counter=5"
        );
    }

    #[test]
    fn clean_names_and_secret_encoding() {
        assert_eq!(
            clean_names("GitHub:alice", "GitHub"),
            ("alice".to_string(), "GitHub".to_string())
        );
        assert_eq!(
            clean_names("github:alice", "GitHub"),
            ("alice".to_string(), "GitHub".to_string())
        );
        assert_eq!(
            clean_names("GitHub:alice", ""),
            ("alice".to_string(), "GitHub".to_string())
        );
        assert_eq!(
            clean_names("alice", "GitHub"),
            ("alice".to_string(), "GitHub".to_string())
        );
        // Base64 编码的密钥（FreeOTP 等）也能转换为 Base32
        assert_eq!(
            secret_to_base32("SGVsbG8h").unwrap(),
            encode_base32(b"Hello!")
        );
        assert_eq!(
            secret_to_base32("jbsw y3dp-ehpk 3pxp==").unwrap(),
            "JBSWY3DPEHPK3PXP"
        );
    }

    #[test]
    fn pbkdf2_matches_published_vectors() {
        let sha1_1 = pbkdf2_hmac_sha1(b"password", b"salt", 1, 20);
        assert_eq!(
            hex_encode(&sha1_1),
            "0c60c80f961f0e71f3a9b524af6012062fe037a6"
        );
        let sha1_2 = pbkdf2_hmac_sha1(b"password", b"salt", 2, 20);
        assert_eq!(
            hex_encode(&sha1_2),
            "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957"
        );
        let sha256_1 = pbkdf2_hmac_sha256(b"password", b"salt", 1, 32);
        assert_eq!(
            hex_encode(&sha256_1),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
        // 输出长度超过单个哈希块（SHA-1 为 20 字节）时跨块拼接正确
        let sha1_long = pbkdf2_hmac_sha1(b"password", b"salt", 1, 32);
        assert_eq!(
            hex_encode(&sha1_long),
            "0c60c80f961f0e71f3a9b524af6012062fe037a6e0f0eb94fe8fc46bdc637164"
        );
    }

    #[test]
    fn base64_and_hex_helpers() {
        assert_eq!(b64_decode_any("SGVsbG8h").unwrap(), b"Hello!");
        assert_eq!(b64_decode_any("SGVsbG8h").unwrap(), b"Hello!");
        assert_eq!(b64_decode_any("SGVsbG8").unwrap(), b"Hello");
        assert_eq!(b64_decode_any("-_8").unwrap(), vec![0xfb, 0xff]);
        assert!(b64_decode_any("!!!").is_err());
        assert_eq!(hex_decode("0aFF").unwrap(), vec![0x0a, 0xff]);
        assert!(hex_decode("abc").is_err());
        assert!(hex_decode("zz").is_err());
    }

    fn hex_encode(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}
