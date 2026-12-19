//! 加密保险库：令牌模型、Argon2id + AES-256-GCM 加解密、文件读写。

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use aes_gcm::aead::{Aead, Generate, Payload, consts::U12};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use anyhow::{Context, Result, anyhow, bail};
use argon2::{Algorithm as Argon2Algorithm, Argon2, Params, Version};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::otp::{
    Algorithm, Kind, decode_base32, format_code, group_code, hotp, normalize_base32,
    parse_otpauth_uri, percent_encode,
};

pub const APP_NAME: &str = "otpvault";
pub const FILE_VERSION: u32 = 1;
pub const KDF_ALGORITHM: &str = "argon2id";
pub const CIPHER_ALGORITHM: &str = "aes-256-gcm";

/// Argon2id 参数：64 MiB 内存、3 次迭代、1 路并行。
pub const ARGON2_M_COST: u32 = 65_536;
pub const ARGON2_T_COST: u32 = 3;
pub const ARGON2_P_COST: u32 = 1;
/// 打开保险库时允许的 KDF 参数范围，防止恶意文件消耗海量内存/CPU。
const MAX_KDF_M_COST: u32 = 2 * 1024 * 1024; // 2 GiB
const MIN_KDF_M_COST: u32 = 8 * 1024;
const MAX_KDF_T_COST: u32 = 32;
const MAX_KDF_P_COST: u32 = 16;

const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;
/// 绑定到密文的附加认证数据，防止跨版本/跨用途误用。
const AAD: &[u8] = b"otpvault:v1";

pub const MIN_PASSWORD_LEN: usize = 8;

fn default_digits() -> u32 {
    6
}

fn default_period() -> u64 {
    30
}

/// 一条 OTP 令牌记录（以明文形式存在于加密保险库内部）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Token {
    /// 唯一名称（账户），例如 `alice@example.com`
    pub name: String,
    /// 发行方，例如 `GitHub`
    #[serde(default)]
    pub issuer: String,
    /// Base32 密钥（规范化：大写、无空格、无填充）
    pub secret: String,
    #[serde(default)]
    pub algorithm: Algorithm,
    #[serde(default = "default_digits")]
    pub digits: u32,
    #[serde(default = "default_period")]
    pub period: u64,
    #[serde(default)]
    pub kind: Kind,
    /// HOTP 计数器（仅 HOTP 使用）
    #[serde(default)]
    pub counter: u64,
}

/// 某条令牌在某一时刻的验证码。
#[derive(Debug, Clone)]
pub struct TokenCode {
    /// 未分组的数字验证码
    pub code: String,
    /// 分组后的验证码（便于阅读）
    pub grouped: String,
    /// TOTP 剩余有效秒数；HOTP 为 0
    pub remaining: u64,
    /// TOTP 周期；HOTP 为 0
    pub period: u64,
    /// 本次使用的计数器：HOTP 为计数器值，TOTP 为当前时间步
    pub counter: u64,
}

impl Token {
    /// 以默认参数（TOTP / SHA1 / 6 位 / 30 秒）创建令牌，随后用 setter 覆盖。
    pub fn new(name: impl Into<String>, secret: impl AsRef<str>) -> Result<Self> {
        let token = Self {
            name: name.into().trim().to_string(),
            issuer: String::new(),
            secret: normalize_base32(secret.as_ref())?,
            algorithm: Algorithm::default(),
            digits: default_digits(),
            period: default_period(),
            kind: Kind::default(),
            counter: 0,
        };
        token.validate()?;
        Ok(token)
    }

    /// 从 `otpauth://` URI 构造令牌。
    pub fn from_uri(uri: &str) -> Result<Self> {
        let parsed = parse_otpauth_uri(uri)?;
        let token = Self {
            name: parsed.name,
            issuer: parsed.issuer,
            secret: parsed.secret,
            algorithm: parsed.algorithm,
            digits: parsed.digits,
            period: parsed.period,
            kind: parsed.kind,
            counter: parsed.counter,
        };
        token.validate()?;
        Ok(token)
    }

    /// 导出为 `otpauth://` URI。
    pub fn to_uri(&self) -> String {
        let mut label = String::new();
        if !self.issuer.is_empty() {
            label.push_str(&percent_encode(&self.issuer));
            label.push(':');
        }
        label.push_str(&percent_encode(&self.name));

        let mut params = vec![format!("secret={}", self.secret)];
        if !self.issuer.is_empty() {
            params.push(format!("issuer={}", percent_encode(&self.issuer)));
        }
        params.push(format!("algorithm={}", self.algorithm.as_str()));
        params.push(format!("digits={}", self.digits));
        match self.kind {
            Kind::Totp => params.push(format!("period={}", self.period)),
            Kind::Hotp => params.push(format!("counter={}", self.counter)),
        }
        format!(
            "otpauth://{}/{}?{}",
            self.kind.as_str().to_ascii_lowercase(),
            label,
            params.join("&")
        )
    }

    /// 校验字段是否合法。
    pub fn validate(&self) -> Result<()> {
        let name = self.name.trim();
        if name.is_empty() {
            bail!("令牌名称不能为空");
        }
        if name.chars().any(|c| c.is_control()) {
            bail!("令牌名称不能包含控制字符或换行");
        }
        if !(6..=8).contains(&self.digits) {
            bail!("验证码位数必须在 6-8 之间，当前为 {}", self.digits);
        }
        if self.kind == Kind::Totp && !(1..=300).contains(&self.period) {
            bail!("TOTP 周期必须在 1-300 秒之间，当前为 {}", self.period);
        }
        let raw = decode_base32(&self.secret)?;
        if raw.is_empty() {
            bail!("Base32 密钥太短");
        }
        Ok(())
    }

    /// 计算某一时刻（Unix 秒）的验证码。HOTP 使用令牌当前的 counter，不修改它。
    pub fn code_at(&self, unix_time: u64) -> Result<TokenCode> {
        let secret = decode_base32(&self.secret)?;
        let (counter, remaining, period) = match self.kind {
            Kind::Totp => {
                if self.period == 0 {
                    bail!("TOTP 周期不能为 0");
                }
                let counter = unix_time / self.period;
                let remaining = self.period - (unix_time % self.period);
                (counter, remaining, self.period)
            }
            Kind::Hotp => (self.counter, 0, 0),
        };
        let value = hotp(&secret, counter, self.digits, self.algorithm)?;
        let code = format_code(value, self.digits);
        Ok(TokenCode {
            grouped: group_code(&code),
            code,
            remaining,
            period,
            counter,
        })
    }

    /// 掩码形式的密钥（用于默认详情展示）。
    pub fn masked_secret(&self) -> String {
        let s = &self.secret;
        if s.len() <= 8 {
            "*".repeat(8)
        } else {
            format!("{}********{}", &s[..4], &s[s.len() - 4..])
        }
    }

    /// 展示用显示名：`Issuer:name` 或 `name`。
    pub fn display_name(&self) -> String {
        if self.issuer.is_empty() {
            self.name.clone()
        } else {
            format!("{}:{}", self.issuer, self.name)
        }
    }
}

/// 保险库明文内容。
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultData {
    #[serde(default)]
    pub tokens: Vec<Token>,
}

impl VaultData {
    /// 按名称查找令牌索引：先精确匹配 name，再忽略大小写，最后匹配 `issuer:name`。
    pub fn find_index(&self, key: &str) -> Option<usize> {
        let key = key.trim();
        if let Some(i) = self.tokens.iter().position(|t| t.name == key) {
            return Some(i);
        }
        let lower = key.to_lowercase();
        if let Some(i) = self
            .tokens
            .iter()
            .position(|t| t.name.to_lowercase() == lower)
        {
            return Some(i);
        }
        self.tokens.iter().position(|t| {
            !t.issuer.is_empty() && format!("{}:{}", t.issuer, t.name).to_lowercase() == lower
        })
    }
}

/// 磁盘上的加密保险库文件格式（JSON）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultFile {
    pub app: String,
    pub version: u32,
    pub kdf: KdfConfig,
    pub cipher: CipherConfig,
    /// Base64(密文 || 16 字节 GCM 标签)
    pub ciphertext: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KdfConfig {
    pub algorithm: String,
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub salt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CipherConfig {
    pub algorithm: String,
    pub nonce: String,
}

impl VaultFile {
    /// 校验 KDF 配置并构造 Argon2 参数对象。
    fn kdf_params(&self) -> Result<Params> {
        if self.kdf.algorithm != KDF_ALGORITHM {
            bail!("不支持的 KDF 算法: {}", self.kdf.algorithm);
        }
        let (m, t, p) = (self.kdf.m_cost, self.kdf.t_cost, self.kdf.p_cost);
        if !(MIN_KDF_M_COST..=MAX_KDF_M_COST).contains(&m) {
            bail!("保险库 KDF 内存参数超出允许范围: {m} KiB");
        }
        if !(1..=MAX_KDF_T_COST).contains(&t) {
            bail!("保险库 KDF 迭代参数超出允许范围: {t}");
        }
        if !(1..=MAX_KDF_P_COST).contains(&p) {
            bail!("保险库 KDF 并行度参数超出允许范围: {p}");
        }
        Params::new(m, t, p, Some(KEY_LEN)).map_err(|e| anyhow!("无效的 KDF 参数: {e}"))
    }
}

/// 已解锁的保险库（明文数据 + 文件路径）。
pub struct Vault {
    pub path: PathBuf,
    pub data: VaultData,
}

impl Vault {
    /// 创建新保险库（写入一个空的加密文件）。调用方负责检查文件是否已存在。
    pub fn init(path: &Path, password: &str) -> Result<()> {
        let file = encrypt_data(&VaultData::default(), password)?;
        write_vault_file(path, &file)
    }

    /// 用主密码打开并解密保险库。
    pub fn open(path: &Path, password: &str) -> Result<Self> {
        let file = read_vault_file(path)?;
        let data = decrypt_data(&file, password)?;
        Ok(Self {
            path: path.to_path_buf(),
            data,
        })
    }

    /// 用给定主密码重新加密并保存（每次保存都生成新的盐与 nonce）。
    pub fn save(&self, password: &str) -> Result<()> {
        let file = encrypt_data(&self.data, password)?;
        write_vault_file(&self.path, &file)
    }
}

fn derive_key(password: &str, salt: &[u8], params: &Params) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    let argon = Argon2::new(Argon2Algorithm::Argon2id, Version::V0x13, params.clone());
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    argon
        .hash_password_into(password.as_bytes(), salt, &mut key[..])
        .map_err(|e| anyhow!("密钥派生失败: {e}"))?;
    Ok(key)
}

fn encrypt_data(data: &VaultData, password: &str) -> Result<VaultFile> {
    let salt: [u8; SALT_LEN] = Generate::generate();
    let params = Params::new(ARGON2_M_COST, ARGON2_T_COST, ARGON2_P_COST, Some(KEY_LEN))
        .map_err(|e| anyhow!("无效的 KDF 参数: {e}"))?;
    let key = derive_key(password, &salt, &params)?;

    let nonce = Nonce::<U12>::generate();
    let cipher = Aes256Gcm::new_from_slice(&key[..]).map_err(|_| anyhow!("初始化加密器失败"))?;
    let plaintext = Zeroizing::new(serde_json::to_vec(data)?);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: &plaintext,
                aad: AAD,
            },
        )
        .map_err(|_| anyhow!("加密失败"))?;

    Ok(VaultFile {
        app: APP_NAME.to_string(),
        version: FILE_VERSION,
        kdf: KdfConfig {
            algorithm: KDF_ALGORITHM.to_string(),
            m_cost: ARGON2_M_COST,
            t_cost: ARGON2_T_COST,
            p_cost: ARGON2_P_COST,
            salt: B64.encode(salt),
        },
        cipher: CipherConfig {
            algorithm: CIPHER_ALGORITHM.to_string(),
            nonce: B64.encode(&nonce[..]),
        },
        ciphertext: B64.encode(&ciphertext),
    })
}

fn decrypt_data(file: &VaultFile, password: &str) -> Result<VaultData> {
    if file.app != APP_NAME {
        bail!("不是 otpvault 保险库文件");
    }
    if file.version != FILE_VERSION {
        bail!(
            "不支持的保险库版本: {}（当前仅支持版本 {FILE_VERSION}）",
            file.version
        );
    }
    if file.cipher.algorithm != CIPHER_ALGORITHM {
        bail!("不支持的加密算法: {}", file.cipher.algorithm);
    }
    let params = file.kdf_params()?;

    let salt = B64
        .decode(&file.kdf.salt)
        .map_err(|_| anyhow!("保险库文件损坏：salt 无法解码"))?;
    if salt.len() != SALT_LEN {
        bail!("保险库文件损坏：salt 长度异常");
    }
    let nonce_raw = B64
        .decode(&file.cipher.nonce)
        .map_err(|_| anyhow!("保险库文件损坏：nonce 无法解码"))?;
    let nonce_arr: [u8; NONCE_LEN] = nonce_raw
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("保险库文件损坏：nonce 长度异常"))?;
    let nonce = Nonce::<U12>::from(nonce_arr);
    let ciphertext = B64
        .decode(&file.ciphertext)
        .map_err(|_| anyhow!("保险库文件损坏：密文无法解码"))?;

    let key = derive_key(password, &salt, &params)?;
    let cipher = Aes256Gcm::new_from_slice(&key[..]).map_err(|_| anyhow!("初始化加密器失败"))?;
    let plaintext = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &ciphertext,
                aad: AAD,
            },
        )
        .map_err(|_| anyhow!("无法解密保险库：主密码错误，或文件已被篡改"))?;
    let data: VaultData = serde_json::from_slice(&plaintext).context("保险库内容解析失败")?;
    Ok(data)
}

fn read_vault_file(path: &Path) -> Result<VaultFile> {
    let text = fs::read_to_string(path).with_context(|| {
        format!(
            "无法读取保险库文件: {}（可先运行 `otpvault init` 创建）",
            path.display()
        )
    })?;
    serde_json::from_str(&text).with_context(|| format!("保险库文件格式损坏: {}", path.display()))
}

fn write_vault_file(path: &Path, file: &VaultFile) -> Result<()> {
    let json = serde_json::to_string_pretty(file)?;
    write_atomic(path, json.as_bytes())
}

/// 原子写入：先写同目录临时文件，再重命名覆盖目标（Unix 下权限为 0600）。
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .with_context(|| format!("无法创建目录: {}", parent.display()))?;
        }
    }
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);

    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    {
        let mut f = opts
            .open(&tmp)
            .with_context(|| format!("无法写入临时文件: {}", tmp.display()))?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path).with_context(|| format!("无法保存保险库文件: {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 测试用快速 KDF 参数（仅用于加解密逻辑测试，不用于真实文件）。
    fn fast_params() -> Params {
        Params::new(8 * 1024, 1, 1, Some(KEY_LEN)).unwrap()
    }

    fn sample_data() -> VaultData {
        VaultData {
            tokens: vec![
                Token::new("alice@example.com", "JBSWY3DPEHPK3PXP").unwrap(),
                Token::from_uri(
                    "otpauth://totp/GitHub:bob?secret=GEZDGNBVGY3TQOJQ&issuer=GitHub&digits=8&period=60&algorithm=SHA256",
                )
                .unwrap(),
            ],
        }
    }

    #[test]
    fn token_code_matches_rfc_vectors() {
        // RFC 6238 测试密钥的 Base32 形式：ASCII "12345678901234567890"
        let secret_b32 = encode_test_secret(b"12345678901234567890");
        let token = Token::new("rfc", &secret_b32).unwrap();
        let code = token.code_at(59).unwrap();
        assert_eq!(code.code, "287082"); // 6 位截断的 94287082
        assert_eq!(code.remaining, 30 - (59 % 30));
        assert_eq!(code.counter, 1);
    }

    fn encode_test_secret(raw: &[u8]) -> String {
        crate::otp::encode_base32(raw)
    }

    #[test]
    fn token_code_hotp_uses_counter() {
        let secret_b32 = encode_test_secret(b"12345678901234567890");
        let mut token = Token::new("hotp", &secret_b32).unwrap();
        token.kind = Kind::Hotp;
        token.counter = 0;
        assert_eq!(token.code_at(0).unwrap().code, "755224");
        token.counter = 1;
        assert_eq!(token.code_at(0).unwrap().code, "287082");
    }

    #[test]
    fn uri_roundtrip_preserves_fields() {
        let token = Token::from_uri(
            "otpauth://totp/GitHub:alice%40example.com?secret=jbsw+y3dp+ehpk+3pxp&issuer=GitHub&algorithm=SHA512&digits=8&period=45",
        )
        .unwrap();
        assert_eq!(token.issuer, "GitHub");
        assert_eq!(token.name, "alice@example.com");
        assert_eq!(token.secret, "JBSWY3DPEHPK3PXP");
        assert_eq!(token.algorithm, Algorithm::Sha512);
        assert_eq!(token.digits, 8);
        assert_eq!(token.period, 45);

        let uri = token.to_uri();
        let reparsed = Token::from_uri(&uri).unwrap();
        assert_eq!(reparsed, token);
        assert!(uri.starts_with("otpauth://totp/GitHub:alice%40example.com?"));
        assert!(uri.contains("secret=JBSWY3DPEHPK3PXP"));
        assert!(uri.contains("period=45"));
    }

    #[test]
    fn hotp_uri_roundtrip() {
        let token = Token::from_uri("otpauth://hotp/Example:ops?secret=JBSWY3DPEHPK3PXP&counter=7")
            .unwrap();
        assert_eq!(token.kind, Kind::Hotp);
        assert_eq!(token.counter, 7);
        let uri = token.to_uri();
        assert!(uri.starts_with("otpauth://hotp/Example:ops?"));
        assert!(uri.contains("counter=7"));
        assert_eq!(Token::from_uri(&uri).unwrap(), token);
    }

    #[test]
    fn token_validation_rejects_bad_input() {
        assert!(Token::new("", "JBSWY3DPEHPK3PXP").is_err());
        assert!(Token::new("bad secret", "not-base32!!").is_err());
        let mut t = Token::new("x", "JBSWY3DPEHPK3PXP").unwrap();
        t.digits = 4;
        assert!(t.validate().is_err());
        t.digits = 6;
        t.period = 0;
        assert!(t.validate().is_err());
        t.period = 30;
        t.name = "line\nbreak".into();
        assert!(t.validate().is_err());
    }

    #[test]
    fn masked_secret_hides_middle() {
        let t = Token::new("x", "JBSWY3DPEHPK3PXP").unwrap();
        let masked = t.masked_secret();
        assert_eq!(masked, "JBSW********3PXP");
        assert!(!masked.contains("Y3DPEHPK"));
    }

    #[test]
    fn find_index_matches_name_case_and_issuer_prefix() {
        let data = sample_data();
        assert_eq!(data.find_index("alice@example.com"), Some(0));
        assert_eq!(data.find_index("ALICE@EXAMPLE.COM"), Some(0));
        assert_eq!(data.find_index("github:bob"), Some(1));
        assert_eq!(data.find_index("nobody"), None);
    }

    #[test]
    fn encrypt_then_decrypt_roundtrip() {
        let data = sample_data();
        let file = encrypt_data(&data, "correct horse battery staple").unwrap();
        assert_eq!(file.app, APP_NAME);
        assert_eq!(file.version, FILE_VERSION);
        assert!(!file.ciphertext.contains("alice")); // 密文里不应出现明文
        let decrypted = decrypt_data(&file, "correct horse battery staple").unwrap();
        assert_eq!(decrypted, data);
    }

    #[test]
    fn decrypt_with_wrong_password_fails() {
        let data = sample_data();
        let file = encrypt_data(&data, "password-one").unwrap();
        let err = decrypt_data(&file, "password-two").unwrap_err();
        assert!(err.to_string().contains("主密码错误"));
    }

    #[test]
    fn tampered_ciphertext_or_kdf_is_rejected() {
        let data = sample_data();
        let file = encrypt_data(&data, "password-one").unwrap();

        // 篡改密文
        let mut tampered = file.clone();
        let mut raw = B64.decode(&tampered.ciphertext).unwrap();
        raw[0] ^= 0x01;
        tampered.ciphertext = B64.encode(&raw);
        assert!(decrypt_data(&tampered, "password-one").is_err());

        // 篡改 KDF 参数（如把内存成本改小以加速暴力破解）
        let mut lowered = file.clone();
        lowered.kdf.m_cost = 1024;
        assert!(decrypt_data(&lowered, "password-one").is_err());

        // 恶意超大参数应被直接拒绝而不是尝试分配内存
        let mut huge = file.clone();
        huge.kdf.m_cost = u32::MAX;
        let err = decrypt_data(&huge, "password-one").unwrap_err();
        assert!(err.to_string().contains("超出允许范围"));

        // 错误的应用标识 / 版本
        let mut wrong_app = file.clone();
        wrong_app.app = "other".into();
        assert!(decrypt_data(&wrong_app, "password-one").is_err());
        let mut wrong_version = file;
        wrong_version.version = 99;
        assert!(decrypt_data(&wrong_version, "password-one").is_err());
    }

    #[test]
    fn fast_params_are_accepted_by_validation() {
        let params = fast_params();
        let salt = [7u8; SALT_LEN];
        let key = derive_key("pw", &salt, &params).unwrap();
        let key2 = derive_key("pw", &salt, &params).unwrap();
        assert_eq!(*key, *key2);
        let key3 = derive_key("pw2", &salt, &params).unwrap();
        assert_ne!(*key, *key3);
    }
}
