//! OTP 算法实现：Base32、HOTP (RFC 4226)、TOTP (RFC 6238) 以及 otpauth:// URI 的解析。

use std::fmt;

use anyhow::{Result, anyhow, bail};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Sha256, Sha512};

/// OTP 摘要算法。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "UPPERCASE")]
pub enum Algorithm {
    #[default]
    Sha1,
    Sha256,
    Sha512,
}

impl Algorithm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha512 => "SHA512",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_uppercase().replace('-', "").as_str() {
            "SHA1" => Ok(Self::Sha1),
            "SHA256" => Ok(Self::Sha256),
            "SHA512" => Ok(Self::Sha512),
            other => bail!("不支持的算法: {other}（可选 SHA1 / SHA256 / SHA512）"),
        }
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 令牌类型：TOTP（基于时间）或 HOTP（基于计数器）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    #[default]
    Totp,
    Hotp,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Totp => "TOTP",
            Self::Hotp => "HOTP",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "totp" => Ok(Self::Totp),
            "hotp" => Ok(Self::Hotp),
            other => bail!("不支持的令牌类型: {other}（可选 totp / hotp）"),
        }
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 将 Base32 文本（宽松格式：忽略空白、连字符与填充符，大小写不敏感）解码为字节。
pub fn decode_base32(input: &str) -> Result<Vec<u8>> {
    let cleaned: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace() && *b != b'-' && *b != b'=')
        .map(|b| b.to_ascii_uppercase())
        .collect();
    if cleaned.is_empty() {
        bail!("Base32 密钥为空");
    }

    let mut out = Vec::with_capacity(cleaned.len() * 5 / 8);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for c in cleaned {
        let value = match c {
            b'A'..=b'Z' => (c - b'A') as u32,
            b'2'..=b'7' => (c - b'2') as u32 + 26,
            other => bail!("密钥包含非法的 Base32 字符: '{}'", other as char),
        };
        buffer = (buffer << 5) | value;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    if out.is_empty() {
        bail!("Base32 密钥太短");
    }
    Ok(out)
}

/// 将字节编码为不带填充的 Base32（大写）。
pub fn encode_base32(data: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in data {
        buffer = (buffer << 8) | byte as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buffer >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buffer << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}

/// 校验并规范化 Base32 密钥（去掉空格/连字符/填充，统一为大写）。
pub fn normalize_base32(input: &str) -> Result<String> {
    let raw = decode_base32(input)?;
    Ok(encode_base32(&raw))
}

fn hmac_sha1(secret: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
    let mut mac =
        <Hmac<Sha1> as KeyInit>::new_from_slice(secret).map_err(|_| anyhow!("HMAC 密钥无效"))?;
    mac.update(msg);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn hmac_sha256(secret: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(secret).map_err(|_| anyhow!("HMAC 密钥无效"))?;
    mac.update(msg);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn hmac_sha512(secret: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
    let mut mac =
        <Hmac<Sha512> as KeyInit>::new_from_slice(secret).map_err(|_| anyhow!("HMAC 密钥无效"))?;
    mac.update(msg);
    Ok(mac.finalize().into_bytes().to_vec())
}

/// HOTP (RFC 4226)：根据计数器计算一次性密码，返回未补零的数值。
pub fn hotp(secret: &[u8], counter: u64, digits: u32, algorithm: Algorithm) -> Result<u32> {
    if !(6..=8).contains(&digits) {
        bail!("验证码位数必须在 6-8 之间，当前为 {digits}");
    }
    let msg = counter.to_be_bytes();
    let mac = match algorithm {
        Algorithm::Sha1 => hmac_sha1(secret, &msg)?,
        Algorithm::Sha256 => hmac_sha256(secret, &msg)?,
        Algorithm::Sha512 => hmac_sha512(secret, &msg)?,
    };
    let last = mac[mac.len() - 1];
    let offset = (last & 0x0f) as usize;
    let binary = ((mac[offset] as u32 & 0x7f) << 24)
        | ((mac[offset + 1] as u32) << 16)
        | ((mac[offset + 2] as u32) << 8)
        | (mac[offset + 3] as u32);
    Ok(binary % 10u32.pow(digits))
}

/// 把 HOTP 数值格式化为补零后的字符串。
pub fn format_code(value: u32, digits: u32) -> String {
    format!("{:0width$}", value, width = digits as usize)
}

/// 把验证码分成易读的两组：6/7 位为 3+3/3+4，8 位为 4+4。
pub fn group_code(code: &str) -> String {
    let len = code.len();
    if len >= 6 && len <= 8 {
        let split = len / 2;
        format!("{} {}", &code[..split], &code[split..])
    } else {
        code.to_string()
    }
}

/// 解析后的 otpauth:// URI 内容。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtpauthUri {
    pub kind: Kind,
    pub name: String,
    pub issuer: String,
    pub secret: String,
    pub algorithm: Algorithm,
    pub digits: u32,
    pub period: u64,
    pub counter: u64,
}

fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// 简单的 URL 百分号解码（同时把 '+' 当作空格，适配 query 参数）。
fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                match (hex_value(bytes[i + 1]), hex_value(bytes[i + 2])) {
                    (Some(hi), Some(lo)) => {
                        out.push((hi << 4) | lo);
                        i += 3;
                        continue;
                    }
                    _ => out.push(bytes[i]),
                }
            }
            b'+' => out.push(b' '),
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// 对 URI 路径与参数值做百分号编码。
pub fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// 解析 `otpauth://totp/Issuer:account?secret=...&...` 形式的 URI。
pub fn parse_otpauth_uri(uri: &str) -> Result<OtpauthUri> {
    let trimmed = uri.trim();
    let rest = trimmed
        .strip_prefix("otpauth://")
        .or_else(|| trimmed.strip_prefix("OTPAUTH://"))
        .ok_or_else(|| anyhow!("不是有效的 otpauth:// URI"))?;

    let (head, query) = match rest.split_once('?') {
        Some((h, q)) => (h, q),
        None => (rest, ""),
    };

    // head 形如 "totp/Issuer:account"
    let (kind_str, label_raw) = head
        .split_once('/')
        .ok_or_else(|| anyhow!("otpauth URI 缺少标签（label）部分"))?;
    let kind = Kind::parse(kind_str)?;

    let label = percent_decode(label_raw.trim_matches('/'));
    let label = label.trim();
    let (label_issuer, account) = match label.split_once(':') {
        Some((iss, acc)) => (iss.trim().to_string(), acc.trim().to_string()),
        None => (String::new(), label.to_string()),
    };
    let account = account.trim().to_string();

    let mut secret: Option<String> = None;
    let mut issuer_param: Option<String> = None;
    let mut algorithm = Algorithm::Sha1;
    let mut digits: u32 = 6;
    let mut period: u64 = 30;
    let mut counter: u64 = 0;

    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (key, value) = match pair.split_once('=') {
            Some((k, v)) => (k.to_ascii_lowercase(), percent_decode(v)),
            None => (pair.to_ascii_lowercase(), String::new()),
        };
        match key.as_str() {
            "secret" => secret = Some(value),
            "issuer" => issuer_param = Some(value.trim().to_string()),
            "algorithm" => algorithm = Algorithm::parse(&value)?,
            "digits" => {
                digits = value
                    .trim()
                    .parse()
                    .map_err(|_| anyhow!("otpauth URI 中的 digits 无效: {value}"))?;
            }
            "period" => {
                period = value
                    .trim()
                    .parse()
                    .map_err(|_| anyhow!("otpauth URI 中的 period 无效: {value}"))?;
            }
            "counter" => {
                counter = value
                    .trim()
                    .parse()
                    .map_err(|_| anyhow!("otpauth URI 中的 counter 无效: {value}"))?;
            }
            _ => {}
        }
    }

    let secret = secret.ok_or_else(|| anyhow!("otpauth URI 缺少 secret 参数"))?;
    let secret = normalize_base32(&secret)?;

    if account.is_empty() {
        bail!("otpauth URI 缺少账户名称");
    }
    if !(6..=8).contains(&digits) {
        bail!("otpauth URI 中的 digits 必须在 6-8 之间，当前为 {digits}");
    }
    if period == 0 {
        bail!("otpauth URI 中的 period 必须大于 0");
    }

    let issuer = if !label_issuer.is_empty() {
        label_issuer
    } else {
        issuer_param.unwrap_or_default()
    };

    Ok(OtpauthUri {
        kind,
        name: account,
        issuer,
        secret,
        algorithm,
        digits,
        period,
        counter,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(secret: &str) -> Vec<u8> {
        decode_base32(secret).unwrap()
    }

    #[test]
    fn base32_roundtrip_and_normalization() {
        let raw = b"hello world!";
        let encoded = encode_base32(raw);
        assert_eq!(encoded, "NBSWY3DPEB3W64TMMQQQ");
        assert_eq!(decode(&encoded), raw);
        // 宽松输入：小写、空格、连字符、填充均可
        assert_eq!(
            normalize_base32(" jbsw y3dp-ehpk 3pxp==== ").unwrap(),
            "JBSWY3DPEHPK3PXP"
        );
        assert!(decode_base32("JBSWY3DP1").is_err()); // '1' 不是合法 Base32 字符
        assert!(decode_base32("   ").is_err());
    }

    #[test]
    fn hotp_rfc4226_test_vectors() {
        let secret = b"12345678901234567890";
        let expected = [
            "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583",
            "399871", "520489",
        ];
        for (counter, want) in expected.iter().enumerate() {
            let code = hotp(secret, counter as u64, 6, Algorithm::Sha1).unwrap();
            assert_eq!(format_code(code, 6), *want, "counter={counter}");
        }
    }

    #[test]
    fn totp_rfc6238_test_vectors() {
        // RFC 6238 附录 B：t=59 时 SHA1/SHA256/SHA512 分别为 94287082 / 46119246 / 90693936
        let secret1 = b"12345678901234567890";
        let secret256 = b"12345678901234567890123456789012";
        let secret512 = b"1234567890123456789012345678901234567890123456789012345678901234";
        let vectors: [(u64, &str, &str, &str); 6] = [
            (59, "94287082", "46119246", "90693936"),
            (1111111109, "07081804", "68084774", "25091201"),
            (1111111111, "14050471", "67062674", "99943326"),
            (1234567890, "89005924", "91819424", "93441116"),
            (2000000000, "69279037", "90698825", "38618901"),
            (20000000000, "65353130", "77737706", "47863826"),
        ];
        for (time, w1, w256, w512) in vectors {
            let counter = time / 30;
            assert_eq!(
                format_code(hotp(secret1, counter, 8, Algorithm::Sha1).unwrap(), 8),
                w1
            );
            assert_eq!(
                format_code(hotp(secret256, counter, 8, Algorithm::Sha256).unwrap(), 8),
                w256
            );
            assert_eq!(
                format_code(hotp(secret512, counter, 8, Algorithm::Sha512).unwrap(), 8),
                w512
            );
        }
    }

    #[test]
    fn group_code_splits_evenly() {
        assert_eq!(group_code("123456"), "123 456");
        assert_eq!(group_code("12345678"), "1234 5678");
        assert_eq!(group_code("1234567"), "123 4567");
    }

    #[test]
    fn parse_totp_uri() {
        let uri = "otpauth://totp/GitHub:alice%40example.com?secret=jbsw%20y3dp%20ehpk%203pxp&issuer=GitHub&algorithm=SHA256&digits=8&period=60";
        let parsed = parse_otpauth_uri(uri).unwrap();
        assert_eq!(parsed.kind, Kind::Totp);
        assert_eq!(parsed.issuer, "GitHub");
        assert_eq!(parsed.name, "alice@example.com");
        assert_eq!(parsed.secret, "JBSWY3DPEHPK3PXP");
        assert_eq!(parsed.algorithm, Algorithm::Sha256);
        assert_eq!(parsed.digits, 8);
        assert_eq!(parsed.period, 60);
    }

    #[test]
    fn parse_hotp_uri_with_issuer_param_only() {
        let uri = "otpauth://hotp/alice%40example.com?secret=GEZDGNBVGY3TQOJQ&issuer=Example+Corp&counter=5";
        let parsed = parse_otpauth_uri(uri).unwrap();
        assert_eq!(parsed.kind, Kind::Hotp);
        assert_eq!(parsed.issuer, "Example Corp");
        assert_eq!(parsed.name, "alice@example.com");
        assert_eq!(parsed.counter, 5);
        assert_eq!(parsed.digits, 6);
        assert_eq!(parsed.period, 30);
    }

    #[test]
    fn parse_invalid_uris() {
        assert!(parse_otpauth_uri("https://example.com").is_err());
        assert!(parse_otpauth_uri("otpauth://totp/alice?issuer=x").is_err()); // 缺少 secret
        assert!(parse_otpauth_uri("otpauth://totp/alice?secret=JBSWY3DP&digits=4").is_err());
        assert!(parse_otpauth_uri("otpauth://steam/alice?secret=JBSWY3DP").is_err());
    }

    #[test]
    fn percent_encode_decode_roundtrip() {
        let raw = "alice@example.com / 测试";
        let enc = percent_encode(raw);
        assert!(!enc.contains(' '));
        assert_eq!(percent_decode(&enc), raw);
    }
}
