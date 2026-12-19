//! otpvault 核心库：OTP 算法（TOTP/HOTP）与本地加密保险库。
//!
//! 该库被 CLI（`otpvault-cli`）与 Android 应用（`otpvault-android`）共用。

pub mod import;
pub mod otp;
pub mod vault;
