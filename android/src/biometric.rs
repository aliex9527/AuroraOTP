//! 指纹解锁（Android 系统指纹验证 + Keystore 加密保存主密码），全部由 Rust 通过 JNI 实现。
//!
//! * 可用性：用系统 `FingerprintManager` 检查硬件与是否已录入指纹。
//! * 验证：调用系统 `BiometricPrompt` 弹出系统指纹验证框，结果由 Rust 生成的极简
//!   `BioCallback` 壳类（见 `tools/shellgen`）写回静态字段，本模块轮询读取。
//! * 开启指纹解锁后，主密码用 Android Keystore 中不可导出的 AES-256-GCM 密钥加密，
//!   保存为应用私有目录下的 `bio.json`；只有系统指纹验证通过后才会解密并解锁保险库。
//!   主密码本身与解密后的密钥仍然只在内存中，保险库文件仍由主密码派生的密钥保护。

use std::path::Path;

#[cfg(target_os = "android")]
mod imp {
    use super::{Path, read_bio_file, write_bio_file};
    use crate::app::PlatformApp;
    use jni::objects::{JByteArray, JObject, JString, JValue};
    use jni::{JavaVM, jni_sig, jni_str};

    const KEY_ALIAS: &str = "otpvault-bio";

    pub enum BioResult {
        /// 等待用户在系统指纹框中操作（或指纹未匹配，可继续尝试）
        Pending,
        /// 指纹验证通过
        Succeeded,
        /// 用户取消、锁定或系统报错
        Error(String),
    }

    fn vm(app: &PlatformApp) -> JavaVM {
        unsafe { JavaVM::from_raw(app.vm_as_ptr().cast()) }
    }

    /// 系统版本是否支持平台 BiometricPrompt（Android 9 及以上）。
    pub fn supported(app: &PlatformApp) -> bool {
        let outcome: jni::errors::Result<bool> = vm(app).attach_current_thread(|env| {
            let sdk = env
                .get_static_field(
                    jni_str!("android/os/Build$VERSION"),
                    jni_str!("SDK_INT"),
                    jni_sig!("I"),
                )?
                .i()?;
            Ok(sdk >= 28)
        });
        outcome.unwrap_or(false)
    }

    /// 设备是否有指纹硬件、且用户已经录入至少一枚指纹。
    pub fn available(app: &PlatformApp) -> bool {
        if !supported(app) {
            return false;
        }
        let outcome: jni::errors::Result<bool> = vm(app).attach_current_thread(|env| {
            let activity =
                unsafe { JObject::from_raw(env, app.activity_as_ptr() as jni::sys::jobject) };
            let service = env.new_string("fingerprint")?;
            let fm = env
                .call_method(
                    &activity,
                    jni_str!("getSystemService"),
                    jni_sig!("(Ljava/lang/String;)Ljava/lang/Object;"),
                    &[JValue::Object(&service)],
                )?
                .l()?;
            if fm.is_null() {
                return Ok(false);
            }
            let hw = env
                .call_method(&fm, jni_str!("isHardwareDetected"), jni_sig!("()Z"), &[])?
                .z()?;
            let enrolled = env
                .call_method(
                    &fm,
                    jni_str!("hasEnrolledFingerprints"),
                    jni_sig!("()Z"),
                    &[],
                )?
                .z()?;
            Ok(hw && enrolled)
        });
        outcome.unwrap_or(false)
    }

    fn clear_pending_exception(env: &mut jni::Env) {
        if env.exception_check() {
            let _ = env.exception_clear();
        }
    }

    /// 读取并清除当前 Java 异常详情，生成可读的错误文本。
    fn describe_error(env: &mut jni::Env, err: jni::errors::Error) -> String {
        if env.exception_check() {
            if let Some(throwable) = env.exception_occurred() {
                let _ = env.exception_clear();
                if !throwable.is_null() {
                    if let Ok(v) = env.call_method(
                        &throwable,
                        jni_str!("toString"),
                        jni_sig!("()Ljava/lang/String;"),
                        &[],
                    ) {
                        if let Ok(obj) = v.l() {
                            if let Ok(s) = env.cast_local::<JString>(obj) {
                                if let Ok(text) = s.try_to_string(env) {
                                    return text;
                                }
                            }
                        }
                    }
                }
            }
        }
        format!("{err:?}")
    }

    fn reset_result(app: &PlatformApp) -> Result<(), String> {
        let outcome: jni::errors::Result<()> = vm(app).attach_current_thread(|env| {
            clear_pending_exception(env);
            env.set_static_field(
                jni_str!("com/otpvault/app/BioCallback"),
                jni_str!("state"),
                jni_sig!("I"),
                JValue::Int(0),
            )?;
            env.set_static_field(
                jni_str!("com/otpvault/app/BioCallback"),
                jni_str!("code"),
                jni_sig!("I"),
                JValue::Int(0),
            )?;
            env.set_static_field(
                jni_str!("com/otpvault/app/BioCallback"),
                jni_str!("message"),
                jni_sig!("Ljava/lang/String;"),
                JValue::Object(&JObject::null()),
            )?;
            Ok(())
        });
        outcome.map_err(|e| format!("{e:?}"))
    }

    fn store_error(app: &PlatformApp, msg: &str) {
        let outcome: jni::errors::Result<()> = vm(app).attach_current_thread(|env| {
            clear_pending_exception(env);
            let text = env.new_string(msg)?;
            env.set_static_field(
                jni_str!("com/otpvault/app/BioCallback"),
                jni_str!("state"),
                jni_sig!("I"),
                JValue::Int(2),
            )?;
            env.set_static_field(
                jni_str!("com/otpvault/app/BioCallback"),
                jni_str!("code"),
                jni_sig!("I"),
                JValue::Int(-1),
            )?;
            env.set_static_field(
                jni_str!("com/otpvault/app/BioCallback"),
                jni_str!("message"),
                jni_sig!("Ljava/lang/String;"),
                JValue::Object(&text),
            )?;
            Ok(())
        });
        if let Err(e) = outcome {
            eprintln!("[otpvault] store biometric error failed: {e:?}");
        }
    }

    /// 弹出系统指纹验证框（异步，结果通过 [`take_result`] 轮询）。
    pub fn prompt(app: &PlatformApp, title: &str, subtitle: &str) -> Result<(), String> {
        if !supported(app) {
            return Err("当前系统版本不支持指纹解锁（需要 Android 9 及以上）".to_string());
        }
        reset_result(app)?;
        let host = app.clone();
        let app = app.clone();
        let title = title.to_string();
        let subtitle = subtitle.to_string();
        host.run_on_java_main_thread(Box::new(move || {
            if let Err(err) = launch_prompt(&app, &title, &subtitle) {
                eprintln!("[otpvault] biometric prompt error: {err}");
                store_error(&app, &err);
            }
        }));
        Ok(())
    }

    fn launch_prompt(app: &PlatformApp, title: &str, subtitle: &str) -> Result<(), String> {
        let app_vm = vm(app);
        let outcome: jni::errors::Result<()> = app_vm.attach_current_thread(|env| {
            match launch_prompt_inner(env, app, title, subtitle) {
                Ok(()) => Ok(()),
                Err(e) => {
                    let msg = describe_error(env, e);
                    // 把错误写入静态字段，供 Rust 侧轮询读取
                    let text = env.new_string(&msg)?;
                    env.set_static_field(
                        jni_str!("com/otpvault/app/BioCallback"),
                        jni_str!("state"),
                        jni_sig!("I"),
                        JValue::Int(2),
                    )?;
                    env.set_static_field(
                        jni_str!("com/otpvault/app/BioCallback"),
                        jni_str!("code"),
                        jni_sig!("I"),
                        JValue::Int(-1),
                    )?;
                    env.set_static_field(
                        jni_str!("com/otpvault/app/BioCallback"),
                        jni_str!("message"),
                        jni_sig!("Ljava/lang/String;"),
                        JValue::Object(&text),
                    )?;
                    Ok(())
                }
            }
        });
        outcome.map_err(|e| format!("{e:?}"))
    }

    fn launch_prompt_inner(
        env: &mut jni::Env,
        app: &PlatformApp,
        title: &str,
        subtitle: &str,
    ) -> jni::errors::Result<()> {
        let activity =
            unsafe { JObject::from_raw(env, app.activity_as_ptr() as jni::sys::jobject) };

        let executor = env
            .call_method(
                &activity,
                jni_str!("getMainExecutor"),
                jni_sig!("()Ljava/util/concurrent/Executor;"),
                &[],
            )?
            .l()?;
        let title_s = env.new_string(title)?;
        let subtitle_s = env.new_string(subtitle)?;
        let cancel_s = env.new_string("取消")?;
        let listener = env.new_object(
            jni_str!("com/otpvault/app/ClickListener"),
            jni_sig!("()V"),
            &[],
        )?;
        let builder = env.new_object(
            jni_str!("android/hardware/biometrics/BiometricPrompt$Builder"),
            jni_sig!("(Landroid/content/Context;)V"),
            &[JValue::Object(&activity)],
        )?;
        env.call_method(
            &builder,
            jni_str!("setTitle"),
            jni_sig!(
                "(Ljava/lang/CharSequence;)Landroid/hardware/biometrics/BiometricPrompt$Builder;"
            ),
            &[JValue::Object(&title_s)],
        )?;
        env.call_method(
            &builder,
            jni_str!("setSubtitle"),
            jni_sig!(
                "(Ljava/lang/CharSequence;)Landroid/hardware/biometrics/BiometricPrompt$Builder;"
            ),
            &[JValue::Object(&subtitle_s)],
        )?;
        env.call_method(
            &builder,
            jni_str!("setNegativeButton"),
            jni_sig!(
                "(Ljava/lang/CharSequence;Ljava/util/concurrent/Executor;Landroid/content/DialogInterface$OnClickListener;)Landroid/hardware/biometrics/BiometricPrompt$Builder;"
            ),
            &[
                JValue::Object(&cancel_s),
                JValue::Object(&executor),
                JValue::Object(&listener),
            ],
        )?;
        // Builder.build() 返回已绑定系统服务的 BiometricPrompt 实例（公开 API）
        let prompt = env
            .call_method(
                &builder,
                jni_str!("build"),
                jni_sig!("()Landroid/hardware/biometrics/BiometricPrompt;"),
                &[],
            )?
            .l()?;
        if prompt.is_null() {
            return Err(jni::errors::Error::JniCall(
                jni::errors::JniError::InvalidArguments,
            ));
        }

        let callback = env.new_object(
            jni_str!("com/otpvault/app/BioCallback"),
            jni_sig!("()V"),
            &[],
        )?;
        // 平台 BiometricPrompt 要求必须传入非空的 CancellationSignal
        let cancel_signal = env.new_object(
            jni_str!("android/os/CancellationSignal"),
            jni_sig!("()V"),
            &[],
        )?;
        env.call_method(
            &prompt,
            jni_str!("authenticate"),
            jni_sig!(
                "(Landroid/os/CancellationSignal;Ljava/util/concurrent/Executor;Landroid/hardware/biometrics/BiometricPrompt$AuthenticationCallback;)V"
            ),
            &[
                JValue::Object(&cancel_signal),
                JValue::Object(&executor),
                JValue::Object(&callback),
            ],
        )?;
        Ok(())
    }

    /// 查询指纹验证结果（非阻塞）。
    pub fn take_result(app: &PlatformApp) -> BioResult {
        let outcome: jni::errors::Result<BioResult> = vm(app).attach_current_thread(|env| {
            let state = env
                .get_static_field(
                    jni_str!("com/otpvault/app/BioCallback"),
                    jni_str!("state"),
                    jni_sig!("I"),
                )?
                .i()?;
            match state {
                0 | 3 => Ok(BioResult::Pending),
                1 => Ok(BioResult::Succeeded),
                _ => {
                    let code = env
                        .get_static_field(
                            jni_str!("com/otpvault/app/BioCallback"),
                            jni_str!("code"),
                            jni_sig!("I"),
                        )?
                        .i()?;
                    let msg = env.get_static_field(
                        jni_str!("com/otpvault/app/BioCallback"),
                        jni_str!("message"),
                        jni_sig!("Ljava/lang/String;"),
                    )?;
                    let text = if msg.is_null() {
                        String::new()
                    } else {
                        match msg.l() {
                            Ok(obj) if !obj.is_null() => env
                                .cast_local::<JString>(obj)
                                .and_then(|s| s.try_to_string(env))
                                .unwrap_or_default(),
                            _ => String::new(),
                        }
                    };
                    Ok(BioResult::Error(if text.is_empty() {
                        format!("指纹验证失败（错误码 {code}）")
                    } else {
                        text
                    }))
                }
            }
        });
        outcome.unwrap_or_else(|e| BioResult::Error(format!("读取指纹验证结果失败：{e:?}")))
    }

    fn string_array<'a>(
        env: &mut jni::Env<'a>,
        value: &str,
    ) -> jni::errors::Result<jni::objects::JObjectArray<'a>> {
        let arr = env.new_object_array(1, jni_str!("java/lang/String"), JObject::null())?;
        let s = env.new_string(value)?;
        arr.set_element(&*env, 0, &s)?;
        Ok(arr)
    }

    fn ensure_key(env: &mut jni::Env) -> jni::errors::Result<()> {
        let aes = env.new_string("AES")?;
        let provider = env.new_string("AndroidKeyStore")?;
        let kg = env
            .call_static_method(
                jni_str!("javax/crypto/KeyGenerator"),
                jni_str!("getInstance"),
                jni_sig!("(Ljava/lang/String;Ljava/lang/String;)Ljavax/crypto/KeyGenerator;"),
                &[JValue::Object(&aes), JValue::Object(&provider)],
            )?
            .l()?;
        let alias = env.new_string(KEY_ALIAS)?;
        let spec_builder = env.new_object(
            jni_str!("android/security/keystore/KeyGenParameterSpec$Builder"),
            jni_sig!("(Ljava/lang/String;I)V"),
            &[JValue::Object(&alias), JValue::Int(3)], // PURPOSE_ENCRYPT | PURPOSE_DECRYPT
        )?;
        let modes = string_array(env, "GCM")?;
        env.call_method(
            &spec_builder,
            jni_str!("setBlockModes"),
            jni_sig!(
                "([Ljava/lang/String;)Landroid/security/keystore/KeyGenParameterSpec$Builder;"
            ),
            &[JValue::Object(&modes)],
        )?;
        let paddings = string_array(env, "NoPadding")?;
        env.call_method(
            &spec_builder,
            jni_str!("setEncryptionPaddings"),
            jni_sig!(
                "([Ljava/lang/String;)Landroid/security/keystore/KeyGenParameterSpec$Builder;"
            ),
            &[JValue::Object(&paddings)],
        )?;
        env.call_method(
            &spec_builder,
            jni_str!("setKeySize"),
            jni_sig!("(I)Landroid/security/keystore/KeyGenParameterSpec$Builder;"),
            &[JValue::Int(256)],
        )?;
        let spec = env
            .call_method(
                &spec_builder,
                jni_str!("build"),
                jni_sig!("()Landroid/security/keystore/KeyGenParameterSpec;"),
                &[],
            )?
            .l()?;
        env.call_method(
            &kg,
            jni_str!("init"),
            jni_sig!("(Ljava/security/spec/AlgorithmParameterSpec;)V"),
            &[JValue::Object(&spec)],
        )?;
        env.call_method(
            &kg,
            jni_str!("generateKey"),
            jni_sig!("()Ljavax/crypto/SecretKey;"),
            &[],
        )?;
        Ok(())
    }

    fn open_keystore(env: &mut jni::Env) -> jni::errors::Result<JObject<'static>> {
        let name = env.new_string("AndroidKeyStore")?;
        let ks = env
            .call_static_method(
                jni_str!("java/security/KeyStore"),
                jni_str!("getInstance"),
                jni_sig!("(Ljava/lang/String;)Ljava/security/KeyStore;"),
                &[JValue::Object(&name)],
            )?
            .l()?;
        let null = JObject::null();
        env.call_method(
            &ks,
            jni_str!("load"),
            jni_sig!("(Ljava/io/InputStream;[C)V"),
            &[JValue::Object(&null), JValue::Object(&null)],
        )?;
        let alias = env.new_string(KEY_ALIAS)?;
        let has = env
            .call_method(
                &ks,
                jni_str!("containsAlias"),
                jni_sig!("(Ljava/lang/String;)Z"),
                &[JValue::Object(&alias)],
            )?
            .z()?;
        if !has {
            ensure_key(env)?;
        }
        // SAFETY: 需要把局部引用转为 'static 以便返回；实际生命周期不超过当前 JNI 帧
        let obj: JObject = ks;
        Ok(unsafe { std::mem::transmute::<JObject<'_>, JObject<'static>>(obj) })
    }

    fn encrypt_password(env: &mut jni::Env, password: &str) -> Result<(Vec<u8>, Vec<u8>), String> {
        let inner = (|| -> jni::errors::Result<Result<(Vec<u8>, Vec<u8>), String>> {
            let ks = open_keystore(env)?;
            let alias = env.new_string(KEY_ALIAS)?;
            let null = JObject::null();
            let key = env
                .call_method(
                    &ks,
                    jni_str!("getKey"),
                    jni_sig!("(Ljava/lang/String;[C)Ljava/security/Key;"),
                    &[JValue::Object(&alias), JValue::Object(&null)],
                )?
                .l()?;
            let transform = env.new_string("AES/GCM/NoPadding")?;
            let cipher = env
                .call_static_method(
                    jni_str!("javax/crypto/Cipher"),
                    jni_str!("getInstance"),
                    jni_sig!("(Ljava/lang/String;)Ljavax/crypto/Cipher;"),
                    &[JValue::Object(&transform)],
                )?
                .l()?;
            env.call_method(
                &cipher,
                jni_str!("init"),
                jni_sig!("(ILjava/security/Key;)V"),
                &[JValue::Int(1), JValue::Object(&key)], // ENCRYPT_MODE
            )?;
            let iv_obj = env
                .call_method(&cipher, jni_str!("getIV"), jni_sig!("()[B"), &[])?
                .l()?;
            let iv_arr = env.cast_local::<JByteArray>(iv_obj)?;
            let iv = env.convert_byte_array(&iv_arr)?;
            let plain = env.byte_array_from_slice(password.as_bytes())?;
            let ct_obj = env
                .call_method(
                    &cipher,
                    jni_str!("doFinal"),
                    jni_sig!("([B)[B"),
                    &[JValue::Object(&plain)],
                )?
                .l()?;
            let ct_arr = env.cast_local::<JByteArray>(ct_obj)?;
            let ct = env.convert_byte_array(&ct_arr)?;
            Ok(Ok((iv, ct)))
        })();
        match inner {
            Ok(Ok(pair)) => Ok(pair),
            Ok(Err(e)) => Err(e),
            Err(e) => Err(describe_error(env, e)),
        }
    }

    fn decrypt_password(env: &mut jni::Env, iv: &[u8], ct: &[u8]) -> Result<String, String> {
        let inner = (|| -> jni::errors::Result<Result<String, String>> {
            let ks = open_keystore(env)?;
            let alias = env.new_string(KEY_ALIAS)?;
            let null = JObject::null();
            let key = env
                .call_method(
                    &ks,
                    jni_str!("getKey"),
                    jni_sig!("(Ljava/lang/String;[C)Ljava/security/Key;"),
                    &[JValue::Object(&alias), JValue::Object(&null)],
                )?
                .l()?;
            if key.is_null() {
                return Ok(Err(
                    "系统密钥库中没有指纹解锁密钥，请重新开启指纹解锁".to_string()
                ));
            }
            let transform = env.new_string("AES/GCM/NoPadding")?;
            let cipher = env
                .call_static_method(
                    jni_str!("javax/crypto/Cipher"),
                    jni_str!("getInstance"),
                    jni_sig!("(Ljava/lang/String;)Ljavax/crypto/Cipher;"),
                    &[JValue::Object(&transform)],
                )?
                .l()?;
            let iv_arr = env.byte_array_from_slice(iv)?;
            let gcmspec = env.new_object(
                jni_str!("javax/crypto/spec/GCMParameterSpec"),
                jni_sig!("(I[B)V"),
                &[JValue::Int(128), JValue::Object(&iv_arr)],
            )?;
            env.call_method(
                &cipher,
                jni_str!("init"),
                jni_sig!("(ILjava/security/Key;Ljava/security/spec/AlgorithmParameterSpec;)V"),
                &[
                    JValue::Int(2),
                    JValue::Object(&key),
                    JValue::Object(&gcmspec),
                ], // DECRYPT_MODE
            )?;
            let ct_arr = env.byte_array_from_slice(ct)?;
            let plain_obj = env
                .call_method(
                    &cipher,
                    jni_str!("doFinal"),
                    jni_sig!("([B)[B"),
                    &[JValue::Object(&ct_arr)],
                )?
                .l()?;
            let plain_arr = env.cast_local::<JByteArray>(plain_obj)?;
            let plain = env.convert_byte_array(&plain_arr)?;
            match String::from_utf8(plain) {
                Ok(s) => Ok(Ok(s)),
                Err(_) => Ok(Err("解密后的主密码格式无效".to_string())),
            }
        })();
        match inner {
            Ok(inner) => inner,
            Err(e) => Err(describe_error(env, e)),
        }
    }

    /// 用 Keystore 密钥加密保存主密码到 `bio.json`。
    pub fn save_password(app: &PlatformApp, path: &Path, password: &str) -> Result<(), String> {
        let outcome: jni::errors::Result<Result<(Vec<u8>, Vec<u8>), String>> = vm(app)
            .attach_current_thread(|env| {
                clear_pending_exception(env);
                Ok(encrypt_password(env, password))
            });
        match outcome {
            Ok(Ok((iv, ct))) => write_bio_file(path, &iv, &ct),
            Ok(Err(e)) => Err(e),
            Err(e) => Err(format!("{e:?}")),
        }
    }

    /// 读取并解密 `bio.json` 中保存的主密码（应在系统指纹验证通过后调用）。
    pub fn load_password(app: &PlatformApp, path: &Path) -> Result<String, String> {
        let (iv, ct) = read_bio_file(path)?;
        let outcome: jni::errors::Result<Result<String, String>> =
            vm(app).attach_current_thread(|env| {
                clear_pending_exception(env);
                Ok(decrypt_password(env, &iv, &ct))
            });
        match outcome {
            Ok(inner) => inner,
            Err(e) => Err(format!("{e:?}")),
        }
    }

    /// 删除已保存的指纹解锁数据（不改动 Keystore 密钥，重新开启会直接复用）。
    pub fn clear(path: &Path) {
        match std::fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => eprintln!("[otpvault] remove bio file failed: {e}"),
        }
    }
}

#[cfg(not(target_os = "android"))]
mod imp {
    use super::Path;
    use crate::app::PlatformApp;

    pub enum BioResult {
        Pending,
        Succeeded,
        Error(String),
    }

    pub fn supported(_app: &PlatformApp) -> bool {
        false
    }

    pub fn available(_app: &PlatformApp) -> bool {
        false
    }

    pub fn prompt(_app: &PlatformApp, _title: &str, _subtitle: &str) -> Result<(), String> {
        Err("当前环境不支持指纹解锁（请在支持指纹的 Android 设备上使用）".to_string())
    }

    pub fn take_result(_app: &PlatformApp) -> BioResult {
        BioResult::Pending
    }

    pub fn save_password(_app: &PlatformApp, _path: &Path, _password: &str) -> Result<(), String> {
        Err("当前环境不支持指纹解锁".to_string())
    }

    pub fn load_password(_app: &PlatformApp, _path: &Path) -> Result<String, String> {
        Err("当前环境不支持指纹解锁".to_string())
    }

    pub fn clear(_path: &Path) {}
}

pub use imp::{
    BioResult, available, clear, load_password, prompt, save_password, supported, take_result,
};

/// 是否已经保存了指纹解锁数据。
pub fn is_enabled(path: &Path) -> bool {
    path.exists()
}

#[cfg(target_os = "android")]
fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(target_os = "android")]
fn hex_decode(text: &str) -> Result<Vec<u8>, String> {
    let bytes = text.trim().as_bytes();
    if bytes.len() % 2 != 0 {
        return Err("十六进制数据长度无效".to_string());
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_val(pair[0])?;
        let lo = hex_val(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

#[cfg(target_os = "android")]
fn hex_val(c: u8) -> Result<u8, String> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err("十六进制数据格式无效".to_string()),
    }
}

#[cfg(target_os = "android")]
fn write_bio_file(path: &Path, iv: &[u8], ct: &[u8]) -> Result<(), String> {
    let content = format!("otpvault-bio-v1\n{}\n{}\n", hex_encode(iv), hex_encode(ct));
    std::fs::write(path, content).map_err(|e| format!("保存指纹解锁数据失败：{e}"))
}

#[cfg(target_os = "android")]
fn read_bio_file(path: &Path) -> Result<(Vec<u8>, Vec<u8>), String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("读取指纹解锁数据失败：{e}"))?;
    let mut lines = text.lines();
    let version = lines.next().unwrap_or("").trim();
    if version != "otpvault-bio-v1" {
        return Err("指纹解锁数据格式无效".to_string());
    }
    let iv = hex_decode(lines.next().unwrap_or(""))?;
    let ct = hex_decode(lines.next().unwrap_or(""))?;
    if iv.len() != 12 || ct.len() < 16 {
        return Err("指纹解锁数据不完整".to_string());
    }
    Ok((iv, ct))
}
