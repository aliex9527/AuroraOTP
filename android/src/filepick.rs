//! 系统文件选择器（Storage Access Framework）与内容读取（纯 Rust + JNI）。
//!
//! 选择器需要 Android 的 `Activity.startActivityForResult` + `onActivityResult` 回调；
//! 对应的极简壳类 `com.otpvault.app.MainActivity` 由 `tools/shellgen` 用 Rust 直接生成
//! 字节码（仓库中没有任何 Java 源码）。本模块负责在 Java 主线程拉起选择器、
//! 轮询壳类静态字段中记录的结果，并通过 `ContentResolver` 读取所选文件。

#[cfg(target_os = "android")]
mod imp {
    use crate::app::PlatformApp;
    use jni::objects::{JObject, JString, JValue};
    use jni::{JavaVM, jni_sig, jni_str};

    const REQUEST_PICK_FILE: i32 = 1002;

    /// 文件选择器轮询结果。
    pub enum PickResult {
        /// 用户还在选择中（尚未返回）
        Pending,
        /// 用户取消
        Cancelled,
        /// 选中文件的 `content://` URI
        Uri(String),
        /// 启动选择器失败等错误
        Error(String),
    }

    fn vm(app: &PlatformApp) -> JavaVM {
        unsafe { JavaVM::from_raw(app.vm_as_ptr().cast()) }
    }

    fn reset_fields(env: &mut jni::Env) -> jni::errors::Result<()> {
        if env.exception_check() {
            let _ = env.exception_clear();
        }
        env.set_static_field(
            jni_str!("com/otpvault/app/MainActivity"),
            jni_str!("pickedUri"),
            jni_sig!("Ljava/lang/String;"),
            JValue::Object(&JObject::null()),
        )?;
        env.set_static_field(
            jni_str!("com/otpvault/app/MainActivity"),
            jni_str!("pickedDone"),
            jni_sig!("I"),
            JValue::Int(0),
        )?;
        Ok(())
    }

    fn store_error(env: &mut jni::Env, msg: &str) {
        let _ = (|| -> jni::errors::Result<()> {
            if env.exception_check() {
                let _ = env.exception_clear();
            }
            let text = env.new_string(format!("PICKER_ERROR:{msg}"))?;
            env.set_static_field(
                jni_str!("com/otpvault/app/MainActivity"),
                jni_str!("pickedUri"),
                jni_sig!("Ljava/lang/String;"),
                JValue::Object(&text),
            )?;
            env.set_static_field(
                jni_str!("com/otpvault/app/MainActivity"),
                jni_str!("pickedDone"),
                jni_sig!("I"),
                JValue::Int(1),
            )?;
            Ok(())
        })();
    }

    fn launch_inner(env: &mut jni::Env, app: &PlatformApp) -> jni::errors::Result<()> {
        let activity =
            unsafe { JObject::from_raw(env, app.activity_as_ptr() as jni::sys::jobject) };
        let action = env.new_string("android.intent.action.OPEN_DOCUMENT")?;
        let intent = env.new_object(
            jni_str!("android/content/Intent"),
            jni_sig!("(Ljava/lang/String;)V"),
            &[JValue::Object(&action)],
        )?;
        let category = env.new_string("android.intent.category.OPENABLE")?;
        env.call_method(
            &intent,
            jni_str!("addCategory"),
            jni_sig!("(Ljava/lang/String;)Landroid/content/Intent;"),
            &[JValue::Object(&category)],
        )?;
        let mime = env.new_string("*/*")?;
        env.call_method(
            &intent,
            jni_str!("setType"),
            jni_sig!("(Ljava/lang/String;)Landroid/content/Intent;"),
            &[JValue::Object(&mime)],
        )?;
        // FLAG_GRANT_READ_URI_PERMISSION = 1
        env.call_method(
            &intent,
            jni_str!("addFlags"),
            jni_sig!("(I)Landroid/content/Intent;"),
            &[JValue::Int(1)],
        )?;
        env.call_method(
            &activity,
            jni_str!("startActivityForResult"),
            jni_sig!("(Landroid/content/Intent;I)V"),
            &[JValue::Object(&intent), JValue::Int(REQUEST_PICK_FILE)],
        )?;
        Ok(())
    }

    /// 弹出系统文件选择器（异步，结果通过 [`take_result`] 轮询）。
    pub fn pick(app: &PlatformApp) -> Result<(), String> {
        // 先在当前线程清空上次结果，避免轮询读到旧的完成状态
        let reset: jni::errors::Result<()> = vm(app).attach_current_thread(|env| reset_fields(env));
        if let Err(e) = reset {
            let msg = format!("{e:?}");
            eprintln!("[otpvault] reset picker fields error: {msg}");
            return Err(format!("无法打开文件选择器：{msg}"));
        }

        let host = app.clone();
        let app = app.clone();
        host.run_on_java_main_thread(Box::new(move || {
            let outcome: jni::errors::Result<()> =
                vm(&app).attach_current_thread(|env| match launch_inner(env, &app) {
                    Ok(()) => Ok(()),
                    Err(e) => {
                        let msg = format!("{e:?}");
                        eprintln!("[otpvault] launch picker error: {msg}");
                        store_error(env, &msg);
                        Ok(())
                    }
                });
            if let Err(e) = outcome {
                eprintln!("[otpvault] launch picker attach error: {e:?}");
            }
        }));
        Ok(())
    }

    /// 查询文件选择器结果（非阻塞）。
    pub fn take_result(app: &PlatformApp) -> PickResult {
        let outcome: jni::errors::Result<PickResult> = vm(app).attach_current_thread(|env| {
            let done = env
                .get_static_field(
                    jni_str!("com/otpvault/app/MainActivity"),
                    jni_str!("pickedDone"),
                    jni_sig!("I"),
                )?
                .i()?;
            if done == 0 {
                return Ok(PickResult::Pending);
            }
            let value = env.get_static_field(
                jni_str!("com/otpvault/app/MainActivity"),
                jni_str!("pickedUri"),
                jni_sig!("Ljava/lang/String;"),
            )?;
            if value.is_null() {
                return Ok(PickResult::Cancelled);
            }
            let obj = value.l()?;
            if obj.is_null() {
                return Ok(PickResult::Cancelled);
            }
            let text: JString = env.cast_local::<JString>(obj)?;
            let text = text.try_to_string(env)?;
            if text.is_empty() {
                Ok(PickResult::Cancelled)
            } else if let Some(err) = text.strip_prefix("PICKER_ERROR:") {
                Ok(PickResult::Error(err.to_string()))
            } else {
                Ok(PickResult::Uri(text))
            }
        });
        outcome.unwrap_or_else(|e| {
            let msg = format!("{e:?}");
            eprintln!("[otpvault] takePickerResult error: {msg}");
            PickResult::Error(msg)
        })
    }

    /// 通过 `ContentResolver.openInputStream` 读取 `content://` URI 的全部字节（最多 `max_bytes`）。
    pub fn read_uri(app: &PlatformApp, uri: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
        let vm = vm(app);
        let activity_ptr = app.activity_as_ptr() as jni::sys::jobject;
        let outcome: jni::errors::Result<Result<Vec<u8>, String>> =
            vm.attach_current_thread(|env| {
                let activity = unsafe { JObject::from_raw(env, activity_ptr) };
                let uri_text = env.new_string(uri)?;
                let uri_obj = env
                    .call_static_method(
                        jni_str!("android/net/Uri"),
                        jni_str!("parse"),
                        jni_sig!("(Ljava/lang/String;)Landroid/net/Uri;"),
                        &[JValue::Object(&uri_text)],
                    )?
                    .l()?;
                if uri_obj.is_null() {
                    return Ok(Err("文件地址无效".to_string()));
                }
                let resolver = env
                    .call_method(
                        &activity,
                        jni_str!("getContentResolver"),
                        jni_sig!("()Landroid/content/ContentResolver;"),
                        &[],
                    )?
                    .l()?;
                if resolver.is_null() {
                    return Ok(Err("无法访问系统文件服务".to_string()));
                }
                let stream = env
                    .call_method(
                        &resolver,
                        jni_str!("openInputStream"),
                        jni_sig!("(Landroid/net/Uri;)Ljava/io/InputStream;"),
                        &[JValue::Object(&uri_obj)],
                    )?
                    .l()?;
                if stream.is_null() {
                    return Ok(Err("无法打开所选文件（可能已被移动或删除）".to_string()));
                }
                let buf = env.new_byte_array(16 * 1024)?;
                let mut chunk = vec![0i8; 16 * 1024];
                let mut out: Vec<u8> = Vec::new();
                let read_result: Result<(), String> = loop {
                    let n = match env.call_method(
                        &stream,
                        jni_str!("read"),
                        jni_sig!("([B)I"),
                        &[JValue::Object(&buf)],
                    ) {
                        Ok(v) => match v.i() {
                            Ok(n) => n,
                            Err(e) => break Err(format!("{e:?}")),
                        },
                        Err(e) => break Err(format!("{e:?}")),
                    };
                    if n < 0 {
                        break Ok(());
                    }
                    if n == 0 {
                        continue;
                    }
                    let n = n as usize;
                    if let Err(e) = buf.get_region(env, 0, &mut chunk[..n]) {
                        break Err(format!("{e:?}"));
                    }
                    out.extend(chunk[..n].iter().map(|&b| b as u8));
                    if out.len() > max_bytes {
                        break Err("文件过大（超过 4 MB），无法导入".to_string());
                    }
                };
                let _ = env.call_method(&stream, jni_str!("close"), jni_sig!("()V"), &[]);
                Ok(match read_result {
                    Ok(()) => Ok(out),
                    Err(e) => Err(format!("读取文件失败：{e}")),
                })
            });
        match outcome {
            Ok(inner) => inner,
            Err(e) => {
                let msg = format!("{e:?}");
                eprintln!("[otpvault] read_uri error: {msg}");
                Err(format!("读取文件失败：{msg}"))
            }
        }
    }
}

#[cfg(not(target_os = "android"))]
mod imp {
    use crate::app::PlatformApp;

    pub enum PickResult {
        Pending,
        Cancelled,
        Uri(String),
        Error(String),
    }

    pub fn pick(_app: &PlatformApp) -> Result<(), String> {
        Err("当前环境不支持选择文件（请在 Android 设备上使用，或直接粘贴备份内容）".to_string())
    }

    pub fn take_result(_app: &PlatformApp) -> PickResult {
        PickResult::Pending
    }

    pub fn read_uri(_app: &PlatformApp, _uri: &str, _max_bytes: usize) -> Result<Vec<u8>, String> {
        Err("当前环境不支持读取文件".to_string())
    }
}

pub use imp::{PickResult, pick, read_uri, take_result};
