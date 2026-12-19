//! Android 剪贴板：通过 JNI 调用系统 ClipboardManager（纯 Rust 实现，无需 Java 代码）。

#[cfg(target_os = "android")]
pub fn copy(app: &android_activity::AndroidApp, text: &str) -> Result<(), String> {
    use jni::objects::JObject;
    use jni::{JValue, JavaVM, jni_sig, jni_str};

    let vm = unsafe { JavaVM::from_raw(app.vm_as_ptr().cast()) };
    let outcome: jni::errors::Result<()> = vm.attach_current_thread(|env| {
        // Activity 是全局引用，可直接转为本地引用使用
        let activity =
            unsafe { JObject::from_raw(env, app.activity_as_ptr() as jni::sys::jobject) };

        let service_name = env.new_string("clipboard")?;
        let clipboard = env
            .call_method(
                &activity,
                jni_str!("getSystemService"),
                jni_sig!("(Ljava/lang/String;)Ljava/lang/Object;"),
                &[JValue::Object(&service_name)],
            )?
            .l()?;

        let label = env.new_string("otpvault")?;
        let content = env.new_string(text)?;
        // 用静态工厂 ClipData.newPlainText(label, text) 构造剪贴内容
        let clip = env
            .call_static_method(
                jni_str!("android/content/ClipData"),
                jni_str!("newPlainText"),
                jni_sig!(
                    "(Ljava/lang/CharSequence;Ljava/lang/CharSequence;)Landroid/content/ClipData;"
                ),
                &[JValue::Object(&label), JValue::Object(&content)],
            )?
            .l()?;
        env.call_method(
            &clipboard,
            jni_str!("setPrimaryClip"),
            jni_sig!("(Landroid/content/ClipData;)V"),
            &[JValue::Object(&clip)],
        )?;
        Ok(())
    });
    match outcome {
        Ok(()) => Ok(()),
        Err(e) => {
            let msg = format!("{e:?}");
            eprintln!("[otpvault] clipboard error: {msg}");
            Err(msg)
        }
    }
}
