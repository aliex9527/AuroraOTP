//! 纯 Rust 编写的“壳类”字节码生成器。
//!
//! Android 系统回调（`onActivityResult`、`BiometricPrompt.AuthenticationCallback`）要求
//! 继承系统类并覆写方法，无法只靠 JNI 完成。本工具不写任何 Java 源码，也不调用 javac，
//! 而是直接用 Rust 构造 class 文件（JVM 字节码，major 49），再由 d8 转成 classes.dex：
//!
//! * `com.otpvault.app.MainActivity`：继承 `android.app.NativeActivity`，只覆写
//!   `onActivityResult`，把选中的 `content://` URI 与完成标志写入静态字段，供 Rust 轮询。
//! * `com.otpvault.app.BioCallback`：继承 `BiometricPrompt$AuthenticationCallback`，
//!   只把指纹验证结果写入静态字段，供 Rust 轮询。
//!
//! 用法：`otpvault-shellgen <输出目录>`，会在输出目录下写入
//! `com/otpvault/app/MainActivity.class` 与 `com/otpvault/app/BioCallback.class`。

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

const ACC_PUBLIC: u16 = 0x0001;
const ACC_PROTECTED: u16 = 0x0004;
const ACC_STATIC: u16 = 0x0008;
const ACC_SUPER: u16 = 0x0020;
const ACC_VOLATILE: u16 = 0x0040;

const FIELD_PUBLIC_STATIC_VOLATILE: u16 = ACC_PUBLIC | ACC_STATIC | ACC_VOLATILE;

/// class 文件常量池（只实现本工具用到的条目类型）。
struct Pool {
    data: Vec<u8>,
    next: u16,
    utf8: HashMap<String, u16>,
    class: HashMap<String, u16>,
    nat: HashMap<(String, String), u16>,
    fieldref: HashMap<(String, String, String), u16>,
    methodref: HashMap<(String, String, String), u16>,
}

impl Pool {
    fn new() -> Self {
        Self {
            data: Vec::new(),
            next: 1,
            utf8: HashMap::new(),
            class: HashMap::new(),
            nat: HashMap::new(),
            fieldref: HashMap::new(),
            methodref: HashMap::new(),
        }
    }

    fn push(&mut self, tag: u8, payload: &[u8]) -> u16 {
        let idx = self.next;
        assert!(idx < u16::MAX, "constant pool overflow");
        self.next += 1;
        self.data.push(tag);
        self.data.extend_from_slice(payload);
        idx
    }

    fn utf8(&mut self, s: &str) -> u16 {
        if let Some(&idx) = self.utf8.get(s) {
            return idx;
        }
        let bytes = s.as_bytes();
        assert!(bytes.len() <= u16::MAX as usize);
        let mut payload = Vec::with_capacity(2 + bytes.len());
        payload.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
        payload.extend_from_slice(bytes);
        let idx = self.push(1, &payload);
        self.utf8.insert(s.to_string(), idx);
        idx
    }

    fn class(&mut self, name: &str) -> u16 {
        if let Some(&idx) = self.class.get(name) {
            return idx;
        }
        let name_idx = self.utf8(name);
        let idx = self.push(7, &name_idx.to_be_bytes());
        self.class.insert(name.to_string(), idx);
        idx
    }

    fn nat(&mut self, name: &str, desc: &str) -> u16 {
        let key = (name.to_string(), desc.to_string());
        if let Some(&idx) = self.nat.get(&key) {
            return idx;
        }
        let n = self.utf8(name);
        let d = self.utf8(desc);
        let mut payload = Vec::with_capacity(4);
        payload.extend_from_slice(&n.to_be_bytes());
        payload.extend_from_slice(&d.to_be_bytes());
        let idx = self.push(12, &payload);
        self.nat.insert(key, idx);
        idx
    }

    fn fieldref(&mut self, class: &str, name: &str, desc: &str) -> u16 {
        let key = (class.to_string(), name.to_string(), desc.to_string());
        if let Some(&idx) = self.fieldref.get(&key) {
            return idx;
        }
        let c = self.class(class);
        let nt = self.nat(name, desc);
        let mut payload = Vec::with_capacity(4);
        payload.extend_from_slice(&c.to_be_bytes());
        payload.extend_from_slice(&nt.to_be_bytes());
        let idx = self.push(9, &payload);
        self.fieldref.insert(key, idx);
        idx
    }

    fn methodref(&mut self, class: &str, name: &str, desc: &str) -> u16 {
        let key = (class.to_string(), name.to_string(), desc.to_string());
        if let Some(&idx) = self.methodref.get(&key) {
            return idx;
        }
        let c = self.class(class);
        let nt = self.nat(name, desc);
        let mut payload = Vec::with_capacity(4);
        payload.extend_from_slice(&c.to_be_bytes());
        payload.extend_from_slice(&nt.to_be_bytes());
        let idx = self.push(10, &payload);
        self.methodref.insert(key, idx);
        idx
    }
}

struct FieldSpec {
    name: &'static str,
    desc: &'static str,
    access: u16,
}

struct MethodSpec {
    name: &'static str,
    desc: &'static str,
    access: u16,
    max_stack: u16,
    max_locals: u16,
    code: Vec<u8>,
}

fn be16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn be32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

/// 生成 16 位分支偏移（相对 opcode 起始地址）。
fn branch16(out: &mut Vec<u8>, opcode_at: usize, target: usize) {
    let off = target as isize - opcode_at as isize;
    assert!(off >= i16::MIN as isize && off <= i16::MAX as isize);
    out.extend_from_slice(&(off as i16).to_be_bytes());
}

fn write_class(
    pool: &mut Pool,
    access: u16,
    this_name: &str,
    super_name: &str,
    interfaces: &[&str],
    fields: &[FieldSpec],
    methods: &[MethodSpec],
) -> Vec<u8> {
    let this_idx = pool.class(this_name);
    let super_idx = pool.class(super_name);
    let interface_idxs: Vec<u16> = interfaces.iter().map(|name| pool.class(name)).collect();
    let code_name = pool.utf8("Code");

    let field_entries: Vec<(u16, u16, u16)> = fields
        .iter()
        .map(|f| (f.access, pool.utf8(f.name), pool.utf8(f.desc)))
        .collect();
    let method_entries: Vec<(u16, u16, u16)> = methods
        .iter()
        .map(|m| (m.access, pool.utf8(m.name), pool.utf8(m.desc)))
        .collect();

    let mut out = Vec::new();
    be32(&mut out, 0xCAFE_BABE);
    be16(&mut out, 0); // minor
    be16(&mut out, 49); // major：Java 5，不需要 StackMapTable
    be16(&mut out, pool.next); // constant_pool_count
    out.extend_from_slice(&pool.data);

    be16(&mut out, access);
    be16(&mut out, this_idx);
    be16(&mut out, super_idx);
    be16(&mut out, interface_idxs.len() as u16);
    for idx in interface_idxs {
        be16(&mut out, idx);
    }

    be16(&mut out, fields.len() as u16);
    for (f, (acc, name, desc)) in fields.iter().zip(field_entries) {
        let _ = f;
        be16(&mut out, acc);
        be16(&mut out, name);
        be16(&mut out, desc);
        be16(&mut out, 0); // 无字段属性
    }

    be16(&mut out, methods.len() as u16);
    for (m, (acc, name, desc)) in methods.iter().zip(method_entries) {
        be16(&mut out, acc);
        be16(&mut out, name);
        be16(&mut out, desc);
        be16(&mut out, 1); // 一个 Code 属性
        be16(&mut out, code_name);
        let code_len = m.code.len() as u32;
        let attr_len = 2 + 2 + 4 + code_len + 2 + 2;
        be32(&mut out, attr_len);
        be16(&mut out, m.max_stack);
        be16(&mut out, m.max_locals);
        be32(&mut out, code_len);
        out.extend_from_slice(&m.code);
        be16(&mut out, 0); // exception_table_length
        be16(&mut out, 0); // attributes_count
    }

    be16(&mut out, 0); // class attributes_count
    out
}

/// `MainActivity extends NativeActivity`：
///
/// ```java
/// public class MainActivity extends NativeActivity {
///     public static volatile String pickedUri;
///     public static volatile int pickedDone;
///     protected void onActivityResult(int requestCode, int resultCode, Intent data) {
///         if (requestCode == 1002) {
///             if (resultCode == -1 && data != null) {
///                 Uri uri = data.getData();
///                 if (uri != null) pickedUri = uri.toString();
///             }
///             pickedDone = 1;
///         }
///     }
/// }
/// ```
fn main_activity_class() -> Vec<u8> {
    let mut pool = Pool::new();
    let super_init = pool.methodref("android/app/NativeActivity", "<init>", "()V");
    let get_data = pool.methodref("android/content/Intent", "getData", "()Landroid/net/Uri;");
    let uri_to_string = pool.methodref("android/net/Uri", "toString", "()Ljava/lang/String;");
    let picked_uri = pool.fieldref(
        "com/otpvault/app/MainActivity",
        "pickedUri",
        "Ljava/lang/String;",
    );
    let picked_done = pool.fieldref("com/otpvault/app/MainActivity", "pickedDone", "I");

    // 构造器：super()
    let mut ctor = vec![0x2a, 0xb7]; // aload_0; invokespecial
    be16(&mut ctor, super_init);
    ctor.push(0xb1); // return

    // onActivityResult
    let mut code = Vec::new();
    code.extend_from_slice(&[0x11, 0x03, 0xEA]); // 0: sipush 1002
    code.push(0x1b); // 3: iload_1 (requestCode)
    code.push(0xa0); // 4: if_icmpne end
    branch16(&mut code, 4, 39);
    code.push(0x1c); // 7: iload_2 (resultCode)
    code.push(0x02); // 8: iconst_m1 (RESULT_OK)
    code.push(0xa0); // 9: if_icmpne done
    branch16(&mut code, 9, 35);
    code.push(0x2d); // 12: aload_3 (data)
    code.push(0xc6); // 13: ifnull done
    branch16(&mut code, 13, 35);
    code.push(0x2d); // 16: aload_3
    code.push(0xb6); // 17: invokevirtual data.getData()
    be16(&mut code, get_data);
    code.extend_from_slice(&[0x3a, 0x04]); // 20: astore 4
    code.extend_from_slice(&[0x19, 0x04]); // 22: aload 4
    code.push(0xc6); // 24: ifnull done
    branch16(&mut code, 24, 35);
    code.extend_from_slice(&[0x19, 0x04]); // 27: aload 4
    code.push(0xb6); // 29: invokevirtual uri.toString()
    be16(&mut code, uri_to_string);
    code.push(0xb3); // 32: putstatic pickedUri
    be16(&mut code, picked_uri);
    code.push(0x04); // 35: iconst_1
    code.push(0xb3); // 36: putstatic pickedDone
    be16(&mut code, picked_done);
    code.push(0xb1); // 39: return
    assert_eq!(code.len(), 40);

    let fields = [
        FieldSpec {
            name: "pickedUri",
            desc: "Ljava/lang/String;",
            access: FIELD_PUBLIC_STATIC_VOLATILE,
        },
        FieldSpec {
            name: "pickedDone",
            desc: "I",
            access: FIELD_PUBLIC_STATIC_VOLATILE,
        },
    ];
    let methods = [
        MethodSpec {
            name: "<init>",
            desc: "()V",
            access: ACC_PUBLIC,
            max_stack: 1,
            max_locals: 1,
            code: ctor,
        },
        MethodSpec {
            name: "onActivityResult",
            desc: "(IILandroid/content/Intent;)V",
            access: ACC_PROTECTED,
            max_stack: 2,
            max_locals: 5,
            code,
        },
    ];
    write_class(
        &mut pool,
        ACC_PUBLIC | ACC_SUPER,
        "com/otpvault/app/MainActivity",
        "android/app/NativeActivity",
        &[],
        &fields,
        &methods,
    )
}

/// `BioCallback extends BiometricPrompt.AuthenticationCallback`：
///
/// ```java
/// public class BioCallback extends BiometricPrompt.AuthenticationCallback {
///     public static volatile int state;   // 0 等待 / 1 成功 / 2 错误 / 3 未匹配（继续等待）
///     public static volatile int code;    // onAuthenticationError 的错误码
///     public static volatile String message;
///     public void onAuthenticationSucceeded(AuthenticationResult r) { state = 1; }
///     public void onAuthenticationError(int c, CharSequence m) {
///         state = 2; code = c; message = String.valueOf(m);
///     }
///     public void onAuthenticationFailed() { state = 3; }
/// }
/// ```
fn bio_callback_class() -> Vec<u8> {
    let mut pool = Pool::new();
    let super_init = pool.methodref(
        "android/hardware/biometrics/BiometricPrompt$AuthenticationCallback",
        "<init>",
        "()V",
    );
    let state_field = pool.fieldref("com/otpvault/app/BioCallback", "state", "I");
    let code_field = pool.fieldref("com/otpvault/app/BioCallback", "code", "I");
    let msg_field = pool.fieldref(
        "com/otpvault/app/BioCallback",
        "message",
        "Ljava/lang/String;",
    );
    let value_of = pool.methodref(
        "java/lang/String",
        "valueOf",
        "(Ljava/lang/Object;)Ljava/lang/String;",
    );

    let mut ctor = vec![0x2a, 0xb7];
    be16(&mut ctor, super_init);
    ctor.push(0xb1);

    // state = 1
    let mut succeeded = vec![0x04, 0xb3];
    be16(&mut succeeded, state_field);
    succeeded.push(0xb1);

    // state = 2; code = errCode; message = String.valueOf(errString)
    let mut error = vec![0x05, 0xb3];
    be16(&mut error, state_field);
    error.push(0x1b); // iload_1
    error.push(0xb3);
    be16(&mut error, code_field);
    error.push(0x2c); // aload_2
    error.push(0xb8); // invokestatic String.valueOf(Object)
    be16(&mut error, value_of);
    error.push(0xb3);
    be16(&mut error, msg_field);
    error.push(0xb1);

    // state = 3
    let mut failed = vec![0x06, 0xb3];
    be16(&mut failed, state_field);
    failed.push(0xb1);

    let fields = [
        FieldSpec {
            name: "state",
            desc: "I",
            access: FIELD_PUBLIC_STATIC_VOLATILE,
        },
        FieldSpec {
            name: "code",
            desc: "I",
            access: FIELD_PUBLIC_STATIC_VOLATILE,
        },
        FieldSpec {
            name: "message",
            desc: "Ljava/lang/String;",
            access: FIELD_PUBLIC_STATIC_VOLATILE,
        },
    ];
    let methods = [
        MethodSpec {
            name: "<init>",
            desc: "()V",
            access: ACC_PUBLIC,
            max_stack: 1,
            max_locals: 1,
            code: ctor,
        },
        MethodSpec {
            name: "onAuthenticationSucceeded",
            desc: "(Landroid/hardware/biometrics/BiometricPrompt$AuthenticationResult;)V",
            access: ACC_PUBLIC,
            max_stack: 1,
            max_locals: 2,
            code: succeeded,
        },
        MethodSpec {
            name: "onAuthenticationError",
            desc: "(ILjava/lang/CharSequence;)V",
            access: ACC_PUBLIC,
            max_stack: 1,
            max_locals: 3,
            code: error,
        },
        MethodSpec {
            name: "onAuthenticationFailed",
            desc: "()V",
            access: ACC_PUBLIC,
            max_stack: 1,
            max_locals: 1,
            code: failed,
        },
    ];
    write_class(
        &mut pool,
        ACC_PUBLIC | ACC_SUPER,
        "com/otpvault/app/BioCallback",
        "android/hardware/biometrics/BiometricPrompt$AuthenticationCallback",
        &[],
        &fields,
        &methods,
    )
}

/// 通用的对话框取消监听器：
///
/// ```java
/// public class ClickListener implements DialogInterface.OnClickListener {
///     public ClickListener() {}
///     public void onClick(DialogInterface dialog, int which) {}
/// }
/// ```
/// 仅用于满足 `BiometricPrompt.Builder.setNegativeButton` 对监听器的要求。
fn click_listener_class() -> Vec<u8> {
    let mut pool = Pool::new();
    let super_init = pool.methodref("java/lang/Object", "<init>", "()V");

    let mut ctor = vec![0x2a, 0xb7];
    be16(&mut ctor, super_init);
    ctor.push(0xb1);

    let fields: [FieldSpec; 0] = [];
    let methods = [
        MethodSpec {
            name: "<init>",
            desc: "()V",
            access: ACC_PUBLIC,
            max_stack: 1,
            max_locals: 1,
            code: ctor,
        },
        MethodSpec {
            name: "onClick",
            desc: "(Landroid/content/DialogInterface;I)V",
            access: ACC_PUBLIC,
            max_stack: 0,
            max_locals: 3,
            code: vec![0xb1],
        },
    ];
    write_class(
        &mut pool,
        ACC_PUBLIC | ACC_SUPER,
        "com/otpvault/app/ClickListener",
        "java/lang/Object",
        &["android/content/DialogInterface$OnClickListener"],
        &fields,
        &methods,
    )
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let out_dir = args
        .get(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("target/shell-classes"));
    let pkg_dir = out_dir.join("com").join("otpvault").join("app");
    if let Err(e) = fs::create_dir_all(&pkg_dir) {
        eprintln!("无法创建输出目录 {}: {e}", pkg_dir.display());
        std::process::exit(1);
    }
    let files: [(&str, Vec<u8>); 3] = [
        ("MainActivity.class", main_activity_class()),
        ("BioCallback.class", bio_callback_class()),
        ("ClickListener.class", click_listener_class()),
    ];
    for (name, bytes) in files {
        let path = pkg_dir.join(name);
        if let Err(e) = fs::write(&path, &bytes) {
            eprintln!("写入 {} 失败: {e}", path.display());
            std::process::exit(1);
        }
        println!("shellgen: {} ({} bytes)", path.display(), bytes.len());
    }
}
