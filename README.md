# 极光令牌 · AuroraOTP

纯 Rust 编写的 OTP（TOTP / HOTP）令牌保险库。核心逻辑、Android 应用界面、壳类字节码与构建产物全部由 Rust 实现 —— 仓库内**没有任何 Java / Kotlin 源码**，`classes.dex` 由 Rust 工具 `tools/shellgen` 直接写出 JVM `.class` 字节码后经 d8 转换得到，无 Android Studio 工程、无第三方扫码/解析库。

## 功能

- **TOTP**（RFC 6238）与 **HOTP**（RFC 4226），支持 SHA1 / SHA256 / SHA512，6–8 位验证码，自定义周期（TOTP）与计数器（HOTP）
- **扫码添加**：摄像头扫描二维码自动添加令牌（Camera2 NDK 取帧 + 纯 Rust `rqrr` 解码，内置预览与运行时权限申请）；识别 `otpauth://` 单条二维码与 Google Authenticator 的 `otpauth-migration://` 批量迁移码
- **输入激活码 / 导入备份**：粘贴 `otpauth://` 激活码链接、Google 迁移链接，或通过系统文件选择器（SAF）选择备份文件；支持以下主流认证器的明文与加密备份：

  | 来源 | 格式 | 加密备份 |
  | --- | --- | --- |
  | Google Authenticator | `otpauth-migration://offline?data=...` 迁移链接/二维码（内置 protobuf 解析） | — |
  | Aegis | `aegis-*.json`（明文 `db`） | scrypt + AES-256-GCM（Password 槽） |
  | 2FAS | `.2fas`（明文 `services`） | PBKDF2-HMAC-SHA256(10000) + AES-256-GCM（`servicesEncrypted`） |
  | andOTP | `.json` 明文数组 | `.json.aes` 二进制：PBKDF2-HMAC-SHA1 + AES-256-GCM |
  | Ente Auth | 「明文 (Plain text)」导出的 `otpauth://` 文本 | 加密导出暂不支持（提示改用明文导出） |
  | FreeOTP+ | `{tokens:[...]}` JSON | — |
  | Bitwarden | 未加密 JSON 导出（`login.totp` 为 `otpauth://` 或裸密钥） | 需先导出未加密 JSON |
  | 通用兜底 | 任意文本/JSON 中的 `otpauth://`、`otpauth-migration://` 链接 | — |

  导入时自动查重（「发行方 + 名称」大小写不敏感）、跳过不支持的 Steam / Yandex / mOTP / MD5 条目并提示，一次导入结束显示「新增 N 个 / 跳过重复 N 个 / 失败 N 个」。

- **验证码只读展示**：TOTP 带圆形倒计时环（绿/黄/红）；HOTP 点「生成验证码」自动递增计数器并持久化。验证码仅用于查看，不提供复制交互。
- **底部弹出面板**：添加令牌、修改主密码、导出备份链接、立即锁定、指纹解锁等功能均在底部面板中完成（滑入动画 + 半透明遮罩，可点遮罩 /「取消」关闭）。
- **指纹解锁**：调用系统 `BiometricPrompt` 验证指纹；开启后用 Android Keystore 的 AES-256-GCM 密钥加密保存主密码到私有目录 `bio.json`，锁定页在设备有已录入指纹时显示「指纹解锁」按钮，验证通过后解密解锁。
- **修改主密码**：校验当前主密码、新密码至少 8 位且两次一致，保存时用新密码重新加密并原子写盘。
- **导出备份链接**：面板内滚动展示全部 `otpauth://` 明文链接，「复制全部链接」一键写入剪贴板。
- **保险库加密**：Argon2id（64 MiB / t=3 / p=1）+ AES-256-GCM，随机盐、随机 nonce、AAD 绑定，原子写入（临时文件 + rename）。
- **中文界面**：深色「午夜极光」主题，内嵌裁剪后的 Noto Sans SC 子集字体（约 1.8 MB，OFL 许可）。

## 界面设计

深色「午夜极光」主题 —— 纵向渐变背景与青色/靛紫光晕、圆角玻璃感卡片、圆形倒计时环、自绘按钮（柔光/按压反馈）、胶囊选项与徽标、带图标的空状态与「选择备份文件」卡片、彩色提示条与浮层 toast；全部由 egui painter 自绘，不引入图片素材。

应用图标为「极光环 + 盾牌钥匙孔」：深蓝极光渐变圆角底、左上象限留开口的极光倒计时环、中央冷白盾牌与钥匙孔。应用内锁屏页 / 首次设置页 / 列表页顶部的品牌标识与 APK 图标使用同一份内嵌母版，外观完全一致。

## 技术要点

- **纯 Rust Android 壳层**：`tools/shellgen`（无依赖 Rust crate）直接写出三个 JVM class 文件，由 d8 编译成 `classes.dex` 注入 APK：
  - `MainActivity extends android.app.NativeActivity`：接收 SAF 返回的 `content://` URI 并写入静态字段供 Rust 轮询
  - `BioCallback extends BiometricPrompt$AuthenticationCallback`：把指纹验证结果写入静态字段
  - `ClickListener implements DialogInterface$OnClickListener`：满足 `BiometricPrompt$Builder.setNegativeButton` 的参数类型要求
  - 其余（系统文件选择器 Intent、`openInputStream` 读取、`BiometricPrompt` 构造与 `authenticate`、`CancellationSignal`、Keystore 加解密）都在 `android/src/filepick.rs` / `android/src/biometric.rs` 中通过 JNI 由 Rust 完成。
- **自适应图标**：`android/res-adaptive/` 提供 108dp 自适应图层（前景 / 背景 / 单色分层，各 5 档密度）与 `mipmap-anydpi-v26/ic_launcher.xml`，兼容 Android 8+ 桌面与安装器。
- **权限最小化**：APK 仅声明 `CAMERA`、`USE_BIOMETRIC`、`USE_FINGERPRINT`，无网络、无存储权限。

## 目录结构

```
otpvault/
├── Cargo.toml            # workspace
├── core/                 # otpvault-core：Base32 / HOTP / TOTP / otpauth URI / 加密保险库 / 第三方导入解析（无 UI 依赖）
│   ├── src/              # lib.rs / otp.rs / vault.rs / import.rs
│   └── tests/fixtures/   # 导入单测夹具（明文/加密备份）
├── android/              # otpvault-android：Android GUI（eframe/egui + android-activity NativeActivity）
│   ├── assets/           # 中文字体（完整版 + 子集）
│   ├── res/              # mipmap 应用图标（传统 PNG）
│   ├── res-adaptive/     # 自适应图标资源（mipmap-anydpi-v26 XML + 分层 PNG）
│   └── src/              # lib.rs / app.rs / theme.rs / brand_icon_256.rgba / fonts.rs / clipboard.rs / filepick.rs / biometric.rs / scanner.rs
└── tools/
    └── shellgen/         # otpvault-shellgen：纯 Rust 生成 JVM class 文件（无 Java 源码）
```

## 安装（Android）

- 系统要求：Android 8.0+（minSdk 26，targetSdk 35）；系统指纹解锁需要 Android 9+ 且设备已录入指纹
- 应用名「极光令牌」（英文品牌 AuroraOTP），包名 `com.otpvault.app`

## 从源码构建

前置：Rust（stable，edition 2024）、Android SDK（platform 35、build-tools 35.0.0）、Android NDK 27、JDK 17、`cargo-apk`、`rustup target add aarch64-linux-android x86_64-linux-android`。

构建流程：`cargo apk build` 产出原生库与基础资源；再由 `otpvault-shellgen` 写出 `.class` → `d8` 转换为 `classes.dex` 注入 APK → 合并自适应图标资源 → `zipalign` 对齐 → `apksigner` 签名。`android/Cargo.toml` 的 `[package.metadata.android.application]` 需设置 `has_code = true`，否则系统不会加载 `classes.dex`。

```bash
cargo test -p otpvault-core            # 单元测试（RFC 4226/6238 向量、Base32、URI 解析、保险库加解密、第三方导入解析/解密）
cargo test -p otpvault-android --lib   # 扫码解码与旋转的跨平台单测
cargo run -p otpvault-shellgen -- <目录>  # 单独生成壳类 .class 文件
```

## 使用流程

1. 首次启动 → 设置主密码（至少 8 位）→ 创建加密保险库（保存在应用私有目录 `vault.json`）
2. 之后每次启动或点击「设置 → 立即锁定」→ 在锁定页输入主密码解锁；若已开启指纹解锁且设备有可用指纹，点「指纹解锁」通过系统指纹验证解锁
3. 列表页顶部：左侧产品名与令牌数，右侧齿轮（设置）与加号（添加）按钮：
   - 点加号 → 底部滑出面板 → 选择「扫描二维码」或「输入激活码」
     - **扫描二维码**：进入扫码页自动开始，识别到 `otpauth://` 或 Google 迁移码即解析、查重、保存
     - **输入激活码**：粘贴激活码/迁移链接/备份内容后导入，或点「选择备份文件」通过 SAF 选择备份文件；加密备份会切换为独立的解密卡片
   - 点齿轮 → 设置页四个条目（修改主密码 / 导出备份链接 / 立即锁定 / 指纹解锁），均以底部弹出面板完成
4. 列表页：TOTP 卡片显示分组验证码与倒计时环；HOTP 卡片点「生成验证码」后计数器 +1 并写盘
5. 「删除」需在 3 秒内再点一次「确认删除」

## 安全设计

| 项目 | 实现 |
| --- | --- |
| 密钥派生 | Argon2id，m=65536 KiB（64 MiB），t=3，p=1，随机 16 字节盐 |
| 加密 | AES-256-GCM，随机 12 字节 nonce，AAD=`otpvault:v1` |
| 防篡改 | 打开保险库时校验 KDF 参数上下限，解密失败统一报错 |
| 落盘 | 写临时文件后 `rename` 原子替换；Unix 下权限 0600 |
| 内存 | 主密码、派生密钥用 `Zeroizing` 包装，离开作用域自动清零 |
| 指纹解锁 | 通过系统 `BiometricPrompt` 验证（应用层门控）；验证通过后生成 Android Keystore 不可导出的 AES-256-GCM 密钥（别名 `otpvault-bio`），用随机 IV 加密主密码写入私有目录 `bio.json` |
| 权限 | `CAMERA`（运行时申请，可拒绝）、`USE_BIOMETRIC`、`USE_FINGERPRINT`；无 INTERNET / 存储权限 |
| 文件导入 | 通过系统 SAF 读取用户选中的单个文件，无需存储权限；文件上限 4 MB，只在内存中解析，不落盘、不上传 |

## 已知限制与说明

- 导出面板与剪贴板都是明文令牌（与主流认证器一致），请自行注意截屏/剪贴板泄露风险
- **指纹解锁的安全边界**：Keystore 密钥未绑定「每次使用需生物认证」；指纹验证是应用层门控，防的是拿手机直接点开 App 的人，不能防御已取得 root/代码执行权限的攻击者。`bio.json` 仅保存在应用私有目录。Android 9 以下不支持指纹解锁（仍可用主密码）。
- 第三方导入限制：Ente Auth 加密导出不支持（请用明文导出），Bitwarden 需未加密 JSON，Aegis 仅支持 Password 槽，Steam/Yandex/mOTP/MD5 条目跳过；去重只按「发行方 + 名称」；单文件上限 4 MB。
- 扫码的权限流程、相机开关/释放、识别后的保存链路已在模拟器验证；真机摄像头对真实二维码的完整扫码尚未实测；未做手电筒/相册识别/连续连扫。
- 界面固定深色主题，无浅色模式/动态字体缩放；按 360dp 宽度设计。
- 未实现：加密备份文件导出、图标/文件夹分组、HOTP 计数器同步（Google 验证器风格）、armv7（32 位）ABI。

## 开源许可

本项目以 **GNU General Public License v3.0（GPL-3.0-only）** 许可开源，完整条款见仓库根目录的 [`LICENSE`](LICENSE)。

你可以在 GPL-3.0 条款下自由使用、研究、修改与再分发本软件；再分发修改版或衍生作品时须同样以 GPL-3.0 开放源代码并保留版权与许可声明，且不提供任何担保。
