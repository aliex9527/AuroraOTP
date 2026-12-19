//! 二维码扫描：Android Camera2 NDK 采集预览帧（YUV_420_888 的 Y 平面）+ 纯 Rust `rqrr` 解码。
//!
//! 不依赖任何 Java/Kotlin 代码，也不依赖第三方扫码 App：
//! - 摄像头通过 NDK `libcamera2ndk` 打开，图像通过 `AImageReader` 获取；
//! - 每一帧只取灰度（Y）平面交给 `rqrr` 识别二维码；
//! - 后台线程把预览帧、识别结果、错误通过 channel 发给 UI 线程；
//! - 权限检查与申请通过 JNI 调用 Activity 的 `checkSelfPermission` / `requestPermissions`。

use crate::app::PlatformApp;

/// 扫描事件（后台相机线程 → UI 线程）。
pub enum ScanEvent {
    /// 预览帧（灰度，已按屏幕方向旋转）
    Frame {
        width: usize,
        height: usize,
        gray: Vec<u8>,
    },
    /// 识别到二维码内容
    Found(String),
    /// 相机错误
    Error(String),
}

// ---------------------------------------------------------------------------
// 对外接口（Android 版实现见下，非 Android 平台提供空实现以便桌面入口编译）
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// 纯函数：二维码解码与预览旋转（不依赖平台，便于在桌面主机上跑单元测试）
// ---------------------------------------------------------------------------

/// 把传感器方向的灰度帧旋转为竖屏显示方向。
pub fn rotate_frame(src: &[u8], w: usize, h: usize, orientation: i32) -> (usize, usize, Vec<u8>) {
    match orientation {
        90 => rotate_quarter(src, w, h, true),
        270 => rotate_quarter(src, w, h, false),
        180 => {
            let mut dst = vec![0u8; w * h];
            for y in 0..h {
                for x in 0..w {
                    dst[(h - 1 - y) * w + (w - 1 - x)] = src[y * w + x];
                }
            }
            (w, h, dst)
        }
        _ => (w, h, src.to_vec()),
    }
}

fn rotate_quarter(src: &[u8], w: usize, h: usize, clockwise: bool) -> (usize, usize, Vec<u8>) {
    // 旋转后尺寸：宽 h、高 w
    let mut dst = vec![0u8; w * h];
    for y in 0..h {
        for x in 0..w {
            let (nx, ny) = if clockwise {
                (h - 1 - y, x)
            } else {
                (y, w - 1 - x)
            };
            dst[ny * h + nx] = src[y * w + x];
        }
    }
    (h, w, dst)
}

/// 在灰度图中寻找并解码二维码，返回第一个成功解码的文本。
pub fn decode_qr(gray: &[u8], w: usize, h: usize) -> Option<String> {
    let mut img = rqrr::PreparedImage::prepare_from_greyscale(w, h, |x, y| gray[y * w + x]);
    for grid in img.detect_grids() {
        if let Ok((_meta, content)) = grid.decode() {
            return Some(content);
        }
    }
    None
}

#[cfg(target_os = "android")]
mod imp {
    use super::*;
    use std::ffi::{CStr, CString, c_void};
    use std::ptr::{null_mut, read_unaligned};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
    use std::sync::mpsc::{Receiver, sync_channel};
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};

    use ndk_sys as ffi;

    #[link(name = "camera2ndk")]
    unsafe extern "C" {}

    const PREVIEW_W: usize = 640;
    const PREVIEW_H: usize = 480;

    static DEVICE_ERROR: AtomicI32 = AtomicI32::new(0);
    static DEVICE_DISCONNECTED: AtomicBool = AtomicBool::new(false);

    /// 检查是否已授予相机权限（JNI：Activity.checkSelfPermission）。
    pub fn has_camera_permission(app: &PlatformApp) -> bool {
        use jni::objects::JObject;
        use jni::{JValue, JavaVM, jni_sig, jni_str};

        let vm = unsafe { JavaVM::from_raw(app.vm_as_ptr().cast()) };
        let outcome: jni::errors::Result<bool> = vm.attach_current_thread(|env| {
            let activity =
                unsafe { JObject::from_raw(env, app.activity_as_ptr() as jni::sys::jobject) };
            let perm = env.new_string("android.permission.CAMERA")?;
            let granted = env
                .call_method(
                    &activity,
                    jni_str!("checkSelfPermission"),
                    jni_sig!("(Ljava/lang/String;)I"),
                    &[JValue::Object(&perm)],
                )?
                .i()?;
            Ok(granted == 0)
        });
        outcome.unwrap_or(false)
    }

    /// 弹出系统相机权限申请框（JNI：Activity.requestPermissions）。
    /// 结果通过轮询 [`has_camera_permission`] 获取，无需 Java 回调。
    pub fn request_camera_permission(app: &PlatformApp) -> Result<(), String> {
        use jni::objects::JObject;
        use jni::{JValue, JavaVM, jni_sig, jni_str};

        let vm = unsafe { JavaVM::from_raw(app.vm_as_ptr().cast()) };
        let outcome: jni::errors::Result<()> = vm.attach_current_thread(|env| {
            let activity =
                unsafe { JObject::from_raw(env, app.activity_as_ptr() as jni::sys::jobject) };
            let perm = env.new_string("android.permission.CAMERA")?;
            let perms = env.new_object_array(1, jni_str!("java/lang/String"), &*perm)?;
            env.call_method(
                &activity,
                jni_str!("requestPermissions"),
                jni_sig!("([Ljava/lang/String;I)V"),
                &[JValue::Object(&perms), JValue::Int(1001)],
            )?;
            Ok(())
        });
        match outcome {
            Ok(()) => Ok(()),
            Err(e) => {
                let msg = format!("{e:?}");
                eprintln!("[otpvault] requestPermissions error: {msg}");
                Err(format!("申请相机权限失败：{msg}"))
            }
        }
    }

    /// 相机控制会话：Drop 时按相反顺序释放所有 NDK 资源。
    struct Camera {
        device: *mut ffi::ACameraDevice,
        session: *mut ffi::ACameraCaptureSession,
        request: *mut ffi::ACaptureRequest,
        target: *mut ffi::ACameraOutputTarget,
        output: *mut ffi::ACaptureSessionOutput,
        container: *mut ffi::ACaptureSessionOutputContainer,
        reader: *mut ffi::AImageReader,
    }

    impl Drop for Camera {
        fn drop(&mut self) {
            unsafe {
                if !self.session.is_null() {
                    ffi::ACameraCaptureSession_stopRepeating(self.session);
                    ffi::ACameraCaptureSession_close(self.session);
                }
                if !self.request.is_null() {
                    ffi::ACaptureRequest_free(self.request);
                }
                if !self.target.is_null() {
                    ffi::ACameraOutputTarget_free(self.target);
                }
                if !self.output.is_null() {
                    ffi::ACaptureSessionOutput_free(self.output);
                }
                if !self.container.is_null() {
                    ffi::ACaptureSessionOutputContainer_free(self.container);
                }
                if !self.device.is_null() {
                    ffi::ACameraDevice_close(self.device);
                }
                if !self.reader.is_null() {
                    ffi::AImageReader_delete(self.reader);
                }
            }
        }
    }

    unsafe extern "C" fn on_disconnected(_ctx: *mut c_void, _device: *mut ffi::ACameraDevice) {
        DEVICE_DISCONNECTED.store(true, Ordering::SeqCst);
    }

    unsafe extern "C" fn on_error(
        _ctx: *mut c_void,
        _device: *mut ffi::ACameraDevice,
        error: ::std::os::raw::c_int,
    ) {
        DEVICE_ERROR.store(error, Ordering::SeqCst);
    }

    unsafe extern "C" fn session_closed(
        _ctx: *mut c_void,
        _session: *mut ffi::ACameraCaptureSession,
    ) {
    }
    unsafe extern "C" fn session_ready(
        _ctx: *mut c_void,
        _session: *mut ffi::ACameraCaptureSession,
    ) {
    }
    unsafe extern "C" fn session_active(
        _ctx: *mut c_void,
        _session: *mut ffi::ACameraCaptureSession,
    ) {
    }

    /// 后台相机线程主体。
    pub struct Scanner {
        stop: Arc<AtomicBool>,
        events: Receiver<ScanEvent>,
        join: Option<JoinHandle<()>>,
    }

    impl Scanner {
        pub fn start() -> Self {
            let stop = Arc::new(AtomicBool::new(false));
            let (tx, rx) = sync_channel::<ScanEvent>(3);
            let stop_thread = stop.clone();
            let join = std::thread::Builder::new()
                .name("otpvault-scan".into())
                .spawn(move || {
                    if let Err(msg) = run(
                        move |ev| {
                            let _ = tx.try_send(ev);
                        },
                        stop_thread,
                    ) {
                        eprintln!("[otpvault] scanner error: {msg}");
                    }
                })
                .ok();
            Self {
                stop,
                events: rx,
                join,
            }
        }

        pub fn try_recv(&self) -> Option<ScanEvent> {
            self.events.try_recv().ok()
        }

        pub fn stop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(join) = self.join.take() {
                let _ = join.join();
            }
        }
    }

    impl Drop for Scanner {
        fn drop(&mut self) {
            self.stop();
        }
    }

    fn emit_error(mut send: impl FnMut(ScanEvent), msg: String) {
        eprintln!("[otpvault] scanner error: {msg}");
        send(ScanEvent::Error(msg));
    }

    /// 线程入口：统一把错误事件发回 UI。
    fn run(mut send: impl FnMut(ScanEvent), stop: Arc<AtomicBool>) -> Result<(), String> {
        DEVICE_ERROR.store(0, Ordering::SeqCst);
        DEVICE_DISCONNECTED.store(false, Ordering::SeqCst);
        let res = unsafe { run_inner(&mut send, &stop) };
        if let Err(e) = &res {
            emit_error(&mut send, e.clone());
        }
        res
    }

    unsafe fn run_inner(send: &mut impl FnMut(ScanEvent), stop: &AtomicBool) -> Result<(), String> {
        unsafe {
            let mgr = ffi::ACameraManager_create();
            if mgr.is_null() {
                return Err("无法初始化相机管理器".into());
            }
            let res = run_with_manager(mgr, send, stop);
            ffi::ACameraManager_delete(mgr);
            res
        }
    }

    unsafe fn run_with_manager(
        mgr: *mut ffi::ACameraManager,
        send: &mut impl FnMut(ScanEvent),
        stop: &AtomicBool,
    ) -> Result<(), String> {
        unsafe {
            // 1) 枚举摄像头，优先选择后置摄像头，并读取传感器方向（用于预览旋转）
            let mut id_list: *mut ffi::ACameraIdList = null_mut();
            let st = ffi::ACameraManager_getCameraIdList(mgr, &mut id_list);
            if st.0 != 0 || id_list.is_null() {
                return Err(format!("获取摄像头列表失败（错误码 {}）", st.0));
            }
            let num = (*id_list).numCameras.max(0) as usize;
            let ids = (*id_list).cameraIds;
            let mut chosen: Option<(CString, i32)> = None;
            let mut fallback: Option<CString> = None;
            for i in 0..num {
                let cid = *ids.add(i);
                if cid.is_null() {
                    continue;
                }
                let cs = CStr::from_ptr(cid).to_owned();
                if fallback.is_none() {
                    fallback = Some(cs.clone());
                }
                let mut meta: *mut ffi::ACameraMetadata = null_mut();
                if ffi::ACameraManager_getCameraCharacteristics(mgr, cid, &mut meta).0 == 0
                    && !meta.is_null()
                {
                    let mut facing_entry: ffi::ACameraMetadata_const_entry = std::mem::zeroed();
                    let ok = ffi::ACameraMetadata_getConstEntry(
                        meta,
                        ffi::acamera_metadata_tag::ACAMERA_LENS_FACING.0,
                        &mut facing_entry,
                    )
                    .0 == 0
                        && facing_entry.count >= 1;
                    if ok {
                        let facing = read_unaligned(facing_entry.data.u8_);
                        if facing
                            == ffi::acamera_metadata_enum_acamera_lens_facing::ACAMERA_LENS_FACING_BACK.0
                                as u8
                        {
                            let mut orient_entry: ffi::ACameraMetadata_const_entry =
                                std::mem::zeroed();
                            let mut orientation = 0i32;
                            if ffi::ACameraMetadata_getConstEntry(
                                meta,
                                ffi::acamera_metadata_tag::ACAMERA_SENSOR_ORIENTATION.0,
                                &mut orient_entry,
                            )
                            .0 == 0
                                && orient_entry.count >= 1
                            {
                                orientation = read_unaligned(orient_entry.data.i32_);
                            }
                            chosen = Some((cs, orientation));
                        }
                    }
                    ffi::ACameraMetadata_free(meta);
                }
                if chosen.is_some() {
                    break;
                }
            }
            ffi::ACameraManager_deleteCameraIdList(id_list);
            let (camera_id, orientation) = match chosen.or_else(|| fallback.map(|c| (c, 0))) {
                Some(v) => v,
                None => return Err("未检测到可用的摄像头".into()),
            };
            eprintln!(
                "[otpvault] camera id={:?} orientation={orientation}",
                camera_id
            );

            // 2) 打开摄像头（回调结构体必须在摄像头关闭前保持有效，故先于 Camera 声明）
            let mut device_cbs = ffi::ACameraDevice_StateCallbacks {
                context: null_mut(),
                onDisconnected: Some(on_disconnected),
                onError: Some(on_error),
            };
            let session_cbs = ffi::ACameraCaptureSession_stateCallbacks {
                context: null_mut(),
                onClosed: Some(session_closed),
                onReady: Some(session_ready),
                onActive: Some(session_active),
            };

            let mut device: *mut ffi::ACameraDevice = null_mut();
            let st = ffi::ACameraManager_openCamera(
                mgr,
                camera_id.as_ptr(),
                &mut device_cbs,
                &mut device,
            );
            if st.0 != 0 || device.is_null() {
                return Err(format!("打开摄像头失败（错误码 {}）", st.0));
            }
            let mut cam = Camera {
                device,
                session: null_mut(),
                request: null_mut(),
                target: null_mut(),
                output: null_mut(),
                container: null_mut(),
                reader: null_mut(),
            };

            // 3) 创建图像读取器（预览尺寸 640x480，YUV_420_888）
            let mut reader: *mut ffi::AImageReader = null_mut();
            let mst = ffi::AImageReader_new(
                PREVIEW_W as i32,
                PREVIEW_H as i32,
                ffi::AIMAGE_FORMATS::AIMAGE_FORMAT_YUV_420_888.0 as i32,
                4,
                &mut reader,
            );
            if mst.0 != 0 || reader.is_null() {
                return Err(format!("创建图像读取器失败（错误码 {}）", mst.0));
            }
            cam.reader = reader;

            let mut window: *mut ffi::ANativeWindow = null_mut();
            if ffi::AImageReader_getWindow(cam.reader, &mut window).0 != 0 || window.is_null() {
                return Err("获取相机预览窗口失败".into());
            }

            // 4) 组装捕获会话：输出容器、输出目标、预览请求
            if ffi::ACaptureSessionOutputContainer_create(&mut cam.container).0 != 0 {
                return Err("创建相机会话容器失败".into());
            }
            if ffi::ACaptureSessionOutput_create(window, &mut cam.output).0 != 0 {
                return Err("创建相机输出失败".into());
            }
            if ffi::ACaptureSessionOutputContainer_add(cam.container, cam.output).0 != 0 {
                return Err("添加相机输出失败".into());
            }
            if ffi::ACameraOutputTarget_create(window, &mut cam.target).0 != 0 {
                return Err("创建相机输出目标失败".into());
            }
            if ffi::ACameraDevice_createCaptureRequest(
                cam.device,
                ffi::ACameraDevice_request_template::TEMPLATE_PREVIEW,
                &mut cam.request,
            )
            .0 != 0
            {
                return Err("创建相机预览请求失败".into());
            }
            if ffi::ACaptureRequest_addTarget(cam.request, cam.target).0 != 0 {
                return Err("设置相机预览目标失败".into());
            }
            if ffi::ACameraDevice_createCaptureSession(
                cam.device,
                cam.container,
                &session_cbs,
                &mut cam.session,
            )
            .0 != 0
                || cam.session.is_null()
            {
                return Err("创建相机会话失败".into());
            }
            let mut requests: [*mut ffi::ACaptureRequest; 1] = [cam.request];
            if ffi::ACameraCaptureSession_setRepeatingRequest(
                cam.session,
                null_mut(),
                1,
                requests.as_mut_ptr(),
                null_mut(),
            )
            .0 != 0
            {
                return Err("启动相机预览失败".into());
            }

            // 5) 取帧 → 解码 → 发送预览/结果
            let w = PREVIEW_W;
            let h = PREVIEW_H;
            let mut gray = vec![0u8; w * h];
            let mut last_preview = Instant::now() - Duration::from_millis(200);
            let mut frames: u64 = 0;
            while !stop.load(Ordering::Relaxed) {
                let err = DEVICE_ERROR.load(Ordering::SeqCst);
                if err != 0 {
                    return Err(format!("相机运行出错（错误码 {err}）"));
                }
                if DEVICE_DISCONNECTED.load(Ordering::SeqCst) {
                    return Err("相机连接已断开".into());
                }

                let mut image: *mut ffi::AImage = null_mut();
                let acquire = ffi::AImageReader_acquireLatestImage(cam.reader, &mut image);
                if acquire.0 != 0 || image.is_null() {
                    // 还没有可用的帧
                    std::thread::sleep(Duration::from_millis(15));
                    continue;
                }

                let mut pw: i32 = 0;
                let mut ph: i32 = 0;
                ffi::AImage_getWidth(image, &mut pw);
                ffi::AImage_getHeight(image, &mut ph);
                let mut stride: i32 = 0;
                ffi::AImage_getPlaneRowStride(image, 0, &mut stride);
                let mut data: *mut u8 = null_mut();
                let mut len: i32 = 0;
                let plane_ok = ffi::AImage_getPlaneData(image, 0, &mut data, &mut len).0 == 0;

                let mut found: Option<String> = None;
                if plane_ok
                    && !data.is_null()
                    && pw as usize == w
                    && ph as usize == h
                    && stride as usize >= w
                    && len as usize >= stride as usize * (h - 1) + w
                {
                    let src = std::slice::from_raw_parts(data, len as usize);
                    let stride = stride as usize;
                    for y in 0..h {
                        let s = y * stride;
                        gray[y * w..(y + 1) * w].copy_from_slice(&src[s..s + w]);
                    }
                    frames += 1;
                    // 解码（未旋转的原始帧即可，二维码识别与方向无关）
                    found = decode_qr(&gray, w, h);
                    // 预览节流发送（约 12fps），UI 跟不上时直接丢弃
                    if last_preview.elapsed() >= Duration::from_millis(80) {
                        let (dw, dh, dgray) = rotate_frame(&gray, w, h, orientation);
                        send(ScanEvent::Frame {
                            width: dw,
                            height: dh,
                            gray: dgray,
                        });
                        last_preview = Instant::now();
                    }
                }
                ffi::AImage_delete(image);

                if let Some(text) = found {
                    eprintln!("[otpvault] qr decoded after {frames} frames");
                    send(ScanEvent::Found(text));
                    break;
                }
            }
            Ok(())
        }
    }
}

#[cfg(not(target_os = "android"))]
mod imp {
    use super::*;

    pub struct Scanner;

    impl Scanner {
        pub fn start() -> Self {
            Scanner
        }
        pub fn try_recv(&self) -> Option<ScanEvent> {
            None
        }
        pub fn stop(&mut self) {}
    }

    pub fn has_camera_permission(_app: &PlatformApp) -> bool {
        false
    }

    pub fn request_camera_permission(_app: &PlatformApp) -> Result<(), String> {
        Err("当前环境不支持相机扫描（请在 Android 设备上使用）".to_string())
    }
}

pub use imp::{Scanner, has_camera_permission, request_camera_permission};

#[cfg(test)]
mod tests {
    use super::*;

    /// 由 tools 生成的标准二维码灰度图（180x180，每模块 4 像素，含 4 模块静区）
    const QR_GRAY: &[u8] = include_bytes!("../tests/fixtures/qr_totp.gray");
    const QR_SIDE: usize = 180;
    const QR_TEXT: &str = "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub";

    #[test]
    fn decodes_qr_from_gray_frame() {
        assert_eq!(
            decode_qr(QR_GRAY, QR_SIDE, QR_SIDE).as_deref(),
            Some(QR_TEXT)
        );
    }

    #[test]
    fn decodes_qr_after_sensor_rotation() {
        // 模拟相机传感器方向 90°：旋转后解码仍应成功（方向无关）
        let (w, h, rotated) = rotate_frame(QR_GRAY, QR_SIDE, QR_SIDE, 90);
        assert_eq!((w, h), (QR_SIDE, QR_SIDE));
        assert_eq!(decode_qr(&rotated, w, h).as_deref(), Some(QR_TEXT));
    }

    #[test]
    fn rotate_frame_maps_pixels_correctly() {
        // 2x3 原图：A B / C D / E F
        let src = b"ABCDEF";
        let (w, h, cw) = rotate_frame(src, 2, 3, 90);
        assert_eq!((w, h), (3, 2));
        // 顺时针 90°：E C A / F D B
        assert_eq!(cw, b"ECAFDB");

        let (w, h, ccw) = rotate_frame(src, 2, 3, 270);
        assert_eq!((w, h), (3, 2));
        // 逆时针 90°：B D F / A C E
        assert_eq!(ccw, b"BDFACE");

        let (w, h, half) = rotate_frame(src, 2, 3, 180);
        assert_eq!((w, h), (2, 3));
        assert_eq!(half, b"FEDCBA");

        let (w, h, same) = rotate_frame(src, 2, 3, 0);
        assert_eq!((w, h), (2, 3));
        assert_eq!(same, b"ABCDEF");
    }

    #[test]
    fn non_qr_frame_returns_none() {
        let blank = vec![200u8; 64 * 64];
        assert!(decode_qr(&blank, 64, 64).is_none());
    }
}
