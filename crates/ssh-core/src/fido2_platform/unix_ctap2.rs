//! Optional libfido2 ABI 1. Device and assertion pointers never leave their owning thread.
use std::ffi::{CString, c_char, c_int, c_void};
use std::ptr;
use std::sync::OnceLock;

use libloading::Library;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use super::{
    Ctap2StatusErrorKind as Status, Fido2Assertion, Fido2SignRequest, SshError,
    build_ctap2_sign_params, decode_signature, map_ctap2_status_error as error,
};

const MAX_DEVICES: usize = 16;
const OPT_TRUE: c_int = 2;
const OPT_FALSE: c_int = 1;
const TIMEOUT_MS: c_int = 30_000;

type Handle = *mut c_void;
type View = *const c_void;

// Mirrors <fido.h>. Keep the library alive for as long as any function can run.
macro_rules! bindings {
    ($($name:ident($($arg:ty),*) $(-> $ret:ty)?;)+) => {
        struct Api {
            $($name: unsafe extern "C" fn($($arg),*) $(-> $ret)?,)+
            _library: Library,
        }
        impl Api {
            fn load(path: &str) -> Result<Self, libloading::Error> {
                // SAFETY: only load the system ABI from fixed installation paths. Every
                // symbol's signature below matches libfido2 1.x, including size_t = usize.
                unsafe {
                    let library = Library::new(path)?;
                    Ok(Self {
                        $($name: *library.get(concat!(stringify!($name), "\0").as_bytes())?,)+
                        _library: library,
                    })
                }
            }
        }
    }
}

bindings! {
    fido_init(c_int);
    fido_dev_info_new(usize) -> Handle;
    fido_dev_info_free(*mut Handle, usize);
    fido_dev_info_manifest(Handle, usize, *mut usize) -> c_int;
    fido_dev_info_ptr(View, usize) -> View;
    fido_dev_info_path(View) -> *const c_char;
    fido_dev_new() -> Handle;
    fido_dev_set_timeout(Handle, c_int) -> c_int;
    fido_dev_open(Handle, *const c_char) -> c_int;
    fido_dev_get_assert(Handle, Handle, *const c_char) -> c_int;
    fido_dev_cancel(Handle) -> c_int;
    fido_dev_close(Handle) -> c_int;
    fido_dev_free(*mut Handle);
    fido_assert_new() -> Handle;
    fido_assert_free(*mut Handle);
    fido_assert_set_rp(Handle, *const c_char) -> c_int;
    fido_assert_set_clientdata_hash(Handle, *const u8, usize) -> c_int;
    fido_assert_allow_cred(Handle, *const u8, usize) -> c_int;
    fido_assert_set_up(Handle, c_int) -> c_int;
    fido_assert_set_uv(Handle, c_int) -> c_int;
    fido_assert_count(View) -> usize;
    fido_assert_flags(View, usize) -> u8;
    fido_assert_sigcount(View, usize) -> u32;
    fido_assert_sig_ptr(View, usize) -> *const u8;
    fido_assert_sig_len(View, usize) -> usize;
}

fn runtime() -> Result<&'static Api, SshError> {
    static LIB: OnceLock<Option<Api>> = OnceLock::new();
    #[cfg(target_os = "macos")]
    const PATHS: &[&str] = &[
        "/opt/homebrew/opt/libfido2/lib/libfido2.1.dylib",
        "/usr/local/opt/libfido2/lib/libfido2.1.dylib",
        "/opt/local/lib/libfido2.1.dylib",
    ];
    #[cfg(not(target_os = "macos"))]
    const PATHS: &[&str] = &[
        "/usr/lib/x86_64-linux-gnu/libfido2.so.1",
        "/usr/lib/aarch64-linux-gnu/libfido2.so.1",
        "/usr/lib64/libfido2.so.1",
        "/usr/lib/libfido2.so.1",
        "/usr/local/lib/libfido2.so.1",
    ];
    let api = LIB
        .get_or_init(|| PATHS.iter().find_map(|path| Api::load(path).ok()))
        .as_ref()
        .ok_or_else(|| {
            SshError::Fido2("无法加载 libfido2，请安装系统硬件密钥支持库并重启应用".into())
        })?;
    // SAFETY: libfido2 requires initialization on each calling thread. No debug logging.
    unsafe { (api.fido_init)(0) };
    Ok(api)
}

fn check(code: c_int) -> Result<(), SshError> {
    Err(error(match code {
        0 => return Ok(()),
        0x05 | 0x2f | 0x3a => Status::Timeout,
        0x2d => Status::Cancelled,
        0x22 | 0x27 | 0x2e | 0x30 => Status::NotAllowed,
        0x31 => Status::InvalidPin { retries: None },
        0x32 => Status::PinBlocked,
        0x34 => Status::PinAuthBlocked,
        0x35 => Status::PinNotSet,
        0x36 => Status::PinRequired,
        0x3c => Status::UvBlocked,
        other => Status::Other(format!("设备错误码 {other}")),
    }))
}

struct Devices<'a>(&'a Api, Handle);
impl Drop for Devices<'_> {
    fn drop(&mut self) {
        // SAFETY: unique manifest allocated for MAX_DEVICES entries.
        unsafe { (self.0.fido_dev_info_free)(&mut self.1, MAX_DEVICES) }
    }
}

struct Device<'a> {
    api: &'a Api,
    raw: Handle,
    open: bool,
}
impl Drop for Device<'_> {
    fn drop(&mut self) {
        // SAFETY: no outstanding calls. Close only if open succeeded, then free once.
        unsafe {
            if self.open {
                (self.api.fido_dev_close)(self.raw);
            }
            (self.api.fido_dev_free)(&mut self.raw);
        }
    }
}

struct Assertion<'a>(&'a Api, Handle);
impl Drop for Assertion<'_> {
    fn drop(&mut self) {
        // SAFETY: unique assertion, with all borrowed signature bytes already copied.
        unsafe { (self.0.fido_assert_free)(&mut self.1) }
    }
}

fn allocated(raw: Handle) -> Result<Handle, SshError> {
    if raw.is_null() {
        Err(error(Status::Other("分配设备资源失败".into())))
    } else {
        Ok(raw)
    }
}

impl Api {
    fn prepare(&self, req: &Fido2SignRequest) -> Result<Assertion<'_>, SshError> {
        let p = build_ctap2_sign_params(req)?;
        let rp = CString::new(p.rp_id).map_err(|_| error(Status::NotAllowed))?;
        // SAFETY: all input buffers remain live for the setters, which copy the data.
        unsafe {
            let assertion = Assertion(self, allocated((self.fido_assert_new)())?);
            let a = assertion.1;
            check((self.fido_assert_set_rp)(a, rp.as_ptr()))?;
            check((self.fido_assert_set_clientdata_hash)(
                a,
                p.client_data_hash.as_ptr(),
                p.client_data_hash.len(),
            ))?;
            check((self.fido_assert_allow_cred)(
                a,
                p.credential_id.as_ptr(),
                p.credential_id.len(),
            ))?;
            check((self.fido_assert_set_up)(
                a,
                if p.user_presence_required {
                    OPT_TRUE
                } else {
                    OPT_FALSE
                },
            ))?;
            // libfido2 supplies pinUvAuthParam itself for PIN-based verification.
            if p.user_verification_required && !p.has_pin {
                check((self.fido_assert_set_uv)(a, OPT_TRUE))?;
            }
            Ok(assertion)
        }
    }

    fn get_assertion(
        &self,
        req: &Fido2SignRequest,
        token: &CancellationToken,
    ) -> Result<Fido2Assertion, SshError> {
        let mut assertion = self.prepare(req)?;
        let mut count = 0;
        // SAFETY: the list owns the info and path pointers throughout enumeration. All
        // devices are opened, used and closed on this thread, never from cancel_pending.
        unsafe {
            let list = Devices(self, allocated((self.fido_dev_info_new)(MAX_DEVICES))?);
            check((self.fido_dev_info_manifest)(
                list.1,
                MAX_DEVICES,
                &mut count,
            ))?;
            if req.pin.is_some() && count > 1 {
                return Err(SshError::Fido2(
                    "请只连接要使用的安全密钥，再输入 PIN".into(),
                ));
            }
            let mut failure = Status::NoDevice;
            for index in 0..count.min(MAX_DEVICES) {
                if token.is_cancelled() {
                    return Err(SshError::HandshakeCancelled);
                }
                let info = (self.fido_dev_info_ptr)(list.1, index);
                if info.is_null() {
                    continue;
                }
                let path = (self.fido_dev_info_path)(info);
                if path.is_null() {
                    continue;
                }
                let mut device = Device {
                    api: self,
                    raw: allocated((self.fido_dev_new)())?,
                    open: false,
                };
                check((self.fido_dev_set_timeout)(device.raw, TIMEOUT_MS))?;
                if (self.fido_dev_open)(device.raw, path) != 0 {
                    continue;
                }
                device.open = true;
                if token.is_cancelled() {
                    return Err(SshError::HandshakeCancelled);
                }
                let pin = req.pin.as_ref().map(|pin| {
                    let mut bytes = Zeroizing::new(Vec::with_capacity(pin.expose().len() + 1));
                    bytes.extend_from_slice(pin.expose().as_bytes());
                    bytes.push(0);
                    bytes
                });
                let code = (self.fido_dev_get_assert)(
                    device.raw,
                    assertion.1,
                    pin.as_ref()
                        .map_or(ptr::null(), |bytes| bytes.as_ptr().cast()),
                );
                drop(pin);
                if token.is_cancelled() || code == -2 {
                    (self.fido_dev_cancel)(device.raw);
                    if token.is_cancelled() {
                        return Err(SshError::HandshakeCancelled);
                    }
                }
                if matches!(code, 0x22 | 0x2e) && req.pin.is_none() {
                    failure = Status::NotAllowed;
                    assertion = self.prepare(req)?;
                    continue;
                }
                check(code)?;
                return assertion.decode(req);
            }
            Err(error(failure))
        }
    }
}

impl Assertion<'_> {
    fn decode(&self, req: &Fido2SignRequest) -> Result<Fido2Assertion, SshError> {
        let api = self.0;
        // SAFETY: after a successful single-credential operation, index zero is valid.
        // The signature buffer is owned by the assertion and is copied before drop.
        unsafe {
            if (api.fido_assert_count)(self.1) != 1 {
                return Err(error(Status::NotAllowed));
            }
            let ptr = (api.fido_assert_sig_ptr)(self.1, 0);
            let len = (api.fido_assert_sig_len)(self.1, 0);
            if ptr.is_null() || !(1..=128).contains(&len) {
                return Err(error(Status::NotAllowed));
            }
            decode_signature(
                &req.public_key.algorithm(),
                (api.fido_assert_flags)(self.1, 0),
                (api.fido_assert_sigcount)(self.1, 0),
                std::slice::from_raw_parts(ptr, len),
            )
        }
    }
}

pub(super) async fn sign(
    req: Fido2SignRequest,
    token: CancellationToken,
) -> Result<Fido2Assertion, SshError> {
    // An abandoned blocking call must never resurrect a cancelled request or accumulate
    // unlimited workers. Do not share libfido2 handles across threads to cancel them.
    static HID: Semaphore = Semaphore::const_new(1);
    let _on_drop = token.clone().drop_guard();
    let work = async {
        let permit = HID
            .acquire()
            .await
            .map_err(|_| SshError::HandshakeCancelled)?;
        let worker = token.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            if worker.is_cancelled() {
                return Err(SshError::HandshakeCancelled);
            }
            runtime()?.get_assertion(&req, &worker)
        })
        .await
        .map_err(|_| SshError::Fido2("硬件密钥工作线程异常退出".into()))?
    };
    tokio::select! {
        biased;
        _ = token.cancelled() => Err(SshError::HandshakeCancelled),
        result = work => result,
    }
}

#[cfg(test)]
#[test]
fn native_assertion_contract_without_device() {
    let api = match runtime() {
        Ok(api) => api,
        Err(_) if std::env::var_os("VARD_REQUIRE_LIBFIDO2").is_none() => return,
        Err(err) => panic!("{err}"),
    };
    let req = super::tests::sample_request();
    let assertion = api.prepare(&req).expect("configure native assertion");
    assert!(assertion.decode(&req).is_err());
    assert!(matches!(
        check(0x31),
        Err(SshError::AuthenticationFailed(_))
    ));
    assert!(matches!(check(0x2d), Err(SshError::HandshakeCancelled)));
}
