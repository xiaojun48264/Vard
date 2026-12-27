//! Native OS FIDO2 / U2F hardware security key backend (`PlatformFido2Authenticator`) inside
//! `ssh-core` (strictly preserving the 15-crate Workspace boundary).
//!
//! - **Windows (`#[cfg(windows)]`)**: Dynamically loads `webauthn.dll` (`WebAuthNAuthenticatorGetAssertion` + `WebAuthNCancelCurrentOperation`) so Windows 10/11 Windows Hello & USB/NFC FIDO2 keys work natively with non-blocking cancellation and zero extra SDK `.lib` requirements.
//! - **Unix**: Loads libfido2 on demand for CTAP2 and U2F on macOS and Linux.

use std::future::Future;
use std::pin::Pin;
#[cfg(not(unix))]
use std::sync::Arc;
#[cfg(not(unix))]
use std::sync::atomic::{AtomicBool, Ordering};

use russh::keys::Algorithm;
use russh::keys::ssh_encoding::Encode;

use crate::error::SshError;
use crate::fido2::{
    Fido2Assertion, Fido2Authenticator, Fido2SignRequest, SSH_SK_USER_PRESENCE_REQD,
    SSH_SK_USER_VERIFICATION_REQD,
};

/// Parses WebAuthn / CTAP2 `authenticatorData` (`rpIdHash[32] || flags[1] || signCount[4] || ...`)
/// into OpenSSH `PROTOCOL.u2f` `(flags, counter)`.
pub fn parse_authenticator_data_flags_and_counter(auth_data: &[u8]) -> Result<(u8, u32), SshError> {
    if auth_data.len() < 37 {
        return Err(SshError::Fido2(format!(
            "WebAuthn authenticatorData too short ({} bytes, expected >= 37)",
            auth_data.len()
        )));
    }
    let raw_flags = auth_data[32];
    let mut ssh_flags = 0u8;
    if (raw_flags & 0x01) != 0 {
        ssh_flags |= SSH_SK_USER_PRESENCE_REQD;
    }
    if (raw_flags & 0x04) != 0 {
        ssh_flags |= SSH_SK_USER_VERIFICATION_REQD;
    }
    let counter = u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
    Ok((ssh_flags, counter))
}

/// Converts an ASN.1 DER-encoded ECDSA `(r, s)` signature (returned by WebAuthn/CTAP2 for
/// `ES256` / `sk-ecdsa-sha2-nistp256@openssh.com`) into the OpenSSH wire format
/// (`mpint(r) || mpint(s)`).
pub fn der_ecdsa_sig_to_ssh_mpints(der: &[u8]) -> Result<Vec<u8>, SshError> {
    if der.len() < 8 || der[0] != 0x30 {
        return Err(SshError::Fido2(
            "invalid DER ECDSA signature: missing SEQUENCE tag".to_owned(),
        ));
    }
    let (seq_len, mut pos) = parse_der_length(&der[1..])?;
    pos += 1;
    if pos + seq_len > der.len() {
        return Err(SshError::Fido2(
            "invalid DER ECDSA signature: truncated SEQUENCE".to_owned(),
        ));
    }
    let (r, next_pos) = parse_der_integer(der, pos)?;
    let (s, end_pos) = parse_der_integer(der, next_pos)?;
    if end_pos != pos + seq_len {
        return Err(SshError::Fido2(
            "invalid DER ECDSA signature: trailing bytes inside SEQUENCE".to_owned(),
        ));
    }

    let mut out = Vec::with_capacity(8 + r.len() + s.len());
    encode_ssh_mpint(r, &mut out)?;
    encode_ssh_mpint(s, &mut out)?;
    Ok(out)
}

fn parse_der_length(input: &[u8]) -> Result<(usize, usize), SshError> {
    let first = *input
        .first()
        .ok_or_else(|| SshError::Fido2("truncated DER length".to_owned()))?;
    if (first & 0x80) == 0 {
        return Ok((usize::from(first), 1));
    }
    let count = usize::from(first & 0x7F);
    if count == 0 || count > 2 || input.len() < 1 + count {
        return Err(SshError::Fido2(
            "unsupported DER length encoding".to_owned(),
        ));
    }
    let mut len = 0usize;
    for &b in &input[1..=count] {
        len = (len << 8) | usize::from(b);
    }
    Ok((len, 1 + count))
}

fn parse_der_integer(der: &[u8], pos: usize) -> Result<(&[u8], usize), SshError> {
    if pos >= der.len() || der[pos] != 0x02 {
        return Err(SshError::Fido2(
            "invalid DER ECDSA signature: missing INTEGER tag".to_owned(),
        ));
    }
    let (len, consumed) = parse_der_length(&der[pos + 1..])?;
    let start = pos + 1 + consumed;
    let end = start + len;
    if len == 0 || end > der.len() {
        return Err(SshError::Fido2(
            "invalid DER ECDSA signature: truncated INTEGER".to_owned(),
        ));
    }
    Ok((&der[start..end], end))
}

fn encode_ssh_mpint(raw: &[u8], out: &mut Vec<u8>) -> Result<(), SshError> {
    let mut trimmed = raw;
    while trimmed.len() > 1 && trimmed[0] == 0 {
        trimmed = &trimmed[1..];
    }
    if trimmed.is_empty() || (trimmed.len() == 1 && trimmed[0] == 0) {
        0u32.encode(out)
            .map_err(|e| SshError::Fido2(format!("encode mpint zero: {e}")))?;
        return Ok(());
    }
    let needs_pad = (trimmed[0] & 0x80) != 0;
    let total = trimmed.len() + usize::from(needs_pad);
    let len_u32 =
        u32::try_from(total).map_err(|_| SshError::Fido2("ECDSA mpint exceeds u32".to_owned()))?;
    len_u32
        .encode(out)
        .map_err(|e| SshError::Fido2(format!("encode mpint len: {e}")))?;
    if needs_pad {
        out.push(0);
    }
    out.extend_from_slice(trimmed);
    Ok(())
}

/// Validated, protocol-level CTAP2 `authenticatorGetAssertion` parameters derived from a
/// [`Fido2SignRequest`] per OpenSSH `PROTOCOL.u2f` (`clientDataHash = SHA256(message)`).
#[derive(PartialEq, Eq)]
pub struct Ctap2SignParams<'a> {
    pub rp_id: &'a str,
    pub client_data_hash: [u8; 32],
    pub credential_id: &'a [u8],
    pub user_presence_required: bool,
    pub user_verification_required: bool,
    pub has_pin: bool,
}

/// Builds and validates CTAP2 `authenticatorGetAssertion` parameters from an OpenSSH
/// [`Fido2SignRequest`]. Compiled cross-platform so CI verifies wire mapping on Windows and Unix.
pub fn build_ctap2_sign_params(
    request: &Fido2SignRequest,
) -> Result<Ctap2SignParams<'_>, SshError> {
    let rp_id = request.application.as_str();
    if rp_id.contains('\0')
        || rp_id.trim() != rp_id
        || request
            .pin
            .as_ref()
            .is_some_and(|p| p.expose().contains('\0'))
    {
        return Err(SshError::Fido2("硬件密钥应用标识或 PIN 格式无效".into()));
    }
    if rp_id.is_empty() {
        return Err(SshError::Fido2(
            "FIDO2 应用标识 (application) 不能为空".to_owned(),
        ));
    }
    if let Some(pin) = &request.pin {
        if pin.expose().chars().count() < 4 {
            return Err(map_ctap2_status_error(Ctap2StatusErrorKind::PinTooShort));
        }
        if pin.expose().len() > 63 {
            return Err(map_ctap2_status_error(Ctap2StatusErrorKind::PinTooLong {
                max_len: Some(63),
            }));
        }
    }
    let key_handle = request.key_handle.as_deref().ok_or_else(|| {
        SshError::Fido2("缺少硬件密钥句柄（请提供 OpenSSH sk-* 私钥句柄文件）".to_owned())
    })?;
    if key_handle.is_empty() {
        return Err(SshError::Fido2(
            "硬件密钥句柄为空，无法向 FIDO2 设备发起签名".to_owned(),
        ));
    }
    Ok(Ctap2SignParams {
        rp_id,
        client_data_hash: request.message_hash,
        credential_id: key_handle,
        user_presence_required: request.user_presence_required,
        user_verification_required: request.user_verification_required,
        has_pin: request.pin.as_ref().is_some_and(|p| !p.expose().is_empty()),
    })
}

/// Decodes a raw CTAP2/WebAuthn assertion (`authenticatorData` + `signature`) into an OpenSSH
/// `PROTOCOL.u2f` [`Fido2Assertion`].
pub fn decode_ctap2_assertion(
    algorithm: &Algorithm,
    auth_data: &[u8],
    raw_signature: &[u8],
) -> Result<Fido2Assertion, SshError> {
    let (flags, counter) = parse_authenticator_data_flags_and_counter(auth_data)?;
    decode_signature(algorithm, flags, counter, raw_signature)
}

fn decode_signature(
    algorithm: &Algorithm,
    flags: u8,
    counter: u32,
    raw_signature: &[u8],
) -> Result<Fido2Assertion, SshError> {
    let signature = match algorithm {
        Algorithm::SkEcdsaSha2NistP256 => der_ecdsa_sig_to_ssh_mpints(raw_signature)?,
        Algorithm::SkEd25519 => {
            if raw_signature.len() != 64 {
                return Err(SshError::Fido2(format!(
                    "FIDO2 Ed25519 签名长度无效（收到 {} 字节，预期 64 字节）",
                    raw_signature.len()
                )));
            }
            raw_signature.to_vec()
        }
        other => {
            return Err(SshError::Fido2(format!("不支持的 FIDO2 密钥算法：{other}")));
        }
    };
    Ok(Fido2Assertion {
        signature,
        flags,
        counter,
    })
}

/// Platform-agnostic CTAP2 HID / PIN status error taxonomy mapped to actionable [`SshError`]s.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ctap2StatusErrorKind {
    Cancelled,
    NoDevice,
    NotAllowed,
    PinRequired,
    InvalidPin { retries: Option<u8> },
    PinTooShort,
    PinTooLong { max_len: Option<usize> },
    PinAuthBlocked,
    PinBlocked,
    PinNotSet,
    UvBlocked,
    Timeout,
    Other(String),
}

/// Maps a CTAP2 HID / PIN error kind into an actionable [`SshError`].
pub fn map_ctap2_status_error(kind: Ctap2StatusErrorKind) -> SshError {
    match kind {
        Ctap2StatusErrorKind::Cancelled => SshError::HandshakeCancelled,
        Ctap2StatusErrorKind::NoDevice => SshError::Fido2(
            "未检测到可用的 CTAP2 HID 硬件安全密钥，请确认已插入 FIDO2 设备并具备 HID 访问权限"
                .to_owned(),
        ),
        Ctap2StatusErrorKind::NotAllowed => SshError::Fido2(
            "硬件安全密钥拒绝了本次签名（未匹配到对应密钥句柄或等待触控超时）".to_owned(),
        ),
        Ctap2StatusErrorKind::PinRequired => {
            SshError::AuthenticationFailed("硬件安全密钥需要输入 FIDO2 PIN 码".to_owned())
        }
        Ctap2StatusErrorKind::InvalidPin { retries: Some(n) } => {
            SshError::AuthenticationFailed(format!("硬件安全密钥 PIN 码错误，剩余尝试次数：{n}"))
        }
        Ctap2StatusErrorKind::InvalidPin { retries: None } => {
            SshError::AuthenticationFailed("硬件安全密钥 PIN 码错误".to_owned())
        }
        Ctap2StatusErrorKind::PinTooShort => {
            SshError::AuthenticationFailed("硬件安全密钥 PIN 码长度过短".to_owned())
        }
        Ctap2StatusErrorKind::PinTooLong { max_len: Some(max) } => {
            SshError::AuthenticationFailed(format!("硬件安全密钥 PIN 码超过最大长度（{max} 字节）"))
        }
        Ctap2StatusErrorKind::PinTooLong { max_len: None } => {
            SshError::AuthenticationFailed("硬件安全密钥 PIN 码长度过长".to_owned())
        }
        Ctap2StatusErrorKind::PinAuthBlocked => SshError::AuthenticationFailed(
            "硬件安全密钥 PIN 连续输错次数过多，已临时锁定；请重新插拔设备后再试".to_owned(),
        ),
        Ctap2StatusErrorKind::PinBlocked => SshError::AuthenticationFailed(
            "硬件安全密钥 PIN 已被永久锁定，请重置安全密钥后再使用".to_owned(),
        ),
        Ctap2StatusErrorKind::PinNotSet => SshError::Fido2(
            "硬件安全密钥尚未设置 FIDO2 PIN 码，请先为设备配置 PIN 或关闭「要求硬件 PIN 验证」"
                .to_owned(),
        ),
        Ctap2StatusErrorKind::UvBlocked => SshError::AuthenticationFailed(
            "硬件安全密钥内置生物验证已锁定，请使用 PIN 或重新插拔设备".to_owned(),
        ),
        Ctap2StatusErrorKind::Timeout => {
            SshError::Fido2("等待硬件安全密钥物理触控超时，请重试".to_owned())
        }
        Ctap2StatusErrorKind::Other(detail) => {
            SshError::Fido2(format!("CTAP2 HID 硬件安全密钥签名失败：{detail}"))
        }
    }
}

/// Native OS FIDO2/U2F hardware authenticator backend (`Windows WebAuthn` on Windows;
/// native `CTAP2 HID` via IOKit / hidraw on Unix).
pub struct PlatformFido2Authenticator {
    label: String,
    #[cfg(not(unix))]
    cancelled: Arc<AtomicBool>,
    #[cfg(windows)]
    active_cancel_guid: Arc<parking_lot::Mutex<Option<win_webauthn::Guid>>>,
    #[cfg(unix)]
    active: parking_lot::Mutex<Option<tokio_util::sync::CancellationToken>>,
}

impl Default for PlatformFido2Authenticator {
    fn default() -> Self {
        Self::new()
    }
}

impl PlatformFido2Authenticator {
    pub fn new() -> Self {
        #[cfg(windows)]
        let label = "Windows WebAuthn / FIDO2 安全密钥".to_owned();
        #[cfg(not(windows))]
        let label = "CTAP2 HID / FIDO2 安全密钥".to_owned();

        Self {
            label,
            #[cfg(not(unix))]
            cancelled: Arc::new(AtomicBool::new(false)),
            #[cfg(windows)]
            active_cancel_guid: Arc::new(parking_lot::Mutex::new(None)),
            #[cfg(unix)]
            active: parking_lot::Mutex::new(None),
        }
    }

    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.label = label.into();
        self
    }
}

impl Fido2Authenticator for PlatformFido2Authenticator {
    fn label(&self) -> &str {
        &self.label
    }

    fn requires_touch_prompt(&self) -> bool {
        true
    }

    fn manages_os_prompt(&self) -> bool {
        cfg!(windows)
    }

    fn runs_concurrent_touch_prompt(&self) -> bool {
        cfg!(any(windows, unix))
    }

    fn cancel_pending(&self) {
        #[cfg(not(unix))]
        self.cancelled.store(true, Ordering::Release);
        #[cfg(windows)]
        {
            if let Some(guid) = *self.active_cancel_guid.lock() {
                win_webauthn::cancel_operation(&guid);
            }
        }
        #[cfg(unix)]
        if let Some(attempt) = self.active.lock().take() {
            attempt.cancel();
        }
    }

    fn sign_assertion(
        &self,
        request: Fido2SignRequest,
    ) -> Pin<Box<dyn Future<Output = Result<Fido2Assertion, SshError>> + Send + '_>> {
        #[cfg(not(unix))]
        let cancelled = {
            self.cancelled.store(false, Ordering::Release);
            Arc::clone(&self.cancelled)
        };

        #[cfg(windows)]
        {
            let cancel_slot = Arc::clone(&self.active_cancel_guid);
            Box::pin(async move {
                if cancelled.load(Ordering::Acquire) {
                    return Err(SshError::HandshakeCancelled);
                }
                tokio::task::spawn_blocking(move || {
                    win_webauthn::get_assertion(&request, &cancelled, &cancel_slot)
                })
                .await
                .map_err(|e| SshError::Fido2(format!("WebAuthn worker panicked: {e}")))?
            })
        }

        #[cfg(unix)]
        {
            let token = tokio_util::sync::CancellationToken::new();
            if let Some(previous) = self.active.lock().replace(token.clone()) {
                previous.cancel();
            }
            Box::pin(unix_ctap2::sign(request, token))
        }

        #[cfg(not(any(windows, unix)))]
        {
            Box::pin(async move {
                let _ = request;
                if cancelled.load(Ordering::Acquire) {
                    return Err(SshError::HandshakeCancelled);
                }
                Err(map_ctap2_status_error(Ctap2StatusErrorKind::NoDevice))
            })
        }
    }
}

#[cfg(unix)]
mod unix_ctap2;

#[cfg(windows)]
mod win_webauthn {
    use std::ffi::c_void;
    use std::ptr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use parking_lot::Mutex;
    use russh::keys::Algorithm;

    use super::{der_ecdsa_sig_to_ssh_mpints, parse_authenticator_data_flags_and_counter};
    use crate::error::SshError;
    use crate::fido2::{Fido2Assertion, Fido2SignRequest};

    type Hmodule = *mut c_void;
    type Hwnd = *mut c_void;
    type Hresult = i32;
    type Farproc = *const c_void;

    const S_OK: Hresult = 0;
    const E_ABORT_CANCELLED: Hresult = 0x8007_04C7u32 as i32; // HRESULT_FROM_WIN32(ERROR_CANCELLED)
    const WEBAUTHN_CLIENT_DATA_CURRENT_VERSION: u32 = 1;
    const WEBAUTHN_CREDENTIAL_CURRENT_VERSION: u32 = 1;
    const WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_1: u32 = 1;
    const WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED: u32 = 1;
    const WEBAUTHN_USER_VERIFICATION_REQUIREMENT_DISCOURAGED: u32 = 3;
    const WEBAUTHN_AUTHENTICATOR_ATTACHMENT_ANY: u32 = 0;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub(super) struct Guid {
        pub data1: u32,
        pub data2: u16,
        pub data3: u16,
        pub data4: [u8; 8],
    }

    #[repr(C)]
    struct WebAuthnClientData {
        dw_version: u32,
        cb_client_data_json: u32,
        pb_client_data_json: *const u8,
        pwsz_hash_alg_id: *const u16,
    }

    #[repr(C)]
    struct WebAuthnCredential {
        dw_version: u32,
        cb_id: u32,
        pb_id: *const u8,
        pwsz_credential_type: *const u16,
    }

    #[repr(C)]
    struct WebAuthnCredentials {
        c_credentials: u32,
        p_credentials: *const WebAuthnCredential,
    }

    #[repr(C)]
    struct WebAuthnExtensions {
        c_extensions: u32,
        p_extensions: *const c_void,
    }

    #[repr(C)]
    struct WebAuthnGetAssertionOptions {
        dw_version: u32,
        dw_timeout_milliseconds: u32,
        credential_list: WebAuthnCredentials,
        extensions: WebAuthnExtensions,
        dw_authenticator_attachment: u32,
        dw_user_verification_requirement: u32,
        dw_flags: u32,
        pwsz_u2f_app_id: *const u16,
        pb_u2f_app_id: *mut i32,
        p_cancellation_id: *const Guid,
        p_allow_credential_list: *const c_void,
    }

    #[repr(C)]
    struct WebAuthnAssertion {
        dw_version: u32,
        cb_authenticator_data: u32,
        pb_authenticator_data: *const u8,
        cb_signature: u32,
        pb_signature: *const u8,
        credential: WebAuthnCredential,
        cb_user_id: u32,
        pb_user_id: *const u8,
    }

    type FnGetApiVersion = unsafe extern "system" fn() -> u32;
    type FnGetCancellationId = unsafe extern "system" fn(*mut Guid) -> Hresult;
    type FnCancelOperation = unsafe extern "system" fn(*const Guid) -> Hresult;
    type FnGetAssertion = unsafe extern "system" fn(
        Hwnd,
        *const u16,
        *const WebAuthnClientData,
        *const WebAuthnGetAssertionOptions,
        *mut *mut WebAuthnAssertion,
    ) -> Hresult;
    type FnFreeAssertion = unsafe extern "system" fn(*mut WebAuthnAssertion);

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryW(lp_lib_file_name: *const u16) -> Hmodule;
        fn GetProcAddress(h_module: Hmodule, lp_proc_name: *const i8) -> Farproc;
        fn FreeLibrary(h_lib_module: Hmodule) -> i32;
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn GetForegroundWindow() -> Hwnd;
    }

    struct WebAuthnLib {
        module: Hmodule,
        get_api_version: FnGetApiVersion,
        get_cancellation_id: Option<FnGetCancellationId>,
        cancel_operation: Option<FnCancelOperation>,
        get_assertion: FnGetAssertion,
        free_assertion: FnFreeAssertion,
    }

    impl WebAuthnLib {
        fn load() -> Result<Self, SshError> {
            let dll_name = to_wide_nul("webauthn.dll");
            // SAFETY: `dll_name` is a valid NUL-terminated UTF-16 string.
            let module = unsafe { LoadLibraryW(dll_name.as_ptr()) };
            if module.is_null() {
                return Err(SshError::Fido2(
                    "当前系统未提供 Windows WebAuthn (webauthn.dll) 支持".to_owned(),
                ));
            }
            let load_sym = |name: &'static [u8]| -> Option<Farproc> {
                // SAFETY: `module` is valid and `name` is NUL-terminated ASCII.
                let p = unsafe { GetProcAddress(module, name.as_ptr().cast()) };
                (!p.is_null()).then_some(p)
            };
            let Some(p_ver) = load_sym(b"WebAuthNGetApiVersionNumber\0") else {
                // SAFETY: `module` was loaded by `LoadLibraryW`.
                unsafe { FreeLibrary(module) };
                return Err(SshError::Fido2(
                    "webauthn.dll 缺少 WebAuthNGetApiVersionNumber 导出函数".to_owned(),
                ));
            };
            let Some(p_assert) = load_sym(b"WebAuthNAuthenticatorGetAssertion\0") else {
                // SAFETY: `module` was loaded by `LoadLibraryW`.
                unsafe { FreeLibrary(module) };
                return Err(SshError::Fido2(
                    "webauthn.dll 缺少 WebAuthNAuthenticatorGetAssertion 导出函数".to_owned(),
                ));
            };
            let Some(p_free) = load_sym(b"WebAuthNFreeAssertion\0") else {
                // SAFETY: `module` was loaded by `LoadLibraryW`.
                unsafe { FreeLibrary(module) };
                return Err(SshError::Fido2(
                    "webauthn.dll 缺少 WebAuthNFreeAssertion 导出函数".to_owned(),
                ));
            };

            // SAFETY: Exported function pointers match Microsoft's `webauthn.h` ABI.
            unsafe {
                Ok(Self {
                    module,
                    get_api_version: std::mem::transmute::<Farproc, FnGetApiVersion>(p_ver),
                    get_cancellation_id: load_sym(b"WebAuthNGetCancellationId\0")
                        .map(|p| std::mem::transmute::<Farproc, FnGetCancellationId>(p)),
                    cancel_operation: load_sym(b"WebAuthNCancelCurrentOperation\0")
                        .map(|p| std::mem::transmute::<Farproc, FnCancelOperation>(p)),
                    get_assertion: std::mem::transmute::<Farproc, FnGetAssertion>(p_assert),
                    free_assertion: std::mem::transmute::<Farproc, FnFreeAssertion>(p_free),
                })
            }
        }
    }

    impl Drop for WebAuthnLib {
        fn drop(&mut self) {
            if !self.module.is_null() {
                // SAFETY: `self.module` was returned by `LoadLibraryW`.
                unsafe {
                    FreeLibrary(self.module);
                }
            }
        }
    }

    fn to_wide_nul(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub(super) fn cancel_operation(guid: &Guid) {
        if let Ok(lib) = WebAuthnLib::load()
            && let Some(cancel_fn) = lib.cancel_operation
        {
            // SAFETY: `guid` points to a valid `Guid` obtained from `WebAuthNGetCancellationId`.
            unsafe {
                let _ = cancel_fn(guid as *const Guid);
            }
        }
    }

    pub(super) fn get_assertion(
        request: &Fido2SignRequest,
        cancelled: &Arc<AtomicBool>,
        cancel_slot: &Arc<Mutex<Option<Guid>>>,
    ) -> Result<Fido2Assertion, SshError> {
        let key_handle = request.key_handle.as_deref().ok_or_else(|| {
            SshError::Fido2("缺少硬件密钥句柄（请提供 OpenSSH sk-* 私钥句柄文件）".to_owned())
        })?;
        if key_handle.is_empty() {
            return Err(SshError::Fido2(
                "硬件密钥句柄为空，无法向 Windows WebAuthn 发起签名".to_owned(),
            ));
        }

        let lib = WebAuthnLib::load()?;
        // SAFETY: `get_api_version` has no preconditions.
        let api_ver = unsafe { (lib.get_api_version)() };
        if api_ver == 0 {
            return Err(SshError::Fido2(
                "Windows WebAuthn API 版本不可用".to_owned(),
            ));
        }

        let mut cancel_guid = Guid::default();
        let has_cancel_guid = if let Some(get_id) = lib.get_cancellation_id {
            // SAFETY: `cancel_guid` is writable stack storage.
            unsafe { get_id(&mut cancel_guid as *mut Guid) == S_OK }
        } else {
            false
        };
        if has_cancel_guid {
            *cancel_slot.lock() = Some(cancel_guid);
        }
        if cancelled.load(Ordering::Acquire) {
            *cancel_slot.lock() = None;
            return Err(SshError::HandshakeCancelled);
        }

        let rp_id = to_wide_nul(&request.application);
        let hash_alg = to_wide_nul("SHA-256");
        let cred_type = to_wide_nul("public-key");

        let client_data = WebAuthnClientData {
            dw_version: WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
            cb_client_data_json: u32::try_from(request.message.len())
                .map_err(|_| SshError::Fido2("FIDO2 待签名数据长度溢出".to_owned()))?,
            pb_client_data_json: request.message.as_ptr(),
            pwsz_hash_alg_id: hash_alg.as_ptr(),
        };

        let credential = WebAuthnCredential {
            dw_version: WEBAUTHN_CREDENTIAL_CURRENT_VERSION,
            cb_id: u32::try_from(key_handle.len())
                .map_err(|_| SshError::Fido2("FIDO2 密钥句柄长度溢出".to_owned()))?,
            pb_id: key_handle.as_ptr(),
            pwsz_credential_type: cred_type.as_ptr(),
        };

        let uv_req = if request.user_verification_required {
            WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED
        } else {
            WEBAUTHN_USER_VERIFICATION_REQUIREMENT_DISCOURAGED
        };

        let mut used_u2f_app_id: i32 = 0;
        let options = WebAuthnGetAssertionOptions {
            dw_version: WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_1,
            dw_timeout_milliseconds: 60_000,
            credential_list: WebAuthnCredentials {
                c_credentials: 1,
                p_credentials: &credential as *const WebAuthnCredential,
            },
            extensions: WebAuthnExtensions {
                c_extensions: 0,
                p_extensions: ptr::null(),
            },
            dw_authenticator_attachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_ANY,
            dw_user_verification_requirement: uv_req,
            dw_flags: 0,
            pwsz_u2f_app_id: rp_id.as_ptr(),
            pb_u2f_app_id: &mut used_u2f_app_id as *mut i32,
            p_cancellation_id: if has_cancel_guid {
                &cancel_guid as *const Guid
            } else {
                ptr::null()
            },
            p_allow_credential_list: ptr::null(),
        };

        // SAFETY: `GetForegroundWindow` is safe to invoke on any thread.
        let hwnd = unsafe { GetForegroundWindow() };
        let mut assertion_ptr: *mut WebAuthnAssertion = ptr::null_mut();

        // SAFETY: All pointers in `client_data`, `options`, and `rp_id` stay alive for the call.
        let hr = unsafe {
            (lib.get_assertion)(
                hwnd,
                rp_id.as_ptr(),
                &client_data as *const WebAuthnClientData,
                &options as *const WebAuthnGetAssertionOptions,
                &mut assertion_ptr as *mut *mut WebAuthnAssertion,
            )
        };
        *cancel_slot.lock() = None;

        if cancelled.load(Ordering::Acquire) || hr == E_ABORT_CANCELLED {
            if !assertion_ptr.is_null() {
                // SAFETY: `assertion_ptr` was allocated by `WebAuthNAuthenticatorGetAssertion`.
                unsafe { (lib.free_assertion)(assertion_ptr) };
            }
            return Err(SshError::HandshakeCancelled);
        }

        if hr != S_OK || assertion_ptr.is_null() {
            return Err(SshError::Fido2(format!(
                "Windows WebAuthn 硬件密钥签名失败 (HRESULT 0x{:08X})",
                hr as u32
            )));
        }

        // SAFETY: `assertion_ptr` is non-null and owned until `WebAuthNFreeAssertion`.
        let result = unsafe {
            let a = &*assertion_ptr;
            let auth_data = if !a.pb_authenticator_data.is_null() && a.cb_authenticator_data > 0 {
                std::slice::from_raw_parts(
                    a.pb_authenticator_data,
                    a.cb_authenticator_data as usize,
                )
            } else {
                &[]
            };
            let raw_sig = if !a.pb_signature.is_null() && a.cb_signature > 0 {
                std::slice::from_raw_parts(a.pb_signature, a.cb_signature as usize)
            } else {
                &[]
            };
            let (flags, counter) = parse_authenticator_data_flags_and_counter(auth_data)?;
            let signature = match request.public_key.algorithm() {
                Algorithm::SkEcdsaSha2NistP256 => der_ecdsa_sig_to_ssh_mpints(raw_sig)?,
                Algorithm::SkEd25519 => raw_sig.to_vec(),
                other => {
                    return Err(SshError::Fido2(format!("不支持的 FIDO2 密钥算法：{other}")));
                }
            };
            Ok(Fido2Assertion {
                signature,
                flags,
                counter,
            })
        };

        // SAFETY: `assertion_ptr` was allocated by `WebAuthNAuthenticatorGetAssertion`.
        unsafe { (lib.free_assertion)(assertion_ptr) };
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_webauthn_authenticator_data_flags_and_counter() {
        let mut data = vec![0u8; 37];
        data[32] = 0x05; // UP (0x01) | UV (0x04)
        data[33..37].copy_from_slice(&42u32.to_be_bytes());
        let (flags, counter) =
            parse_authenticator_data_flags_and_counter(&data).expect("valid auth_data");
        assert_eq!(
            flags,
            SSH_SK_USER_PRESENCE_REQD | SSH_SK_USER_VERIFICATION_REQD
        );
        assert_eq!(counter, 42);
        assert!(parse_authenticator_data_flags_and_counter(&data[..16]).is_err());
    }

    #[test]
    fn converts_der_ecdsa_signature_to_ssh_mpints() {
        // DER SEQUENCE { INTEGER 0x0081 (high bit set -> mpint keeps 0x00 pad), INTEGER 0x0102 }
        let der = [0x30, 0x08, 0x02, 0x02, 0x00, 0x81, 0x02, 0x02, 0x01, 0x02];
        let ssh = der_ecdsa_sig_to_ssh_mpints(&der).expect("valid DER");
        assert_eq!(
            ssh,
            vec![
                0x00, 0x00, 0x00, 0x02, 0x00, 0x81, // mpint(r)
                0x00, 0x00, 0x00, 0x02, 0x01, 0x02, // mpint(s)
            ]
        );
    }

    #[test]
    fn platform_authenticator_instantiates_cleanly() {
        let auth = PlatformFido2Authenticator::new();
        assert!(!auth.label().is_empty());
        assert!(auth.requires_touch_prompt());
        assert!(auth.runs_concurrent_touch_prompt());
        auth.cancel_pending();
    }

    pub(super) fn sample_request() -> Fido2SignRequest {
        use crate::fido2::{Fido2Pin, SoftwareSkEd25519Authenticator};
        use russh::keys::{Algorithm, PrivateKey};

        let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("ed25519");
        let sk_auth = SoftwareSkEd25519Authenticator::new(key, "ssh:prod", "test-sk").expect("sk");
        Fido2SignRequest {
            public_key: sk_auth.public_key().clone(),
            application: "ssh:prod".to_owned(),
            application_hash: [0x11u8; 32],
            message_hash: [0xAB; 32],
            message: b"ssh-userauth-message".to_vec(),
            key_handle: Some(vec![1, 2, 3, 4]),
            pin: Some(Fido2Pin::new("123456")),
            user_presence_required: true,
            user_verification_required: true,
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cancelled_signature_cannot_restart_on_next_attempt() {
        let auth = PlatformFido2Authenticator::new();
        let first = auth.sign_assertion(sample_request());
        auth.cancel_pending();
        let next = auth.sign_assertion(sample_request());
        assert!(matches!(first.await, Err(SshError::HandshakeCancelled)));
        drop(next);
    }

    #[test]
    fn builds_ctap2_sign_params_and_validates_handle_and_application() {
        use crate::fido2::Fido2Pin;
        let req = sample_request();
        let params = build_ctap2_sign_params(&req).expect("valid ctap2 params");
        assert_eq!(params.rp_id, "ssh:prod");
        assert_eq!(params.client_data_hash, [0xAB; 32]);
        assert_eq!(params.credential_id, vec![1, 2, 3, 4]);
        assert!(params.user_presence_required);
        assert!(params.user_verification_required);
        assert!(params.has_pin);

        let mut invalid = req.clone();
        invalid.application = "ssh:prod\0other".into();
        assert!(build_ctap2_sign_params(&invalid).is_err());
        invalid = req.clone();
        invalid.pin = Some(Fido2Pin::new("1234\0truncated"));
        assert!(build_ctap2_sign_params(&invalid).is_err());

        let mut missing_handle = req.clone();
        missing_handle.key_handle = None;
        assert!(build_ctap2_sign_params(&missing_handle).is_err());

        let mut empty_app = req;
        empty_app.application = "   ".to_owned();
        assert!(build_ctap2_sign_params(&empty_app).is_err());
    }

    #[test]
    fn decodes_ctap2_ed25519_and_ecdsa_assertions_and_maps_status_errors() {
        let mut auth_data = vec![0u8; 37];
        auth_data[32] = 0x05; // UP | UV
        auth_data[33..37].copy_from_slice(&99u32.to_be_bytes());

        let ed_sig = vec![0x5Au8; 64];
        let ed_assertion =
            decode_ctap2_assertion(&Algorithm::SkEd25519, &auth_data, &ed_sig).expect("ed25519");
        assert_eq!(ed_assertion.signature, ed_sig);
        assert_eq!(
            ed_assertion.flags,
            SSH_SK_USER_PRESENCE_REQD | SSH_SK_USER_VERIFICATION_REQD
        );
        assert_eq!(ed_assertion.counter, 99);
        assert!(decode_ctap2_assertion(&Algorithm::SkEd25519, &auth_data, &[0u8; 32]).is_err());

        let der_sig = [0x30, 0x08, 0x02, 0x02, 0x00, 0x81, 0x02, 0x02, 0x01, 0x02];
        let ecdsa_assertion =
            decode_ctap2_assertion(&Algorithm::SkEcdsaSha2NistP256, &auth_data, &der_sig)
                .expect("ecdsa");
        assert_eq!(
            ecdsa_assertion.signature,
            vec![
                0x00, 0x00, 0x00, 0x02, 0x00, 0x81, // mpint(r)
                0x00, 0x00, 0x00, 0x02, 0x01, 0x02, // mpint(s)
            ]
        );
        assert!(decode_ctap2_assertion(&Algorithm::Ed25519, &auth_data, &ed_sig).is_err());

        assert!(matches!(
            map_ctap2_status_error(Ctap2StatusErrorKind::Cancelled),
            SshError::HandshakeCancelled
        ));
        let bad_pin = map_ctap2_status_error(Ctap2StatusErrorKind::InvalidPin { retries: Some(3) });
        assert!(
            matches!(bad_pin, SshError::AuthenticationFailed(_))
                && bad_pin.to_string().contains('3')
        );
        let no_dev = map_ctap2_status_error(Ctap2StatusErrorKind::NoDevice);
        assert!(matches!(no_dev, SshError::Fido2(_)) && no_dev.to_string().contains("CTAP2 HID"));
        let blocked = map_ctap2_status_error(Ctap2StatusErrorKind::PinBlocked);
        assert!(matches!(blocked, SshError::AuthenticationFailed(_)));
    }
}
