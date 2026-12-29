//! FIDO2 / U2F hardware security key SSH authentication (`sk-ssh-ed25519@openssh.com` and
//! `sk-ecdsa-sha2-nistp256@openssh.com` per OpenSSH `PROTOCOL.u2f`).
//!
//! Exposes a clean [`Fido2Authenticator`] seam so real hardware CTAP2/HID/WebAuthn backends and
//! deterministic test adapters plug into `russh`'s [`russh::auth::Signer`] protocol identically,
//! with PIN and touch confirmation bridged over [`AuthChallenge`].

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use app_kernel::HostId;
use russh::Signer as RusshSigner;
use russh::client::{self, AuthResult};
use russh::keys::agent::AgentIdentity;
use russh::keys::signature::Signer as KeySigner;
use russh::keys::ssh_encoding::Encode;
use russh::keys::ssh_key::public::{KeyData, SkEd25519};
use russh::keys::{Algorithm, Certificate, HashAlg, PrivateKey, PublicKey};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;
use zeroize::Zeroize;

use crate::error::SshError;
use crate::session::{VardClientHandler, request_challenge};
use crate::{AuthChallenge, AuthChallengeKind, AuthResponse};

/// OpenSSH `PROTOCOL.u2f` flag: User Presence (physical touch) required/verified.
pub const SSH_SK_USER_PRESENCE_REQD: u8 = 0x01;
/// OpenSSH `PROTOCOL.u2f` flag: User Verification (PIN / biometric) required/verified.
pub const SSH_SK_USER_VERIFICATION_REQD: u8 = 0x04;

/// User-entered FIDO2 PIN with redacting `Debug` and zeroization on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct Fido2Pin {
    inner: String,
}

impl Fido2Pin {
    pub fn new(pin: impl Into<String>) -> Self {
        Self { inner: pin.into() }
    }

    pub fn expose(&self) -> &str {
        &self.inner
    }
}

impl Drop for Fido2Pin {
    fn drop(&mut self) {
        self.inner.zeroize();
    }
}

impl fmt::Debug for Fido2Pin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Fido2Pin(<redacted>)")
    }
}

/// Cryptographic assertion returned by a FIDO2 hardware authenticator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fido2Assertion {
    /// Raw signature bytes (64 bytes for `sk-ssh-ed25519@openssh.com`, or SSH mpint-encoded
    /// `r || s` for `sk-ecdsa-sha2-nistp256@openssh.com`).
    pub signature: Vec<u8>,
    /// OpenSSH `PROTOCOL.u2f` authenticator flags (`0x01` = UP, `0x04` = UV).
    pub flags: u8,
    /// Monotonic authenticator signature counter (big-endian u32 on the wire).
    pub counter: u32,
}

/// Parameters passed to [`Fido2Authenticator::sign_assertion`].
#[derive(Clone)]
pub struct Fido2SignRequest {
    pub public_key: PublicKey,
    pub application: String,
    /// `SHA-256(application)` per OpenSSH `PROTOCOL.u2f`.
    pub application_hash: [u8; 32],
    /// `SHA-256(message)` per OpenSSH `PROTOCOL.u2f`.
    pub message_hash: [u8; 32],
    /// Raw SSH `userauth` sign-data buffer.
    pub message: Vec<u8>,
    /// Optional OpenSSH `sk-*` credential key handle bytes (from the private key handle file).
    pub key_handle: Option<Vec<u8>>,
    pub pin: Option<Fido2Pin>,
    pub user_presence_required: bool,
    pub user_verification_required: bool,
}

impl fmt::Debug for Fido2SignRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Fido2SignRequest")
            .field("algorithm", &self.public_key.algorithm())
            .field("application", &self.application)
            .field("message_len", &self.message.len())
            .field("pin", &self.pin)
            .field("user_presence_required", &self.user_presence_required)
            .field(
                "user_verification_required",
                &self.user_verification_required,
            )
            .finish()
    }
}

/// Narrow async hardware-signing seam for FIDO2 security keys.
pub trait Fido2Authenticator: Send + Sync {
    /// Human-readable device label shown in PIN/touch `AuthChallenge` prompts.
    fn label(&self) -> &str;

    /// Returns `true` if this authenticator requires a user PIN before signing.
    fn requires_pin(&self) -> bool {
        false
    }

    /// Returns `true` if `ssh-core` should emit a UI touch-confirmation prompt before calling
    /// `sign_assertion`.
    fn requires_touch_prompt(&self) -> bool {
        false
    }

    /// Returns `true` when this authenticator triggers its own native OS dialog (e.g., Windows
    /// WebAuthn) so PIN collection is handled by the OS rather than Vard's `Fido2Pin` modal.
    fn manages_os_prompt(&self) -> bool {
        false
    }

    /// Returns `true` when `sign_assertion` waits on physical hardware touch and should run
    /// concurrently with Vard's `Fido2Touch` modal so touching the device completes immediately
    /// while clicking Cancel aborts via `cancel_pending()`.
    fn runs_concurrent_touch_prompt(&self) -> bool {
        self.manages_os_prompt()
    }

    /// Best-effort cancellation of any active hardware assertion (e.g., `WebAuthNCancelCurrentOperation`).
    fn cancel_pending(&self) {}

    /// Produces a FIDO2 assertion for `request`.
    fn sign_assertion(
        &self,
        request: Fido2SignRequest,
    ) -> Pin<Box<dyn Future<Output = Result<Fido2Assertion, SshError>> + Send + '_>>;
}

/// Configuration for FIDO2 security-key authentication on a **Host**.
#[derive(Clone)]
pub struct Fido2AuthConfig {
    pub public_key: PublicKey,
    pub application: String,
    pub key_handle: Option<Vec<u8>>,
    /// Optional OpenSSH user certificate (`*-cert.pub`) paired with this `sk-*` security key.
    pub certificate: Option<Box<Certificate>>,
    pub user_presence_required: bool,
    pub user_verification_required: bool,
    pub pin: Option<Fido2Pin>,
    pub authenticator: Arc<dyn Fido2Authenticator>,
}

impl Fido2AuthConfig {
    /// Constructs a `Fido2AuthConfig` for a `sk-ssh-ed25519@openssh.com` or
    /// `sk-ecdsa-sha2-nistp256@openssh.com` public key.
    pub fn new(
        public_key: PublicKey,
        authenticator: Arc<dyn Fido2Authenticator>,
    ) -> Result<Self, SshError> {
        let application = match public_key.key_data() {
            KeyData::SkEd25519(sk) => sk.application().to_owned(),
            KeyData::SkEcdsaSha2NistP256(sk) => sk.application().to_owned(),
            other => {
                return Err(SshError::Fido2(format!(
                    "expected FIDO2 SK public key algorithm, got {}",
                    other.algorithm()
                )));
            }
        };

        Ok(Self {
            public_key,
            application,
            key_handle: None,
            certificate: None,
            user_presence_required: true,
            user_verification_required: false,
            pin: None,
            authenticator,
        })
    }

    /// Builds a `Fido2AuthConfig` from a decoded OpenSSH `sk-*` [`PrivateKey`] handle file,
    /// extracting its public key, application string, flags, and hardware key handle bytes.
    pub fn from_sk_private_key(
        private_key: &PrivateKey,
        application_override: Option<&str>,
        force_user_verification: bool,
        authenticator: Arc<dyn Fido2Authenticator>,
    ) -> Result<Self, SshError> {
        use russh::keys::ssh_key::private::KeypairData;
        let (public_key, default_app, key_handle, flags) = match private_key.key_data() {
            KeypairData::SkEd25519(sk) => (
                private_key.public_key().clone(),
                sk.public().application().to_owned(),
                sk.key_handle().to_vec(),
                sk.flags(),
            ),
            KeypairData::SkEcdsaSha2NistP256(sk) => (
                private_key.public_key().clone(),
                sk.public().application().to_owned(),
                sk.key_handle().to_vec(),
                sk.flags(),
            ),
            _ => {
                return Err(SshError::Fido2(format!(
                    "所选密钥不是 OpenSSH FIDO2/U2F (sk-*) 硬件密钥句柄（实际类型：{}）",
                    private_key.algorithm()
                )));
            }
        };
        let application = application_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or(default_app);
        let user_presence_required = (flags & SSH_SK_USER_PRESENCE_REQD) != 0 || flags == 0;
        let user_verification_required =
            force_user_verification || (flags & SSH_SK_USER_VERIFICATION_REQD) != 0;

        Ok(Self {
            public_key,
            application,
            key_handle: Some(key_handle),
            certificate: None,
            user_presence_required,
            user_verification_required,
            pin: None,
            authenticator,
        })
    }
}

impl PartialEq for Fido2AuthConfig {
    fn eq(&self, other: &Self) -> bool {
        self.public_key == other.public_key
            && self.application == other.application
            && self.key_handle == other.key_handle
            && self.certificate == other.certificate
            && self.user_presence_required == other.user_presence_required
            && self.user_verification_required == other.user_verification_required
            && self.pin == other.pin
            && Arc::ptr_eq(&self.authenticator, &other.authenticator)
    }
}

impl Eq for Fido2AuthConfig {}

impl fmt::Debug for Fido2AuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Fido2AuthConfig")
            .field("algorithm", &self.public_key.algorithm())
            .field("application", &self.application)
            .field("user_presence_required", &self.user_presence_required)
            .field(
                "user_verification_required",
                &self.user_verification_required,
            )
            .field("pin", &self.pin)
            .field("authenticator_label", &self.authenticator.label())
            .finish()
    }
}

/// Cryptographically authentic software FIDO2 `sk-ssh-ed25519@openssh.com` authenticator adapter.
///
/// Signs the exact OpenSSH `PROTOCOL.u2f` digest (`SHA256(app) || flags || counter || SHA256(msg)`)
/// with an Ed25519 key so `russh::server` verifies the real signature end-to-end.
pub struct SoftwareSkEd25519Authenticator {
    signing_key: PrivateKey,
    public_key: PublicKey,
    label: String,
    expected_pin: Option<Fido2Pin>,
    touch_prompt: bool,
    counter: AtomicU32,
}

impl SoftwareSkEd25519Authenticator {
    /// Wraps an Ed25519 `PrivateKey` into a `sk-ssh-ed25519@openssh.com` software authenticator.
    pub fn new(
        ed25519_key: PrivateKey,
        application: impl Into<String>,
        label: impl Into<String>,
    ) -> Result<Self, SshError> {
        let KeyData::Ed25519(ed_pub) = ed25519_key.public_key().key_data() else {
            return Err(SshError::Fido2(
                "SoftwareSkEd25519Authenticator requires an Ed25519 PrivateKey".to_owned(),
            ));
        };
        let sk_pub = SkEd25519::new(*ed_pub, application.into());
        let public_key = PublicKey::new(KeyData::SkEd25519(sk_pub), "");

        Ok(Self {
            signing_key: ed25519_key,
            public_key,
            label: label.into(),
            expected_pin: None,
            touch_prompt: false,
            counter: AtomicU32::new(0),
        })
    }

    pub fn with_required_pin(mut self, pin: Fido2Pin) -> Self {
        self.expected_pin = Some(pin);
        self
    }

    pub fn with_touch_prompt(mut self, enabled: bool) -> Self {
        self.touch_prompt = enabled;
        self
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    pub fn sign_counter(&self) -> u32 {
        self.counter.load(Ordering::SeqCst)
    }
}

impl fmt::Debug for SoftwareSkEd25519Authenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SoftwareSkEd25519Authenticator")
            .field("label", &self.label)
            .field("expected_pin", &self.expected_pin)
            .field("touch_prompt", &self.touch_prompt)
            .field("counter", &self.sign_counter())
            .finish()
    }
}

impl Fido2Authenticator for SoftwareSkEd25519Authenticator {
    fn label(&self) -> &str {
        &self.label
    }

    fn requires_pin(&self) -> bool {
        self.expected_pin.is_some()
    }

    fn requires_touch_prompt(&self) -> bool {
        self.touch_prompt
    }

    fn sign_assertion(
        &self,
        request: Fido2SignRequest,
    ) -> Pin<Box<dyn Future<Output = Result<Fido2Assertion, SshError>> + Send + '_>> {
        Box::pin(async move {
            let mut flags = 0u8;
            if request.user_presence_required {
                flags |= SSH_SK_USER_PRESENCE_REQD;
            }
            if let Some(expected) = &self.expected_pin {
                let supplied = request
                    .pin
                    .as_ref()
                    .ok_or_else(|| SshError::Fido2("FIDO2 PIN required".to_owned()))?;
                if supplied.expose() != expected.expose() {
                    return Err(SshError::AuthenticationFailed(
                        "FIDO2 PIN verification failed".to_owned(),
                    ));
                }
                flags |= SSH_SK_USER_VERIFICATION_REQD;
            } else if request.user_verification_required {
                flags |= SSH_SK_USER_VERIFICATION_REQD;
            }

            let counter = self.counter.fetch_add(1, Ordering::SeqCst) + 1;

            // OpenSSH `PROTOCOL.u2f` signed blob:
            // SHA256(application) || flags (u8) || counter (u32 BE) || SHA256(message)
            let mut sk_payload = Vec::with_capacity(32 + 1 + 4 + 32);
            sk_payload.extend_from_slice(&request.application_hash);
            sk_payload.push(flags);
            sk_payload.extend_from_slice(&counter.to_be_bytes());
            sk_payload.extend_from_slice(&request.message_hash);

            let sig = self
                .signing_key
                .try_sign(&sk_payload)
                .map_err(|err| SshError::Fido2(format!("Ed25519 SK sign failed: {err}")))?;

            Ok(Fido2Assertion {
                signature: sig.as_bytes().to_vec(),
                flags,
                counter,
            })
        })
    }
}

enum Fido2SignerError {
    Send(russh::SendError),
    Ssh(SshError),
}

impl From<russh::SendError> for Fido2SignerError {
    fn from(err: russh::SendError) -> Self {
        Self::Send(err)
    }
}

impl From<Fido2SignerError> for SshError {
    fn from(err: Fido2SignerError) -> Self {
        match err {
            Fido2SignerError::Send(_) => SshError::Protocol(russh::Error::SendError),
            Fido2SignerError::Ssh(e) => e,
        }
    }
}

struct Fido2RusshSigner<'a> {
    host_id: HostId,
    cfg: &'a Fido2AuthConfig,
    tx_challenges: &'a mpsc::Sender<AuthChallenge>,
    wake: &'a Arc<dyn Fn() + Send + Sync>,
}

impl RusshSigner for Fido2RusshSigner<'_> {
    type Error = Fido2SignerError;

    async fn auth_sign(
        &mut self,
        _key: &AgentIdentity,
        _hash_alg: Option<HashAlg>,
        mut to_sign: Vec<u8>,
    ) -> Result<Vec<u8>, Self::Error> {
        let alg = self.cfg.public_key.algorithm();
        if !matches!(alg, Algorithm::SkEd25519 | Algorithm::SkEcdsaSha2NistP256) {
            return Err(Fido2SignerError::Ssh(SshError::Fido2(format!(
                "unsupported FIDO2 SSH key algorithm: {alg}"
            ))));
        }

        // Collect PIN via dedicated `AuthChallengeKind::Fido2Pin` if required and not managed by OS WebAuthn.
        let need_pin = !self.cfg.authenticator.manages_os_prompt()
            && (self.cfg.user_verification_required || self.cfg.authenticator.requires_pin());
        let pin = match (&self.cfg.pin, need_pin) {
            (Some(pre), _) => Some(pre.clone()),
            (None, true) => {
                let answer = request_challenge(
                    self.host_id,
                    AuthChallengeKind::Fido2Pin {
                        device_label: self.cfg.authenticator.label().to_owned(),
                    },
                    self.tx_challenges,
                    self.wake,
                )
                .await
                .map_err(Fido2SignerError::Ssh)?;
                match answer {
                    AuthResponse::Secret(mut secret) => {
                        Some(Fido2Pin::new(std::mem::take(&mut *secret)))
                    }
                    AuthResponse::Reject
                    | AuthResponse::Accept
                    | AuthResponse::ConfirmHostKeyOverride
                    | AuthResponse::ApproveSession => {
                        return Err(Fido2SignerError::Ssh(SshError::HandshakeCancelled));
                    }
                }
            }
            (None, false) => None,
        };

        let application_hash: [u8; 32] = Sha256::digest(self.cfg.application.as_bytes()).into();
        let message_hash: [u8; 32] = Sha256::digest(&to_sign).into();

        let request = Fido2SignRequest {
            public_key: self.cfg.public_key.clone(),
            application: self.cfg.application.clone(),
            application_hash,
            message_hash,
            message: to_sign.clone(),
            key_handle: self.cfg.key_handle.clone(),
            pin,
            user_presence_required: self.cfg.user_presence_required,
            user_verification_required: self.cfg.user_verification_required,
        };

        let assertion = if self.cfg.authenticator.runs_concurrent_touch_prompt() {
            // Run the Vard non-blocking FIDO2 touch modal concurrently with the hardware prompt
            // so touching the security key completes immediately and clicking Cancel aborts cleanly.
            let cancel_fut = request_challenge(
                self.host_id,
                AuthChallengeKind::Fido2Touch {
                    device_label: self.cfg.authenticator.label().to_owned(),
                    application: self.cfg.application.clone(),
                },
                self.tx_challenges,
                self.wake,
            );
            let mut sign_fut = self.cfg.authenticator.sign_assertion(request);
            tokio::select! {
                res = &mut sign_fut => res.map_err(Fido2SignerError::Ssh)?,
                challenge_res = cancel_fut => {
                    match challenge_res {
                        Ok(AuthResponse::Accept) => {
                            // User confirmed in UI while hardware prompt is still active; await hardware result.
                            sign_fut.await.map_err(Fido2SignerError::Ssh)?
                        }
                        _ => {
                            self.cfg.authenticator.cancel_pending();
                            return Err(Fido2SignerError::Ssh(SshError::HandshakeCancelled));
                        }
                    }
                }
            }
        } else {
            // Interactive touch-confirmation prompt via `AuthChallengeKind::Fido2Touch`.
            if self.cfg.authenticator.requires_touch_prompt() {
                let answer = request_challenge(
                    self.host_id,
                    AuthChallengeKind::Fido2Touch {
                        device_label: self.cfg.authenticator.label().to_owned(),
                        application: self.cfg.application.clone(),
                    },
                    self.tx_challenges,
                    self.wake,
                )
                .await
                .map_err(Fido2SignerError::Ssh)?;
                match answer {
                    AuthResponse::Accept | AuthResponse::Secret(_) => {}
                    AuthResponse::Reject
                    | AuthResponse::ConfirmHostKeyOverride
                    | AuthResponse::ApproveSession => {
                        self.cfg.authenticator.cancel_pending();
                        return Err(Fido2SignerError::Ssh(SshError::HandshakeCancelled));
                    }
                }
            }

            self.cfg
                .authenticator
                .sign_assertion(request)
                .await
                .map_err(Fido2SignerError::Ssh)?
        };

        if self.cfg.user_presence_required && (assertion.flags & SSH_SK_USER_PRESENCE_REQD) == 0 {
            return Err(Fido2SignerError::Ssh(SshError::Fido2(
                "FIDO2 authenticator did not assert User Presence".to_owned(),
            )));
        }
        if self.cfg.user_verification_required
            && (assertion.flags & SSH_SK_USER_VERIFICATION_REQD) == 0
        {
            return Err(Fido2SignerError::Ssh(SshError::Fido2(
                "FIDO2 authenticator did not assert User Verification".to_owned(),
            )));
        }

        append_sk_signature(&alg, &assertion, &mut to_sign).map_err(Fido2SignerError::Ssh)?;
        Ok(to_sign)
    }
}

/// Encodes an OpenSSH `PROTOCOL.u2f` SK signature blob (`string(alg || string(sig) || flags || counter)`)
/// directly onto `out`, matching `russh`'s `FuturePublicKey` `Signer` contract.
fn append_sk_signature(
    algorithm: &Algorithm,
    assertion: &Fido2Assertion,
    out: &mut Vec<u8>,
) -> Result<(), SshError> {
    let alg_name = algorithm.as_str();
    let total_len = 4usize
        .checked_add(alg_name.len())
        .and_then(|n| n.checked_add(4))
        .and_then(|n| n.checked_add(assertion.signature.len()))
        .and_then(|n| n.checked_add(5))
        .ok_or_else(|| SshError::Fido2("SK signature length overflow".to_owned()))?;
    let total_len_u32 = u32::try_from(total_len)
        .map_err(|_| SshError::Fido2("SK signature exceeds u32 length".to_owned()))?;

    total_len_u32
        .encode(out)
        .map_err(|e| SshError::Fido2(format!("encode SK sig length: {e}")))?;
    alg_name
        .encode(out)
        .map_err(|e| SshError::Fido2(format!("encode SK sig algorithm: {e}")))?;
    assertion
        .signature
        .as_slice()
        .encode(out)
        .map_err(|e| SshError::Fido2(format!("encode SK sig bytes: {e}")))?;
    assertion
        .flags
        .encode(out)
        .map_err(|e| SshError::Fido2(format!("encode SK flags: {e}")))?;
    assertion
        .counter
        .encode(out)
        .map_err(|e| SshError::Fido2(format!("encode SK counter: {e}")))?;
    Ok(())
}

/// Authenticates `handle` using a FIDO2 hardware security key over `russh`'s external-signer
/// protocol (using `authenticate_certificate_with` when an OpenSSH user certificate is attached).
pub(crate) async fn authenticate_fido2(
    handle: &mut client::Handle<VardClientHandler>,
    host_id: HostId,
    user: &str,
    cfg: &Fido2AuthConfig,
    tx_challenges: &mpsc::Sender<AuthChallenge>,
    wake: &Arc<dyn Fn() + Send + Sync>,
) -> Result<AuthResult, SshError> {
    let mut signer = Fido2RusshSigner {
        host_id,
        cfg,
        tx_challenges,
        wake,
    };
    if let Some(cert) = cfg.certificate.as_deref() {
        if cert.public_key() != cfg.public_key.key_data() {
            return Err(SshError::AuthenticationFailed(
                "SSH 用户证书与硬件安全密钥不匹配，请检查证书路径".to_owned(),
            ));
        }
        handle
            .authenticate_certificate_with(user, cert.clone(), None, &mut signer)
            .await
            .map_err(SshError::from)
    } else {
        handle
            .authenticate_publickey_with(user, cfg.public_key.clone(), None, &mut signer)
            .await
            .map_err(SshError::from)
    }
}
