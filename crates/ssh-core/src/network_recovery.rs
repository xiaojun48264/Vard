//! Cross-platform OS sleep/wake and network route-change monitor (`ssh-core`).
//!
//! Runs on a dedicated background thread with a bounded channel and waker callback so the Rune
//! GPU UI thread never performs blocking OS/network queries (Red Line #4). The platform adapter
//! is a bounded polling detector that combines wall-clock vs monotonic skew (and timer overshoot)
//! to detect sleep/resume with a default-route local-address probe (UDP `connect` without sending
//! packets) to detect Wi-Fi / VPN route changes. Tests inject synthetic events through
//! [`NetworkRecoveryFeed::inject`] for deterministic behavior.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};

#[cfg(windows)]
use std::ffi::c_void;
#[cfg(windows)]
use std::ptr::null_mut;

#[cfg(windows)]
use windows_sys::Win32::Foundation::{HANDLE, NO_ERROR};
#[cfg(windows)]
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE, NotifyIpInterfaceChange,
};
#[cfg(windows)]
use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;
#[cfg(windows)]
use windows_sys::Win32::System::Power::{
    DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS, PowerRegisterSuspendResumeNotification,
    PowerUnregisterSuspendResumeNotification,
};
#[cfg(windows)]
use windows_sys::Win32::UI::WindowsAndMessaging::DEVICE_NOTIFY_CALLBACK;

/// Capacity of the bounded recovery-event channel shared by the watcher and injectors.
pub const NETWORK_RECOVERY_CHANNEL_CAPACITY: usize = 16;
/// Default polling cadence of the platform sleep/route watcher.
pub const DEFAULT_NETWORK_RECOVERY_POLL_INTERVAL: Duration = Duration::from_millis(500);
/// Wall-clock lead over monotonic time that indicates the machine resumed from sleep.
pub const POWER_RESUME_SKEW_THRESHOLD: Duration = Duration::from_secs(5);

/// Category of OS network/power recovery event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkRecoveryEventKind {
    /// The OS resumed from sleep/hibernate.
    PowerResume,
    /// A network interface or VPN route changed.
    NetworkChanged,
}

/// Observable OS recovery event consumed by `SessionPool` and desktop `Ingest`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkRecoveryEvent {
    pub kind: NetworkRecoveryEventKind,
    pub detail: String,
}

impl NetworkRecoveryEvent {
    pub fn power_resume() -> Self {
        Self {
            kind: NetworkRecoveryEventKind::PowerResume,
            detail: "system resumed from sleep".to_owned(),
        }
    }

    pub fn network_changed(detail: impl Into<String>) -> Self {
        Self {
            kind: NetworkRecoveryEventKind::NetworkChanged,
            detail: detail.into(),
        }
    }

    pub fn is_power_resume(&self) -> bool {
        self.kind == NetworkRecoveryEventKind::PowerResume
    }

    pub fn is_network_changed(&self) -> bool {
        self.kind == NetworkRecoveryEventKind::NetworkChanged
    }
}

/// Pure, deterministic detector turning sampled wall/monotonic time and route signature into
/// recovery events (unit-testable without real sleep or network I/O).
#[derive(Clone, Debug, Default)]
pub struct NetworkRecoveryDetector {
    last_wall: Option<Duration>,
    last_monotonic: Option<Duration>,
    last_route: Option<Option<String>>,
    initialized: bool,
}

impl NetworkRecoveryDetector {
    pub fn new() -> Self {
        Self::default()
    }

    /// Observes one sample and returns any recovery events implied by the delta from the previous
    /// sample. The first sample only establishes the baseline.
    pub fn observe(
        &mut self,
        wall: Duration,
        monotonic: Duration,
        route_signature: Option<&str>,
    ) -> Vec<NetworkRecoveryEvent> {
        let route = route_signature.map(str::to_owned);
        if !self.initialized {
            self.initialized = true;
            self.last_wall = Some(wall);
            self.last_monotonic = Some(monotonic);
            self.last_route = Some(route);
            return Vec::new();
        }
        let mut events = Vec::new();
        let wall_delta = self
            .last_wall
            .map_or(Duration::ZERO, |prev| wall.saturating_sub(prev));
        let mono_delta = self
            .last_monotonic
            .map_or(Duration::ZERO, |prev| monotonic.saturating_sub(prev));
        if wall_delta > mono_delta.saturating_add(POWER_RESUME_SKEW_THRESHOLD) {
            events.push(NetworkRecoveryEvent::power_resume());
        }
        if self.last_route.as_ref() != Some(&route) {
            let previous = self
                .last_route
                .as_ref()
                .and_then(|r| r.clone())
                .unwrap_or_else(|| "unknown".to_owned());
            let current = route.clone().unwrap_or_else(|| "unknown".to_owned());
            events.push(NetworkRecoveryEvent::network_changed(format!(
                "route {previous} -> {current}"
            )));
        }
        self.last_wall = Some(wall);
        self.last_monotonic = Some(monotonic);
        self.last_route = Some(route);
        events
    }
}

/// Receiver + injector half of the bounded recovery event channel.
pub struct NetworkRecoveryFeed {
    rx_events: Receiver<NetworkRecoveryEvent>,
    tx_events: SyncSender<NetworkRecoveryEvent>,
}

impl NetworkRecoveryFeed {
    /// Non-blocking drain used by desktop `Ingest`.
    pub fn try_recv(&self) -> Option<NetworkRecoveryEvent> {
        self.rx_events.try_recv().ok()
    }

    /// Non-blocking event injection seam (used by tests and platform adapters).
    pub fn inject(&self, event: NetworkRecoveryEvent) -> bool {
        self.tx_events.try_send(event).is_ok()
    }
}

/// Background OS sleep/wake and network-change monitor. Dropping it stops and joins the watcher
/// thread cleanly.
pub struct NetworkRecoveryMonitor {
    stop_tx: Option<SyncSender<()>>,
    stopped: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

#[cfg(windows)]
struct NativeOsNotifications {
    _context: Box<NativeNotificationContext>,
    interface_handle: HANDLE,
    power_handle: isize,
    _power_parameters: DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS,
}

#[cfg(windows)]
struct NativeNotificationContext {
    tx: SyncSender<NetworkRecoveryEvent>,
    wake: Arc<dyn Fn() + Send + Sync>,
}

#[cfg(windows)]
impl NativeOsNotifications {
    fn register(
        tx: SyncSender<NetworkRecoveryEvent>,
        wake: Arc<dyn Fn() + Send + Sync>,
    ) -> Option<Self> {
        let mut context = Box::new(NativeNotificationContext { tx, wake });
        let context_ptr = (&mut *context as *mut NativeNotificationContext).cast::<c_void>();
        let mut interface_handle: HANDLE = null_mut();
        let interface_status = unsafe {
            NotifyIpInterfaceChange(
                AF_UNSPEC,
                Some(native_interface_changed),
                context_ptr.cast_const(),
                false,
                &mut interface_handle,
            )
        };

        let mut power_parameters = DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS {
            Callback: Some(native_power_changed),
            Context: context_ptr,
        };
        let mut power_handle: *mut c_void = null_mut();
        let power_status = unsafe {
            PowerRegisterSuspendResumeNotification(
                DEVICE_NOTIFY_CALLBACK,
                (&mut power_parameters as *mut DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS).cast(),
                &mut power_handle,
            )
        };

        if interface_status != NO_ERROR && power_status != NO_ERROR {
            return None;
        }
        Some(Self {
            _context: context,
            interface_handle: if interface_status == NO_ERROR {
                interface_handle
            } else {
                null_mut()
            },
            power_handle: if power_status == NO_ERROR {
                power_handle as isize
            } else {
                0
            },
            _power_parameters: power_parameters,
        })
    }
}

#[cfg(windows)]
impl Drop for NativeOsNotifications {
    fn drop(&mut self) {
        if !self.interface_handle.is_null() {
            unsafe {
                let _ = CancelMibChangeNotify2(self.interface_handle);
            }
        }
        if self.power_handle != 0 {
            unsafe {
                let _ = PowerUnregisterSuspendResumeNotification(self.power_handle);
            }
        }
    }
}

#[cfg(windows)]
unsafe extern "system" fn native_interface_changed(
    context: *const c_void,
    _row: *const MIB_IPINTERFACE_ROW,
    _notification_type: MIB_NOTIFICATION_TYPE,
) {
    if let Some(context) = unsafe { context.cast::<NativeNotificationContext>().as_ref() }
        && context
            .tx
            .try_send(NetworkRecoveryEvent::network_changed(
                "Windows IP interface notification",
            ))
            .is_ok()
    {
        (context.wake)();
    }
}

#[cfg(windows)]
unsafe extern "system" fn native_power_changed(
    context: *const c_void,
    notification_type: u32,
    _setting: *const c_void,
) -> u32 {
    if matches!(notification_type, 0x12 | 0x07)
        && let Some(context) = unsafe { context.cast::<NativeNotificationContext>().as_ref() }
        && context
            .tx
            .try_send(NetworkRecoveryEvent::power_resume())
            .is_ok()
    {
        (context.wake)();
    }
    0
}

impl NetworkRecoveryMonitor {
    /// Spawns the platform watcher with the default polling cadence.
    pub fn spawn<W>(wake: W) -> (Self, NetworkRecoveryFeed)
    where
        W: Fn() + Send + Sync + 'static,
    {
        Self::spawn_with_interval(wake, DEFAULT_NETWORK_RECOVERY_POLL_INTERVAL)
    }

    /// Spawns the watcher with an explicit polling interval (used by tests).
    pub fn spawn_with_interval<W>(wake: W, interval: Duration) -> (Self, NetworkRecoveryFeed)
    where
        W: Fn() + Send + Sync + 'static,
    {
        let (tx_events, rx_events) = sync_channel(NETWORK_RECOVERY_CHANNEL_CAPACITY);
        let (stop_tx, stop_rx) = sync_channel::<()>(1);
        let stopped = Arc::new(AtomicBool::new(false));
        let stopped_for_thread = Arc::clone(&stopped);
        let tx_for_thread = tx_events.clone();
        let interval = interval.max(Duration::from_millis(10));
        let wake_for_thread: Arc<dyn Fn() + Send + Sync> = Arc::new(wake);

        let thread = std::thread::Builder::new()
            .name("vard-network-recovery".to_owned())
            .spawn(move || {
                #[cfg(windows)]
                let _native_notifications = NativeOsNotifications::register(
                    tx_for_thread.clone(),
                    Arc::clone(&wake_for_thread),
                );
                let mut detector = NetworkRecoveryDetector::new();
                let mut last_wall = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default();
                let mut last_monotonic = Duration::ZERO;
                let started = Instant::now();
                // Establish the baseline route signature so startup never emits a spurious event.
                let mut last_route = current_route_signature();
                let mut first = true;

                loop {
                    match stop_rx.recv_timeout(interval) {
                        Ok(()) | Err(RecvTimeoutError::Disconnected) => break,
                        Err(RecvTimeoutError::Timeout) => {}
                    }
                    if stopped_for_thread.load(Ordering::Acquire) {
                        break;
                    }
                    let now_mono = started.elapsed();
                    let now_wall = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default();
                    let route = current_route_signature();
                    let mut events = Vec::new();
                    if first {
                        // Seed the detector with the pre-loop baseline instead of the current tick.
                        let _ = detector.observe(last_wall, last_monotonic, last_route.as_deref());
                        first = false;
                    }
                    let mono_delta = now_mono.saturating_sub(last_monotonic);
                    let timer_gap =
                        mono_delta > interval.saturating_mul(4) + Duration::from_secs(1);
                    events.extend(detector.observe(now_wall, now_mono, route.as_deref()));
                    if timer_gap && !events.iter().any(NetworkRecoveryEvent::is_power_resume) {
                        events.push(NetworkRecoveryEvent::power_resume());
                    }
                    last_wall = now_wall;
                    last_monotonic = now_mono;
                    last_route = route;
                    for event in events {
                        if tx_for_thread.try_send(event).is_ok() {
                            wake_for_thread();
                        }
                    }
                }
                stopped_for_thread.store(true, Ordering::Release);
            })
            .expect("failed to spawn network recovery watcher thread");

        (
            Self {
                stop_tx: Some(stop_tx),
                stopped,
                thread: Some(thread),
            },
            NetworkRecoveryFeed {
                rx_events,
                tx_events,
            },
        )
    }

    /// Returns `true` once the watcher thread has exited.
    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }
}

impl Drop for NetworkRecoveryMonitor {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Release);
        if let Some(stop_tx) = self.stop_tx.take() {
            let _ = stop_tx.try_send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Samples the current default-route local address without sending any packets.
///
/// A UDP socket `connect` only resolves the local interface/route chosen by the OS; Wi-Fi/VPN
/// switches change the returned local IP (or turn it offline), providing a portable route-change
/// signature with zero external dependencies.
fn current_route_signature() -> Option<String> {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    match socket.connect("1.1.1.1:53") {
        Ok(()) => Some(match socket.local_addr() {
            Ok(addr) if !addr.ip().is_unspecified() => addr.ip().to_string(),
            _ => "offline".to_owned(),
        }),
        Err(_) => Some("offline".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detector_emits_power_resume_on_wall_clock_skew_and_route_changes_only_on_change() {
        let mut detector = NetworkRecoveryDetector::new();
        assert!(
            detector
                .observe(
                    Duration::from_secs(100),
                    Duration::from_secs(10),
                    Some("10.0.0.2:1234")
                )
                .is_empty()
        );
        // Normal tick: no events.
        assert!(
            detector
                .observe(
                    Duration::from_secs(101),
                    Duration::from_secs(11),
                    Some("10.0.0.2:1234")
                )
                .is_empty()
        );
        // Wall clock jumped 60s while monotonic only advanced 1s -> sleep/resume.
        let events = detector.observe(
            Duration::from_secs(161),
            Duration::from_secs(12),
            Some("10.0.0.2:1234"),
        );
        assert_eq!(events.len(), 1);
        assert!(events[0].is_power_resume());

        // Route signature changed (Wi-Fi -> VPN) -> network change event.
        let events = detector.observe(
            Duration::from_secs(162),
            Duration::from_secs(13),
            Some("10.8.0.5:1234"),
        );
        assert_eq!(events.len(), 1);
        assert!(events[0].is_network_changed());
    }
}
