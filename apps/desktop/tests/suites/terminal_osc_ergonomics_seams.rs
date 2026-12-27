use std::sync::{Arc, Mutex};

use app_kernel::{
    AppCommand, AppEvent, Environment, HostId, Osc52ReadMode, PaneId, RedactedString,
};
use vard_desktop::{
    AppState, DesktopApp,
    host::DesktopNotifier,
    tick::{FrameCtx, TickInput, run_tick},
};
use vt_core::{PtyOutbound, VtControl, VtEffectEvent};

use super::tick_seams::FakeHost;

const PANE: PaneId = PaneId(1);

fn tick(state: &mut AppState, host: &mut FakeHost, now_secs: f64) {
    run_tick(
        state,
        host,
        &FrameCtx {
            now_secs,
            dark: true,
        },
    );
}

fn request(state: &mut AppState, host: &mut FakeHost, request_id: u64) {
    host.pending_vt_events
        .push(VtEffectEvent::ClipboardReadRequested { request_id });
    tick(state, host, 1.0);
}

fn approve(id: u64) -> TickInput {
    TickInput::Command(AppCommand::ApproveOsc52ClipboardRead { request_id: id })
}
fn result(id: u64) -> TickInput {
    TickInput::Osc52Result {
        request_id: id,
        text: Some(RedactedString::new("hello")),
    }
}
fn replies(host: &FakeHost) -> Vec<(u64, &str)> {
    host.sent_vt_controls
        .iter()
        .filter_map(|ctrl| match ctrl {
            VtControl::ReplyOsc52(reply) => Some((reply.request_id, reply.base64.as_str())),
            _ => None,
        })
        .collect()
}
fn reads(host: &FakeHost) -> Vec<u64> {
    host.events
        .iter()
        .filter_map(|ev| match ev {
            AppEvent::ReadOsc52Once { request_id } => Some(*request_id),
            _ => None,
        })
        .collect()
}

#[test]
fn production_denies_reads_by_default_and_keeps_write_policy_independent() {
    let mut state = AppState::new(PANE);
    let mut host = FakeHost::new(PANE, Environment::Prod);
    host.policy.read_policy_non_prod = Osc52ReadMode::Allow;
    request(&mut state, &mut host, 7);
    assert!(host.events.iter().any(|e| matches!(
        e,
        AppEvent::Osc52ClipboardReadBlocked {
            pane_id: PANE,
            environment: Environment::Prod
        }
    )));
    assert!(
        state
            .terminal_notice
            .as_ref()
            .unwrap()
            .message
            .contains("已拦截生产主机")
    );
    state.push_input(approve(7));
    state.push_input(result(7));
    tick(&mut state, &mut host, 1.1);
    assert!(reads(&host).is_empty() && replies(&host).is_empty());
    let write = || VtEffectEvent::ClipboardWriteRequested {
        text: "中文复制".into(),
        truncated: false,
    };
    host.pending_vt_events.push(write());
    tick(&mut state, &mut host, 1.2);
    assert!(
        host.events.iter().any(
            |e| matches!(e,AppEvent::ClipboardCopyReady{pane_id:PANE,text} if text=="中文复制")
        )
    );
    assert_eq!(
        state.terminal_notice.as_ref().unwrap().message,
        "已通过 OSC 52 复制到剪贴板"
    );
    host.policy.write_enabled = false;
    host.events.clear();
    host.pending_vt_events.push(write());
    tick(&mut state, &mut host, 1.3);
    assert!(
        host.events
            .iter()
            .any(|e| matches!(e, AppEvent::Osc52ClipboardWriteIgnored { pane_id: PANE }))
    );
    assert!(
        !host
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::ClipboardCopyReady { .. }))
    );
}

#[test]
fn explicit_consent_separates_paste_and_matches_exactly_one_clipboard_callback() {
    let mut state = AppState::new(PANE);
    let mut host = FakeHost::new(PANE, Environment::Dev);
    host.policy.read_policy_non_prod = Osc52ReadMode::Allow;
    request(&mut state, &mut host, 11);
    assert_eq!(state.osc52_consent_id(), Some(11));
    state.push_input(TickInput::Paste("manual".into()));
    state.push_input(result(11));
    tick(&mut state, &mut host, 1.1);
    assert!(reads(&host).is_empty() && replies(&host).is_empty());
    assert!(
        host.sent_pty_outbounds
            .iter()
            .any(|x| matches!(x,PtyOutbound::Bytes(bytes) if bytes.as_ref()==b"manual"))
    );
    let ordinary_count = host.sent_pty_outbounds.len();
    for input in [
        approve(10),
        approve(11),
        approve(11),
        result(10),
        result(11),
        result(11),
    ] {
        state.push_input(input);
    }
    tick(&mut state, &mut host, 1.2);
    assert_eq!(reads(&host), [11]);
    assert_eq!(replies(&host), [(11, "aGVsbG8=")]);
    assert_eq!(host.sent_pty_outbounds.len(), ordinary_count);
    assert!(state.terminal_notice.is_none());
}

#[test]
fn late_results_fail_closed_after_consent_is_invalidated() {
    for reason in [
        "focus",
        "expiry",
        "dismiss",
        "lock",
        "reconnect",
        "policy",
        "replacement",
        "environment",
        "notice",
        "disconnected",
        "oversize",
        "hidden",
        "modal",
        "no_data",
    ] {
        let mut state = AppState::new(PANE);
        let mut host = FakeHost::new(PANE, Environment::Dev);
        host.policy.read_policy_non_prod = Osc52ReadMode::Allow;
        request(&mut state, &mut host, 20);
        state.push_input(approve(20));
        tick(&mut state, &mut host, 1.0);
        assert_eq!(reads(&host), [20]);
        let mut now = 2.0;
        match reason {
            "focus" => {
                state.push_input(TickInput::WindowFocusChanged(false));
                state.push_input(TickInput::WindowFocusChanged(true));
            }
            "expiry" => now = 6.1,
            "dismiss" => state.push_input(TickInput::Command(
                AppCommand::DismissTerminalErgonomicsNotice,
            )),
            "lock" => state.push_input(TickInput::Command(AppCommand::LockVault)),
            "reconnect" => state.push_input(TickInput::Command(AppCommand::ReconnectHost {
                host_id: HostId(1),
            })),
            "policy" => host.policy.read_policy_non_prod = Osc52ReadMode::Deny,
            "replacement" => request(&mut state, &mut host, 21),
            "environment" => host.summary.environment = Environment::Staging,
            "notice" => {
                state.push_input(TickInput::Command(AppCommand::HandleOsc52ClipboardWrite {
                    pane_id: PANE,
                    text: "replacement".into(),
                    truncated: false,
                }))
            }
            "disconnected" => host.summary.connected = false,
            "hidden" => state.push_input(TickInput::SetVisible(false)),
            "modal" => state.shell_ui.settings_open = true,
            "no_data" => state.push_input(TickInput::Osc52Result {
                request_id: 20,
                text: None,
            }),
            "oversize" => state.push_input(TickInput::Osc52Result {
                request_id: 20,
                text: Some(RedactedString::new(
                    "x".repeat(vt_core::MAX_OSC52_CLIPBOARD_BYTES + 1),
                )),
            }),
            _ => unreachable!(),
        }
        state.push_input(result(20));
        state.push_input(approve(20));
        tick(&mut state, &mut host, now);
        assert!(replies(&host).is_empty(), "{reason}");
        assert!(host.sent_pty_outbounds.is_empty(), "{reason}");
        assert_eq!(reads(&host), [20], "{reason}");
    }
}

#[test]
fn command_output_copy_finishes_on_a_later_tick() {
    let mut state = AppState::new(PANE);
    let mut host = FakeHost::new(PANE, Environment::Dev);
    state.push_input(TickInput::Command(AppCommand::CopyLastCommandOutput {
        pane_id: PANE,
    }));
    tick(&mut state, &mut host, 0.0);
    assert!(
        !host
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::ClipboardCopyReady { .. }))
    );
    let reply = host
        .sent_vt_controls
        .iter()
        .find_map(|c| match c {
            VtControl::CopyLastCommandOutput { reply } => Some(reply),
            _ => None,
        })
        .unwrap();
    reply.try_send(Some("line one\n第二行".into())).unwrap();
    tick(&mut state, &mut host, 0.1);
    assert!(host.events.iter().any(
        |e| matches!(e,AppEvent::ClipboardCopyReady{pane_id:PANE,text} if text=="line one\n第二行")
    ));
}

#[derive(Default)]
struct Notifications(Mutex<Vec<String>>);
impl DesktopNotifier for Notifications {
    fn notify(&self, title: &str, body: &str) {
        self.0.lock().unwrap().push(format!("{title} {body}"));
    }
}
#[test]
fn only_long_background_commands_notify_and_never_expose_command_text() {
    let mut app = DesktopApp::new_loopback();
    let sink = Arc::new(Notifications::default());
    app.host.set_desktop_notifier_for_test(sink.clone());
    let finish = |duration_ms| {
        TickInput::Command(AppCommand::NotifyPaneCommandFinished {
            pane_id: PANE,
            exit_code: Some(0),
            duration_ms,
            command_line: Some("sensitive".into()),
        })
    };
    app.app_state.push_input(finish(30_000));
    app.app_state
        .push_input(TickInput::WindowFocusChanged(false));
    app.app_state.push_input(finish(1));
    app.step_tick_for_test(0.0);
    assert!(sink.0.lock().unwrap().is_empty());
    app.app_state.push_input(finish(30_000));
    app.step_tick_for_test(0.1);
    assert_eq!(*sink.0.lock().unwrap(), ["Vard 后台命令已完成"]);
    app.app_state.push_input(TickInput::Command(
        AppCommand::SetDesktopNotifyOnCommandFinish { enabled: false },
    ));
    app.app_state.push_input(finish(30_000));
    app.step_tick_for_test(0.2);
    assert_eq!(sink.0.lock().unwrap().len(), 1);
}

#[test]
fn settings_switches_are_reachable_and_operate_independently_in_short_window() {
    use app_kernel::VaultHost;
    use rune::{Env, Runtime};
    use vard_desktop::{
        ui_overlays::{
            SETTINGS_DESKTOP_NOTIFY_SWITCH_KEY, SETTINGS_OSC52_READ_NON_PROD_SWITCH_KEY,
            SETTINGS_OSC52_READ_PROD_SWITCH_KEY, SETTINGS_OSC52_WRITE_SWITCH_KEY,
        },
        view,
    };
    let mut app = DesktopApp::new_loopback();
    app.app_state.shell_ui.settings_open = true;
    let mut rt = Runtime::new(app, view, (1140.0, 420.0), Env::default());
    let mut t = 0.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);
    rt.settle_all();
    let [x, y, w, h] = rt.presented("settings-content-scroll").unwrap().0;
    rt.pointer_move(x + w / 2., y + h / 2.);
    rt.wheel(x + w / 2., y + h / 2., -2500.);
    t += 0.1;
    rt.frame(t);
    rt.settle_all();
    for key in [
        SETTINGS_DESKTOP_NOTIFY_SWITCH_KEY,
        SETTINGS_OSC52_WRITE_SWITCH_KEY,
        SETTINGS_OSC52_READ_NON_PROD_SWITCH_KEY,
        SETTINGS_OSC52_READ_PROD_SWITCH_KEY,
    ] {
        t += 0.1;
        rt.frame(t);
        let [left, top, width, height] = rt.presented(key).unwrap().0;
        assert!(
            left >= x && left + width <= x + w && top >= y && top + height <= y + h,
            "{key} is outside settings"
        );
        let (cx, cy) = (left + width / 2., top + height / 2.);
        rt.pointer_move(cx, cy);
        rt.pointer_down(cx, cy);
        rt.pointer_up(cx, cy);
        t += 0.1;
        rt.state.step_tick_for_test(t);
        rt.frame(t);
        rt.settle_all();
        if key == SETTINGS_OSC52_READ_NON_PROD_SWITCH_KEY {
            assert!(
                !rt.state
                    .host
                    .osc52_clipboard_policy()
                    .allows_read(Environment::Prod)
            );
        }
    }
    let policy = rt.state.host.osc52_clipboard_policy();
    assert!(!policy.write_enabled);
    assert!(policy.allows_read(Environment::Prod) && policy.allows_read(Environment::Dev));
    assert!(!rt.state.host.desktop_notify_on_command_finish());
}
