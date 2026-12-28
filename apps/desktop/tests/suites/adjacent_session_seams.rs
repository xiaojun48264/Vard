use std::path::PathBuf;
use std::time::{Duration, Instant};

use app_kernel::Environment;
use rune::{Env, Key, KeyEvent, Mods, Runtime, TextEdit};
use ssh_core::{
    ContainerExecConfig, SerialConfig, SerialDataBits, SerialFlowControl, SerialParity,
    SerialStopBits,
};
use vard_desktop::adjacent_session::{
    ADJACENT_CONTAINER_ERROR_KEY, ADJACENT_CONTAINER_TARGET_INPUT_KEY,
    ADJACENT_KIND_DOCKER_BTN_KEY, ADJACENT_KIND_K8S_BTN_KEY, ADJACENT_MODAL_KEY,
    ADJACENT_MODE_SERIAL_BTN_KEY, ADJACENT_NAMESPACE_INPUT_KEY, ADJACENT_OPEN_CONTAINER_BTN_KEY,
    ADJACENT_SERIAL_BAUD_INPUT_KEY, ADJACENT_SERIAL_ERROR_KEY, ADJACENT_SERIAL_OPEN_BTN_KEY,
    ADJACENT_SERIAL_PORT_INPUT_KEY, AdjacentSessionModalState, AdjacentSessionMode,
};
use vard_desktop::{DesktopApp, TOPBAR_ADJACENT_SESSION_BTN_KEY, on_key, view};

fn build_rt() -> Runtime<DesktopApp> {
    let mut rt = Runtime::new(
        DesktopApp::new_loopback(),
        view,
        (1140.0, 740.0),
        Env::new(true, 1.0),
    );
    rt.on_key = Some(on_key);
    rt.state.step_tick_for_test(0.0);
    rt.frame(0.0);
    rt
}

fn click_key(rt: &mut Runtime<DesktopApp>, key: &str, t: &mut f64) {
    let (x, y) = rt
        .find(key)
        .unwrap_or_else(|| panic!("expected clickable element `{key}`"));
    rt.pointer_move(x, y);
    rt.pointer_down(x, y);
    rt.pointer_up(x, y);
    *t += 1.0 / 60.0;
    rt.update(|app, _tx| {
        app.step_tick_for_test(*t);
    });
    rt.frame(*t);
    rt.settle_all();
    rt.frame(*t);
}

fn assert_within_window(rt: &Runtime<DesktopApp>, key: &str, win_w: f32, win_h: f32) -> [f32; 4] {
    let rect = rt
        .presented(key)
        .unwrap_or_else(|| panic!("expected element `{key}` in presented tree"))
        .0;
    let [x, y, w, h] = rect;
    assert!(
        x >= -0.5 && y >= -0.5 && x + w <= win_w + 0.5 && y + h <= win_h + 0.5,
        "element `{key}` overflowed window bounds: rect={rect:?}, window=({win_w}, {win_h})"
    );
    assert!(w > 0.0 && h > 0.0, "element `{key}` had non-positive size");
    rect
}

#[test]
fn adjacent_session_modal_controls_validate_and_render_within_viewport() {
    let win_w = 1140.0;
    let win_h = 740.0;
    let mut rt = build_rt();
    let mut t = 0.1;
    let initial_tabs = rt.state.app_state.workspace_layout.tabs.len();

    // Open from the topbar and verify the container form fits the default viewport.
    click_key(&mut rt, TOPBAR_ADJACENT_SESSION_BTN_KEY, &mut t);
    assert!(rt.state.app_state.shell_ui.adjacent_session.is_some());
    assert_within_window(&rt, ADJACENT_MODAL_KEY, win_w, win_h);
    assert!(rt.presented(ADJACENT_CONTAINER_TARGET_INPUT_KEY).is_some());
    assert!(rt.presented(ADJACENT_KIND_DOCKER_BTN_KEY).is_some());

    // Switching to Kubernetes reveals namespace and container name inputs.
    click_key(&mut rt, ADJACENT_KIND_K8S_BTN_KEY, &mut t);
    assert!(rt.presented(ADJACENT_NAMESPACE_INPUT_KEY).is_some());
    assert!(rt.presented(ADJACENT_KIND_DOCKER_BTN_KEY).is_some());

    // Empty container target is rejected inline without spawning a tab.
    click_key(&mut rt, ADJACENT_OPEN_CONTAINER_BTN_KEY, &mut t);
    assert!(
        rt.presented(ADJACENT_CONTAINER_ERROR_KEY).is_some(),
        "empty target must surface validation error"
    );
    assert_eq!(rt.state.app_state.workspace_layout.tabs.len(), initial_tabs);
    assert!(rt.state.app_state.shell_ui.adjacent_session.is_some());

    // Switching to the serial tab presents all serial configuration controls.
    click_key(&mut rt, ADJACENT_MODE_SERIAL_BTN_KEY, &mut t);
    assert!(rt.presented(ADJACENT_SERIAL_PORT_INPUT_KEY).is_some());
    assert!(rt.presented(ADJACENT_SERIAL_BAUD_INPUT_KEY).is_some());
    let elements = format!("{:?}", rt.elements());
    for label in [
        "5 位",
        "6 位",
        "7 位",
        "8 位",
        "无校验",
        "奇校验",
        "偶校验",
        "无流控",
        "软件 XON/XOFF",
        "硬件 RTS/CTS",
    ] {
        assert!(elements.contains(label), "missing serial option `{label}`");
    }
    assert_within_window(&rt, ADJACENT_MODAL_KEY, win_w, win_h);

    // Invalid baud rate is rejected inline and modal stays open.
    rt.update(|app, _tx| {
        app.app_state
            .shell_ui
            .adjacent_session
            .as_mut()
            .expect("modal open")
            .serial_baud_edit = TextEdit::new("not-a-number");
    });
    rt.frame(t);
    click_key(&mut rt, ADJACENT_SERIAL_OPEN_BTN_KEY, &mut t);
    assert!(rt.presented(ADJACENT_SERIAL_ERROR_KEY).is_some());
    assert_eq!(rt.state.app_state.workspace_layout.tabs.len(), initial_tabs);

    // Escape closes the modal and restores normal terminal input routing.
    rt.key(KeyEvent {
        key: Key::Escape,
        mods: Mods::NONE,
    });
    t += 0.05;
    rt.update(|app, _tx| {
        app.step_tick_for_test(t);
    });
    rt.frame(t);
    rt.settle_all();
    assert!(rt.state.app_state.shell_ui.adjacent_session.is_none());
    assert!(!rt.state.app_state.has_blocking_modal());

    // Reopen directly in Serial mode (used by headless scene setup) and verify it fits.
    rt.update(|app, _tx| {
        app.app_state.shell_ui.adjacent_session =
            Some(AdjacentSessionModalState::new(AdjacentSessionMode::Serial));
    });
    rt.frame(t);
    rt.settle_all();
    assert_within_window(&rt, ADJACENT_MODAL_KEY, win_w, win_h);
    assert!(rt.presented(ADJACENT_SERIAL_PORT_INPUT_KEY).is_some());
}

#[test]
fn container_and_serial_open_queue_off_ui_thread_and_report_errors_async() {
    let mut app = DesktopApp::new_loopback();
    let tabs_before = app.app_state.workspace_layout.tabs.len();

    // Invalid target validation happens on the background worker; the queue call returns quickly.
    let started = Instant::now();
    app.host
        .open_container_exec_tab(ContainerExecConfig {
            kind: ssh_core::ContainerExecKind::Docker,
            target: String::new(),
            command: vec!["/bin/sh".to_owned()],
            namespace: None,
            container: None,
            cols: 80,
            rows: 24,
            environment: Environment::Prod,
        })
        .expect("container open queued");
    assert!(started.elapsed() < Duration::from_millis(100));
    let outcome = loop {
        let mut results = app.host.drain_adjacent_open_results();
        if let Some(result) = results.pop() {
            break result;
        }
        assert!(started.elapsed() < Duration::from_secs(3));
        std::thread::sleep(Duration::from_millis(5));
    };
    assert!(outcome.outcome.is_err());
    assert_eq!(app.app_state.workspace_layout.tabs.len(), tabs_before);

    let started = Instant::now();
    app.host
        .open_serial_tab(SerialConfig {
            port_name: PathBuf::from("definitely-not-a-real-serial-port"),
            baud_rate: 115_200,
            data_bits: SerialDataBits::Eight,
            parity: SerialParity::None,
            stop_bits: SerialStopBits::One,
            flow_control: SerialFlowControl::None,
            environment: Environment::Prod,
        })
        .expect("serial open queued");
    assert!(started.elapsed() < Duration::from_millis(100));
    let outcome = loop {
        let mut results = app.host.drain_adjacent_open_results();
        if let Some(result) = results.pop() {
            break result;
        }
        assert!(started.elapsed() < Duration::from_secs(3));
        std::thread::sleep(Duration::from_millis(5));
    };
    assert!(outcome.outcome.is_err());
    assert_eq!(app.app_state.workspace_layout.tabs.len(), tabs_before);
}
