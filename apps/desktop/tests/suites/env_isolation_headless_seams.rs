use app_kernel::{AppCommand, Environment, PaneId};
use feature_terminal_surface::{
    pane_env_badge_key, pane_frame_key, pane_header_key, pane_viewport_key,
};
use rune::{Env, Key, KeyEvent, Mods, Runtime};
use vard_desktop::tick::TickInput;
use vard_desktop::{
    DesktopApp, ENV_STATUS_CUE_KEY, ENV_WARNING_BAR_KEY, ENV_WARNING_STRIPE_KEY,
    SPLIT_H_BUTTON_KEY, WORKSPACE_BAR_KEY, on_key, view,
};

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
    assert!(
        w > 0.0 && h > 0.0,
        "element `{key}` had non-positive size: rect={rect:?}"
    );
    rect
}

fn click_key(rt: &mut Runtime<DesktopApp>, key: &str, t: &mut f64) {
    let (x, y) = rt
        .find(key)
        .unwrap_or_else(|| panic!("expected clickable element `{key}`"));
    rt.pointer_move(x, y);
    rt.pointer_down(x, y);
    rt.pointer_up(x, y);
    *t += 1.0 / 60.0;
    rt.frame(*t);
}

fn find_el_label(rt: &Runtime<DesktopApp>, key: &str) -> Option<String> {
    rt.elements()
        .into_iter()
        .find(|e| e.key.as_deref() == Some(key))
        .and_then(|e| e.label)
}

#[test]
fn headless_mixed_dev_and_prod_split_tab_toggles_warning_bar_badges_and_zero_overflow() {
    let win_w = 1040.0;
    let win_h = 680.0;
    let mut rt = Runtime::new(
        DesktopApp::new_loopback(),
        view,
        (win_w, win_h),
        Env::new(true, 1.0),
    );
    rt.on_key = Some(on_key);
    let mut t = 0.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    // Split Tab 1 horizontally into left `dev` Pane and right `prod` Pane inside the SAME Tab.
    let dev_pane = PaneId(1);
    click_key(&mut rt, SPLIT_H_BUTTON_KEY, &mut t);
    let prod_pane = rt.state.app_state.focused_pane_id().expect("prod pane");
    assert_ne!(prod_pane, dev_pane);

    rt.update(|app, _tx| {
        app.host
            .set_pane_host_profile_for_test(dev_pane, "dev-app-01", Environment::Dev);
        app.host
            .set_pane_host_profile_for_test(prod_pane, "prod-db-01", Environment::Prod);
        app.app_state
            .push_input(TickInput::Command(AppCommand::FocusPane(dev_pane)));
        app.step_tick_for_test(t);
    });
    t += 1.0 / 60.0;
    rt.frame(t);

    // 1. Focus on left `dev` Pane in mixed split Tab:
    //    - NO top warning bar (`vard-env-warning-bar`)
    //    - Status cue shows `DEV`
    //    - Both panes sit side-by-side within bounds, each showing its OWN badge (`DEV` & `PROD`).
    assert_eq!(rt.state.app_state.focused_pane_id(), Some(dev_pane));
    assert_eq!(
        rt.state.app_state.active_tokens.environment,
        Environment::Dev
    );
    assert!(
        rt.presented(ENV_WARNING_BAR_KEY).is_none(),
        "top warning bar must NOT mount while focused on dev Pane"
    );
    assert!(rt.presented(ENV_WARNING_STRIPE_KEY).is_none());

    assert_within_window(&rt, "vard-root", win_w, win_h);
    assert_within_window(&rt, WORKSPACE_BAR_KEY, win_w, win_h);
    assert_within_window(&rt, ENV_STATUS_CUE_KEY, win_w, win_h);
    let r_dev = assert_within_window(&rt, &pane_frame_key(dev_pane), win_w, win_h);
    let r_prod = assert_within_window(&rt, &pane_frame_key(prod_pane), win_w, win_h);
    assert!(
        r_dev[0] + r_dev[2] <= r_prod[0] + 1.0,
        "dev Pane must sit strictly left of prod Pane: dev={r_dev:?} prod={r_prod:?}"
    );
    assert_within_window(&rt, &pane_header_key(dev_pane), win_w, win_h);
    assert_within_window(&rt, &pane_header_key(prod_pane), win_w, win_h);
    assert_within_window(&rt, &pane_env_badge_key(dev_pane), win_w, win_h);
    assert_within_window(&rt, &pane_env_badge_key(prod_pane), win_w, win_h);

    let dev_tree_dump = format!("{:?}", rt.elements());
    assert!(
        dev_tree_dump.contains("DEV") && dev_tree_dump.contains("PROD"),
        "mixed split Tab must render both DEV and PROD per-Pane badges simultaneously"
    );
    assert_eq!(
        find_el_label(&rt, ENV_STATUS_CUE_KEY).as_deref(),
        Some("Focused environment: DEV")
    );

    // 2. Click inside right `prod` Pane viewport -> IMMEDIATELY activates `Prod` isolation:
    //    - Prominent top warning bar (`vard-env-warning-bar`) & 4pt red stripe appear ABOVE workspace bar
    //    - Status cue updates to `PROD · LIVE CAUTION`
    //    - Zero bounds overflow across every element
    click_key(&mut rt, &pane_viewport_key(prod_pane), &mut t);
    assert_eq!(rt.state.app_state.focused_pane_id(), Some(prod_pane));
    assert_eq!(
        rt.state.app_state.active_tokens.environment,
        Environment::Prod
    );

    let warn_bar_rect = assert_within_window(&rt, ENV_WARNING_BAR_KEY, win_w, win_h);
    let stripe_rect = assert_within_window(&rt, ENV_WARNING_STRIPE_KEY, win_w, win_h);
    let workspace_rect = assert_within_window(&rt, WORKSPACE_BAR_KEY, win_w, win_h);
    assert!(
        stripe_rect[1] + stripe_rect[3] <= workspace_rect[1] + 0.5,
        "top prod stripe must render above workspace bar: stripe={stripe_rect:?} bar={workspace_rect:?}"
    );
    assert!(
        warn_bar_rect[1] >= workspace_rect[1] + workspace_rect[3] - 0.5,
        "caution strip must render immediately below workspace bar: warn={warn_bar_rect:?} bar={workspace_rect:?}"
    );
    assert!(
        (stripe_rect[3] - rt.state.app_state.active_tokens.warning_stripe_height).abs() <= 0.5,
        "expected prod stripe height to match token (~2.5pt), got {stripe_rect:?}"
    );
    assert_within_window(&rt, ENV_STATUS_CUE_KEY, win_w, win_h);
    assert_within_window(&rt, &pane_frame_key(dev_pane), win_w, win_h);
    assert_within_window(&rt, &pane_frame_key(prod_pane), win_w, win_h);
    assert_within_window(&rt, &pane_env_badge_key(dev_pane), win_w, win_h);
    assert_within_window(&rt, &pane_env_badge_key(prod_pane), win_w, win_h);

    let prod_tree_dump = format!("{:?}", rt.elements());
    assert!(
        prod_tree_dump.contains("生产环境聚焦中") && prod_tree_dump.contains("prod-db-01"),
        "prod warning bar must identify 生产环境聚焦中 and focused Host prod-db-01"
    );
    assert!(
        prod_tree_dump.contains("DEV") && prod_tree_dump.contains("PROD"),
        "both per-Pane DEV and PROD badges must remain visible when prod is focused"
    );
    assert_eq!(
        find_el_label(&rt, ENV_STATUS_CUE_KEY).as_deref(),
        Some("Focused environment: PROD · 生产警示")
    );

    // 3. Click back inside left `dev` Pane viewport -> IMMEDIATELY clears top warning bar!
    click_key(&mut rt, &pane_viewport_key(dev_pane), &mut t);
    assert_eq!(rt.state.app_state.focused_pane_id(), Some(dev_pane));
    assert_eq!(
        rt.state.app_state.active_tokens.environment,
        Environment::Dev
    );
    assert!(
        rt.presented(ENV_WARNING_BAR_KEY).is_none(),
        "top warning bar must disappear immediately after returning focus to dev Pane"
    );
    assert_eq!(
        find_el_label(&rt, ENV_STATUS_CUE_KEY).as_deref(),
        Some("Focused environment: DEV")
    );

    // 4. Focus `prod` Pane again, then close `prod` Pane via `Ctrl+Shift+W` -> focus falls back to
    //    `dev` and IMMEDIATELY clears the warning bar with zero bounds overflow!
    click_key(&mut rt, &pane_viewport_key(prod_pane), &mut t);
    assert!(rt.presented(ENV_WARNING_BAR_KEY).is_some());

    rt.key(KeyEvent {
        key: Key::Text("w".to_owned()),
        mods: Mods {
            ctrl: true,
            shift: true,
            ..Mods::NONE
        },
    });
    t += 1.0 / 60.0;
    rt.frame(t);

    assert_eq!(rt.state.app_state.focused_pane_id(), Some(dev_pane));
    assert_eq!(
        rt.state.app_state.active_tokens.environment,
        Environment::Dev
    );
    assert!(
        rt.presented(ENV_WARNING_BAR_KEY).is_none(),
        "closing focused prod Pane must immediately clear top warning bar"
    );
    assert_within_window(&rt, &pane_frame_key(dev_pane), win_w, win_h);
    assert_within_window(&rt, &pane_env_badge_key(dev_pane), win_w, win_h);
}

#[test]
fn headless_staging_and_prod_render_distinct_stripes_in_light_mode_without_overflow() {
    let win_w = 960.0;
    let win_h = 620.0;
    let mut rt = Runtime::new(
        DesktopApp::new_loopback(),
        view,
        (win_w, win_h),
        Env::new(false, 1.0),
    );
    rt.on_key = Some(on_key);
    let mut t = 0.0;

    let staging_pane = PaneId(1);
    rt.update(|app, _tx| {
        app.host.set_pane_host_profile_for_test(
            staging_pane,
            "staging-api-01",
            Environment::Staging,
        );
        app.step_tick_with_dark_for_test(t, false);
    });
    rt.frame(t);

    assert_eq!(
        rt.state.app_state.active_tokens.environment,
        Environment::Staging
    );
    assert!(!rt.state.app_state.active_tokens.dark);
    assert_within_window(&rt, ENV_WARNING_BAR_KEY, win_w, win_h);
    let staging_stripe = assert_within_window(&rt, ENV_WARNING_STRIPE_KEY, win_w, win_h);
    assert_within_window(&rt, ENV_STATUS_CUE_KEY, win_w, win_h);
    assert_within_window(&rt, &pane_frame_key(staging_pane), win_w, win_h);

    // Switch same pane profile to Prod in light mode -> stripe height grows (4pt > 2pt).
    rt.update(|app, _tx| {
        app.host
            .set_pane_host_profile_for_test(staging_pane, "prod-edge-01", Environment::Prod);
        app.step_tick_with_dark_for_test(t + 0.02, false);
    });
    t += 1.0 / 60.0;
    rt.frame(t);

    assert_eq!(
        rt.state.app_state.active_tokens.environment,
        Environment::Prod
    );
    assert!(!rt.state.app_state.active_tokens.dark);
    let prod_stripe = assert_within_window(&rt, ENV_WARNING_STRIPE_KEY, win_w, win_h);
    assert!(
        prod_stripe[3] > staging_stripe[3],
        "prod warning stripe ({}) must be taller than staging ({})",
        prod_stripe[3],
        staging_stripe[3]
    );
    assert_within_window(&rt, ENV_WARNING_BAR_KEY, win_w, win_h);
    assert_within_window(&rt, ENV_STATUS_CUE_KEY, win_w, win_h);
    assert_within_window(&rt, &pane_frame_key(staging_pane), win_w, win_h);
}
