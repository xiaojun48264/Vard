use app_kernel::{
    AiSelectionMode, AppCommand, AppEvent, PaneId, SelectionExtractPurpose, TerminalHost,
};
use feature_terminal_surface::{
    AI_SELECTION_ATTACH_BTN_KEY, AI_SELECTION_EXPLAIN_BTN_KEY, AI_SELECTION_FIX_BTN_KEY,
    AI_SELECTION_POPOVER_KEY, AiSelectionPopoverAction, MAX_AI_SELECTION_RESPONSE_CHARS,
    TerminalSurfaceState,
};
use vt_core::GridPos;

#[derive(Default)]
struct FakeTerminalHost {
    commands: Vec<AppCommand>,
    events: Vec<AppEvent>,
}

impl TerminalHost for FakeTerminalHost {
    fn take_dirty_snapshot(&mut self, _pane_id: PaneId) -> Option<vt_core::RenderSnapshot> {
        None
    }

    fn drain_vt_events(&mut self, _pane_id: PaneId) -> Vec<vt_core::VtEffectEvent> {
        Vec::new()
    }

    fn push_command(&mut self, cmd: AppCommand) {
        self.commands.push(cmd);
    }

    fn emit_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

#[test]
fn selection_popover_actions_emit_extraction_and_track_inline_state() {
    let pane = PaneId(7);
    let mut surface = TerminalSurfaceState::new(pane);
    let mut host = FakeTerminalHost::default();
    assert!(!surface.ai_popover_visible());

    surface.set_selection_for_scene(GridPos { row: 2, col: 0 }, GridPos { row: 2, col: 12 });
    assert!(surface.ai_popover_visible());

    assert!(surface.react_ai_selection_action(AiSelectionPopoverAction::Explain, &mut host));
    assert_eq!(
        surface.ai_popover_state().active_mode,
        Some(AiSelectionMode::Explain)
    );
    assert!(surface.ai_popover_state().loading);
    assert!(matches!(
        host.commands.pop(),
        Some(AppCommand::ExtractSelection {
            pane_id,
            purpose: SelectionExtractPurpose::AiExplain,
            ..
        }) if pane_id == pane
    ));

    assert!(surface.react_ai_selection_action(AiSelectionPopoverAction::Fix, &mut host));
    assert_eq!(
        surface.ai_popover_state().active_mode,
        Some(AiSelectionMode::Fix)
    );
    assert!(matches!(
        host.commands.pop(),
        Some(AppCommand::ExtractSelection {
            purpose: SelectionExtractPurpose::AiFix,
            ..
        })
    ));

    assert!(
        surface.react_ai_selection_action(AiSelectionPopoverAction::AttachToAssistant, &mut host)
    );
    assert!(matches!(
        host.commands.pop(),
        Some(AppCommand::ExtractSelection {
            purpose: SelectionExtractPurpose::AiAttachToAssistant,
            ..
        })
    ));

    surface.ai_popover_begin_request(AiSelectionMode::Fix);
    assert!(surface.ai_popover_push_delta("请先检查配置"));
    assert_eq!(surface.ai_popover_state().response, "请先检查配置");
    surface.ai_popover_set_redacted(true);
    surface.ai_popover_finish(true, vec!["sudo nginx -t".to_owned()], false);
    let state = surface.ai_popover_state();
    assert!(!state.loading);
    assert!(state.done);
    assert!(state.redacted);
    assert_eq!(state.commands, vec!["sudo nginx -t".to_owned()]);

    // Dismiss keeps selection but hides the popover.
    assert!(surface.react_ai_selection_action(AiSelectionPopoverAction::Close, &mut host));
    assert!(!surface.ai_popover_visible());
    assert!(surface.has_selection());

    // Clearing selection resets the popover state and shows it again for a new selection.
    assert!(surface.clear_selection());
    assert!(!surface.ai_popover_visible());
    surface.set_selection_for_scene(GridPos { row: 1, col: 0 }, GridPos { row: 1, col: 4 });
    assert!(surface.ai_popover_visible());
    assert!(surface.ai_popover_state().active_mode.is_none());
}

#[test]
fn selection_popover_response_is_bounded_and_failure_sets_error() {
    let mut surface = TerminalSurfaceState::new(PaneId(1));
    surface.set_selection_for_scene(GridPos { row: 1, col: 0 }, GridPos { row: 1, col: 4 });
    surface.ai_popover_begin_request(AiSelectionMode::Explain);
    let big = "a".repeat(MAX_AI_SELECTION_RESPONSE_CHARS + 100);
    surface.ai_popover_push_delta(&big);
    assert_eq!(
        surface.ai_popover_state().response.len(),
        MAX_AI_SELECTION_RESPONSE_CHARS
    );
    assert!(surface.ai_popover_state().truncated);
    surface.ai_popover_fail("请求超时");
    let state = surface.ai_popover_state();
    assert!(!state.loading);
    assert_eq!(state.error.as_deref(), Some("请求超时"));
    // Public key constants are stable for headless UI assertions.
    assert_eq!(AI_SELECTION_POPOVER_KEY, "terminal-ai-selection-popover");
    assert_eq!(
        AI_SELECTION_EXPLAIN_BTN_KEY,
        "terminal-ai-selection-explain-btn"
    );
    assert_eq!(AI_SELECTION_FIX_BTN_KEY, "terminal-ai-selection-fix-btn");
    assert_eq!(
        AI_SELECTION_ATTACH_BTN_KEY,
        "terminal-ai-selection-attach-btn"
    );
}
