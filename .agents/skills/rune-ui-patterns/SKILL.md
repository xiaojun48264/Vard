---
name: rune-ui-patterns
description: >-
  Rune UI patterns and framework pitfalls for Vard Desktop. Use when editing
  views, modals, text inputs, context menus, switches, keyboard or focus
  routing, wrapping text, or animations in apps/desktop, crates/app-kit, or
  features/*.
---

# Vard Rune UI patterns

Apply these patterns when building or changing Rune views in `apps/desktop`, `crates/app-kit`, and `features/*`. Design tokens, copy rules, and layout specs live in [docs/ui-design-spec.md](../../../docs/ui-design-spec.md).

## Keyboard capture and lossless terminal input

Rune's `focus_key()` intercepts `Key::Text(" ")` (Space) and `Key::Tab` on any focused non-`TextInput` element before `AppSpec::on_key` runs.

- Mount `.on_key(on_key)` directly on the terminal viewport element.
- Keep `.on_key_capture(on_key_capture)` on `App::new(spec)` guarded by `tx.text_focused()` so native `TextInput`/`TextArea` controls keep their typing while Space, `Tab`, and `Ctrl+Space` reach the terminal without activating toolbar or sidebar buttons.
- Return `false` from `on_key` when a key is not consumed so unhandled navigation keys are not swallowed.

## Paste handler placement

`El::on_paste` only fires on the outermost root element (or modal root) when no text field has focus.

- Attach `.on_paste(...)` to the outermost wrapper returned by `view()` (around `rune_kit::root(base, overlays)`), never only to inner `base`. Mounting it on `base` breaks terminal paste whenever a `HoverCard` or overlay is present.

## Right-click context menus

Mouse secondary clicks do not trigger `.on_press(...)` in Rune.

- Bind context menus with `.on_secondary_press(|state, press, tx| ...)` and anchor them at `[press.x, press.y]` with viewport edge clamping.
- Set `.role("menu")` on the menu container so right-clicking another row on Windows switches menus cleanly.
- Size menus adaptively with `.min_w(112.0).max_w(260.0)` and `.single_line()` labels.

## Modals, rounded clipping, and scrim protection

- Attach `.modal_tx(click_outside, dismiss)` to the modal card itself. Never put `.on_press(dismiss)` on the backdrop, or clicking inside the modal closes it.
- Set `click_outside = false` on data-entry and safety confirmation modals (Host/Group Editor, Auth, Danger Guard, SFTP Diff, Delete confirmation); allow `click_outside = true` on browse/reference overlays (`Cmd+K`, Settings, SSH diagnostics, popovers).
- Clip custom modal containers with `.clip_soft(12.0)` (never `clip_soft(0.0)`) so colored headers or footers do not square off the `12px` corners.
- Center modals with a `16px` margin and place scrolling body content inside a `max_h` scroll container so short viewports never clip action buttons.
- Register every blocking modal in `AppState::has_blocking_modal()` in `apps/desktop/src/tick.rs` so Paste, IME, and pointer events cannot leak into a background terminal.

## Text inputs and focus management

- Use native `rune_kit::TextInput` / `TextArea` for every text field (including inline filters, search boxes, and rename prompts) so users get blinking cursors, selection, IME, and `.secure()` masking.
- Focus newly opened inline or modal inputs with `tx.focus_when_shown_in(KEY, "input", false)`.
- Track real input focus (not just prompt visibility) and call `tx.focus(pane_viewport_key(pane_id), false)` when clicking the terminal viewport so open inline bars never trap terminal typing.

## Flex text wrapping

A `.wrap()` text element inside a horizontal flex row or an unconstrained column overflows instead of wrapping.

- Give the parent column `.w(0.0).grow(1.0).min_w(0.0)` and give the text `.w_full().wrap()`.

## Switches, keys, and animations

- Use `app_kit::square_switch` for every boolean toggle (never instantiate raw `rune_kit::Switch` directly).
- Give every conditional or dynamic child an explicit unique `.key(...)`. Use distinct key infixes (for example `-pill-` vs `-option-`) so tree queries and prefix lookups never collide.
- Keep `SplitView` and overlay `Transition` animations enabled (avoid hardcoding `.reduced_motion(true)` or `tx.instant()` on interactive open/close). Use `tx.instant()` only when an async action needs an immediate loading repaint (such as showing the Vault unlock `Spinner` before Argon2id starts).
- In headless tests, settle animations before asserting element bounds or widths.

## 4-phase tick ordering from view callbacks

View callbacks run outside the tick loop and submit work through `app.dispatch_input(TickInput::..., tx)`.

- Never flip async `in_flight` or `pending_op` state before calling `dispatch_input(...)`. `phase_ingest` runs before `phase_react` and will see the job not yet started, falsely marking it complete. Update `in_flight` inside `phase_react` (or after confirming the host accepted the job).
