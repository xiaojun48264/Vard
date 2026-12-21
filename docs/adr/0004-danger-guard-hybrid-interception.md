# Hybrid Danger Guard Interception with Alternate-Screen Layering

In an SSH PTY session, the client does not own the remote shell's line buffer, so local-only keystroke buffering misses tab completion, reverse history search (`Ctrl+R`), and remote line edits while falsely triggering inside full-screen TUIs (`vim`, `htop`). Conversely, disabling **Danger Guard** completely on the alternate screen would leave `tmux` and `screen` users unprotected on production **Hosts**. Vard therefore uses a layered hybrid strategy: on the primary screen, Enter interception inspects the current command text exposed in `RenderSnapshot` (preferring OSC 133 command zones and falling back to the cursor's logical line); on the alternate screen, Enter screen-scraping pauses by default unless OSC 133 passthrough or per-host strict mode is active, while paste and **Snippet** broadcast scanning remain enforced in all screen modes.

## Considered Options

- **Local keystroke buffer only**: Simpler to implement without VT grid metadata, but silently misses completed or recalled dangerous commands.
- **Disable Danger Guard entirely in alternate screen**: Eliminates TUI false positives, but drops protection for production `tmux` sessions.

## Consequences

- `RenderSnapshot` must expose `is_alt_screen` and `current_command_line` so `React` can evaluate `Danger Guard` synchronously before sending bytes.
- In broadcast mode, if any target **Pane** triggers `Danger Guard`, the entire broadcast is blocked behind a single confirmation dialog listing the affected **Panes** (highlighting `prod` **Environments**).
