//! Raw C ABI bindings and safe `!Send + !Sync` RAII wrappers for prebuilt `libghostty-vt 1.1.0`.
//!
//! Per ADR-0001, none of the wrapper types implement `Send` or `Sync` (`PhantomData<*const ()>`
//! guarantees thread confinement at compile time with zero `unsafe impl Send` / `unsafe impl Sync`).

use std::ffi::{c_char, c_int, c_void};
use std::marker::PhantomData;
use std::ptr;

use bytes::Bytes;

use crate::{
    Cell, CellStyle, CellWidth, CursorShape, CursorSnapshot, GridPos, MouseEncodingFormat,
    MouseModeState, MouseTrackingMode, RenderSnapshot, Rgb, UnderlineStyle, ViewportGrid,
    ViewportRow,
};

// ---- Result codes (types.h) ----
pub const GHOSTTY_SUCCESS: c_int = 0;
pub const GHOSTTY_OUT_OF_SPACE: c_int = -3;
pub const GHOSTTY_NO_VALUE: c_int = -4;

// ---- Terminal options (terminal.h) ----
pub const GHOSTTY_TERMINAL_OPT_USERDATA: c_int = 1;
pub const GHOSTTY_TERMINAL_OPT_WRITE_PTY: c_int = 2;
pub const GHOSTTY_TERMINAL_OPT_BELL: c_int = 3;
pub const GHOSTTY_TERMINAL_OPT_TITLE_CHANGED: c_int = 6;
pub const GHOSTTY_TERMINAL_OPT_DEVICE_ATTRIBUTES: c_int = 9;
pub const GHOSTTY_TERMINAL_OPT_COLOR_FOREGROUND: c_int = 12;
pub const GHOSTTY_TERMINAL_OPT_COLOR_BACKGROUND: c_int = 13;
pub const GHOSTTY_TERMINAL_OPT_COLOR_CURSOR: c_int = 14;
pub const GHOSTTY_TERMINAL_OPT_COLOR_PALETTE: c_int = 15;
pub const GHOSTTY_TERMINAL_OPT_DEFAULT_CURSOR_STYLE: c_int = 23;
pub const GHOSTTY_TERMINAL_OPT_DEFAULT_CURSOR_BLINK: c_int = 24;
pub const GHOSTTY_TERMINAL_OPT_PWD_CHANGED: c_int = 26;
pub const GHOSTTY_TERMINAL_OPT_CLIPBOARD_WRITE: c_int = 27;
pub const GHOSTTY_TERMINAL_OPT_CLIPBOARD_READ: c_int = 39;
pub const GHOSTTY_TERMINAL_OPT_CLIPBOARD_WRITE_MAX_BYTES: c_int = 40;
pub const GHOSTTY_TERMINAL_OPT_SEMANTIC_PROMPT: c_int = 43;
pub const GHOSTTY_TERMINAL_OPT_RESET: c_int = 44;

// ---- Clipboard write/read result codes (terminal.h) ----
pub const GHOSTTY_CLIPBOARD_WRITE_RESULT_SUCCESS: c_int = 0;
pub const GHOSTTY_CLIPBOARD_READ_RESULT_DENIED: c_int = 1;

// ---- Semantic prompt kinds (terminal.h) ----
pub const GHOSTTY_SEMANTIC_PROMPT_PROMPT_START: c_int = 1;
pub const GHOSTTY_SEMANTIC_PROMPT_OUTPUT_START: c_int = 3;
pub const GHOSTTY_SEMANTIC_PROMPT_COMMAND_END: c_int = 4;

// ---- Terminal data queries (terminal.h) ----
pub const GHOSTTY_TERMINAL_DATA_COLS: c_int = 1;
pub const GHOSTTY_TERMINAL_DATA_ROWS: c_int = 2;
pub const GHOSTTY_TERMINAL_DATA_CURSOR_X: c_int = 3;
pub const GHOSTTY_TERMINAL_DATA_CURSOR_Y: c_int = 4;
pub const GHOSTTY_TERMINAL_DATA_ACTIVE_SCREEN: c_int = 6;
pub const GHOSTTY_TERMINAL_DATA_SCROLLBAR: c_int = 9;
pub const GHOSTTY_TERMINAL_DATA_TITLE: c_int = 12;
pub const GHOSTTY_TERMINAL_DATA_PWD: c_int = 13;
pub const GHOSTTY_TERMINAL_DATA_SCROLLBACK_ROWS: c_int = 15;
pub const GHOSTTY_TERMINAL_DATA_MODE: c_int = 37;

pub const GHOSTTY_TERMINAL_SCREEN_ALTERNATE: c_int = 1;

// Packed DEC private modes (bit 15 = 0 for DEC private modes, modes.h).
const GHOSTTY_MODE_MOUSE_EVENT_X10: u16 = 9;
const GHOSTTY_MODE_MOUSE_EVENT_NORMAL: u16 = 1000;
const GHOSTTY_MODE_MOUSE_EVENT_BUTTON: u16 = 1002;
const GHOSTTY_MODE_MOUSE_EVENT_ANY: u16 = 1003;
const GHOSTTY_MODE_MOUSE_FORMAT_SGR: u16 = 1006;
const GHOSTTY_MODE_MOUSE_ALTERNATE_SCROLL: u16 = 1007;
const GHOSTTY_MODE_BRACKETED_PASTE: u16 = 2004;

// ---- Point & Formatter constants (point.h, formatter.h, types.h) ----
pub const GHOSTTY_POINT_TAG_ACTIVE: c_int = 0;
pub const GHOSTTY_POINT_TAG_SCREEN: c_int = 2;

pub const GHOSTTY_FORMATTER_FORMAT_PLAIN: c_int = 0;
pub const GHOSTTY_FORMATTER_OPT_EMIT: c_int = 1;
pub const GHOSTTY_FORMATTER_OPT_UNWRAP: c_int = 2;
pub const GHOSTTY_FORMATTER_OPT_TRIM: c_int = 3;
pub const GHOSTTY_FORMATTER_OPT_SELECTION: c_int = 4;

// ---- Scroll viewport tags (terminal.h) ----
pub const GHOSTTY_TERMINAL_SCROLL_VIEWPORT_BOTTOM: c_int = 1;
pub const GHOSTTY_TERMINAL_SCROLL_VIEWPORT_ROW: c_int = 3;
pub const GHOSTTY_TERMINAL_SCROLL_VIEWPORT_DELTA_PROMPT: c_int = 4;

// ---- Render state data queries (render.h) ----
pub const GHOSTTY_RENDER_STATE_DATA_COLS: c_int = 1;
pub const GHOSTTY_RENDER_STATE_DATA_ROWS: c_int = 2;
pub const GHOSTTY_RENDER_STATE_DATA_DIRTY: c_int = 3;
pub const GHOSTTY_RENDER_STATE_DATA_ROW_ITERATOR: c_int = 4;
pub const GHOSTTY_RENDER_STATE_DATA_CURSOR: c_int = 18;
pub const GHOSTTY_RENDER_STATE_DATA_COLORS: c_int = 19;

pub const GHOSTTY_RENDER_STATE_DIRTY_FALSE: c_int = 0;
pub const GHOSTTY_RENDER_STATE_DIRTY_FULL: c_int = 2;

// ---- Render state row data (render.h) ----
pub const GHOSTTY_RENDER_STATE_ROW_DATA_DIRTY: c_int = 1;
pub const GHOSTTY_RENDER_STATE_ROW_DATA_RAW: c_int = 2;
pub const GHOSTTY_RENDER_STATE_ROW_DATA_CELLS: c_int = 3;

// ---- Render state row cells data (render.h) ----
pub const GHOSTTY_RENDER_STATE_ROW_CELLS_DATA_RAW: c_int = 1;
pub const GHOSTTY_RENDER_STATE_ROW_CELLS_DATA_STYLE: c_int = 2;
pub const GHOSTTY_RENDER_STATE_ROW_CELLS_DATA_BG_COLOR: c_int = 5;
pub const GHOSTTY_RENDER_STATE_ROW_CELLS_DATA_FG_COLOR: c_int = 6;
pub const GHOSTTY_RENDER_STATE_ROW_CELLS_DATA_GRAPHEMES_UTF8: c_int = 9;

// ---- Screen cell / row data (screen.h) ----
pub const GHOSTTY_CELL_DATA_WIDE: c_int = 3;
pub const GHOSTTY_CELL_DATA_SEMANTIC_CONTENT: c_int = 9;

pub const GHOSTTY_CELL_WIDE_NARROW: c_int = 0;
pub const GHOSTTY_CELL_WIDE_WIDE: c_int = 1;
pub const GHOSTTY_CELL_WIDE_SPACER_TAIL: c_int = 2;
pub const GHOSTTY_CELL_WIDE_SPACER_HEAD: c_int = 3;

pub const GHOSTTY_CELL_SEMANTIC_INPUT: c_int = 1;
pub const GHOSTTY_CELL_SEMANTIC_PROMPT: c_int = 2;

pub const GHOSTTY_ROW_DATA_WRAP: c_int = 1;
pub const GHOSTTY_ROW_DATA_WRAP_CONTINUATION: c_int = 2;

// ---- Style flags (style.h) ----
const GHOSTTY_STYLE_FLAG_BOLD: u16 = 1 << 0;
const GHOSTTY_STYLE_FLAG_ITALIC: u16 = 1 << 1;
const GHOSTTY_STYLE_FLAG_FAINT: u16 = 1 << 2;
const GHOSTTY_STYLE_FLAG_INVERSE: u16 = 1 << 4;
const GHOSTTY_STYLE_FLAG_INVISIBLE: u16 = 1 << 5;
const GHOSTTY_STYLE_FLAG_STRIKETHROUGH: u16 = 1 << 6;
const GHOSTTY_STYLE_UNDERLINE_SHIFT: u16 = 8;
const GHOSTTY_STYLE_UNDERLINE_MASK: u16 = 0x7 << GHOSTTY_STYLE_UNDERLINE_SHIFT;

// ---- Cursor styles (types.h) ----
const GHOSTTY_CURSOR_STYLE_BAR: c_int = 0;
const GHOSTTY_CURSOR_STYLE_BLOCK: c_int = 1;
const GHOSTTY_CURSOR_STYLE_UNDERLINE: c_int = 2;
const GHOSTTY_CURSOR_STYLE_BLOCK_HOLLOW: c_int = 3;

// ---- DA1/DA2 defaults (device.h) ----
const GHOSTTY_DA_CONFORMANCE_VT220: u16 = 62;
const GHOSTTY_DA_FEATURE_ANSI_COLOR: u16 = 22;
const GHOSTTY_DA_DEVICE_TYPE_VT220: u16 = 1;

#[repr(C)]
pub struct GhosttyTerminalImpl {
    _private: [u8; 0],
}
pub type GhosttyTerminalRaw = *mut GhosttyTerminalImpl;

#[repr(C)]
pub struct GhosttyRenderStateImpl {
    _private: [u8; 0],
}
pub type GhosttyRenderStateRaw = *mut GhosttyRenderStateImpl;

#[repr(C)]
pub struct GhosttyRowIteratorImpl {
    _private: [u8; 0],
}
pub type GhosttyRowIteratorRaw = *mut GhosttyRowIteratorImpl;

#[repr(C)]
pub struct GhosttyRowCellsImpl {
    _private: [u8; 0],
}
pub type GhosttyRowCellsRaw = *mut GhosttyRowCellsImpl;

#[repr(C)]
pub struct GhosttyFormatterImpl {
    _private: [u8; 0],
}
pub type GhosttyFormatterRaw = *mut GhosttyFormatterImpl;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct GhosttyPointCoordinate {
    pub x: u16,
    pub y: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub union GhosttyPointValue {
    pub coordinate: GhosttyPointCoordinate,
    pub _padding: [u64; 2],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GhosttyPoint {
    pub tag: c_int,
    pub value: GhosttyPointValue,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GhosttyGridRef {
    pub node: *mut c_void,
    pub x: u16,
    pub y: u16,
}

impl Default for GhosttyGridRef {
    fn default() -> Self {
        Self {
            node: ptr::null_mut(),
            x: 0,
            y: 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct GhosttySelection {
    pub start: GhosttyGridRef,
    pub end: GhosttyGridRef,
    pub rectangle: bool,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GhosttyTerminalModeConfig {
    pub mode: u16,
    pub value: bool,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct GhosttyColorRgb {
    pub r: u8,
    pub g: u8,
    pub b: u8,
}

impl From<Rgb> for GhosttyColorRgb {
    fn from(c: Rgb) -> Self {
        Self {
            r: c.r,
            g: c.g,
            b: c.b,
        }
    }
}

impl From<GhosttyColorRgb> for Rgb {
    fn from(c: GhosttyColorRgb) -> Self {
        Self {
            r: c.r,
            g: c.g,
            b: c.b,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct GhosttyString {
    pub ptr: *const u8,
    pub len: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GhosttyTerminalSemanticPrompt {
    pub kind: c_int,
    pub prompt_kind: c_int,
    pub has_exit_code: bool,
    pub exit_code: i32,
    pub command: GhosttyString,
    pub error: GhosttyString,
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(std::mem::size_of::<GhosttyTerminalSemanticPrompt>() == 48);

pub type GhosttyTerminalSemanticPromptFn = unsafe extern "C" fn(
    terminal: GhosttyTerminalRaw,
    userdata: *mut c_void,
    event: *const GhosttyTerminalSemanticPrompt,
);

pub type GhosttyTerminalResetFn =
    unsafe extern "C" fn(terminal: GhosttyTerminalRaw, userdata: *mut c_void);

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct GhosttyClipboardContent {
    pub mime: GhosttyString,
    pub data: GhosttyString,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GhosttyClipboardWriteReply {
    pub size: usize,
    pub result: c_int,
    pub remember: bool,
}

impl GhosttyClipboardWriteReply {
    pub const fn new(result: c_int) -> Self {
        Self {
            size: size_of::<Self>(),
            result,
            remember: false,
        }
    }
}

pub type GhosttyClipboardWriteReplyFn = unsafe extern "C" fn(
    write: *const GhosttyClipboardWrite,
    reply: *const GhosttyClipboardWriteReply,
);

#[repr(C)]
pub struct GhosttyClipboardWrite {
    pub location: c_int,
    pub contents: *const GhosttyClipboardContent,
    pub contents_len: usize,
    pub name: GhosttyString,
    pub granted: bool,
    pub can_remember: bool,
    pub ctx: *const c_void,
    pub reply: Option<GhosttyClipboardWriteReplyFn>,
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(std::mem::size_of::<GhosttyClipboardWrite>() == 64);

pub type GhosttyTerminalClipboardWriteFn = unsafe extern "C" fn(
    terminal: GhosttyTerminalRaw,
    userdata: *mut c_void,
    write: *const GhosttyClipboardWrite,
);

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GhosttyClipboardReadReply {
    pub size: usize,
    pub result: c_int,
    pub contents: *const GhosttyClipboardContent,
    pub contents_len: usize,
    pub available: *const GhosttyString,
    pub available_len: usize,
    pub remember: bool,
}

impl GhosttyClipboardReadReply {
    pub const fn denied() -> Self {
        Self {
            size: size_of::<Self>(),
            result: GHOSTTY_CLIPBOARD_READ_RESULT_DENIED,
            contents: ptr::null(),
            contents_len: 0,
            available: ptr::null(),
            available_len: 0,
            remember: false,
        }
    }
}

pub type GhosttyClipboardReadReplyFn = unsafe extern "C" fn(
    read: *const GhosttyClipboardRead,
    reply: *const GhosttyClipboardReadReply,
);

#[repr(C)]
pub struct GhosttyClipboardRead {
    pub location: c_int,
    pub mimes: *const GhosttyString,
    pub mimes_len: usize,
    pub list: bool,
    pub name: GhosttyString,
    pub granted: bool,
    pub can_remember: bool,
    pub ctx: *const c_void,
    pub reply: Option<GhosttyClipboardReadReplyFn>,
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(std::mem::size_of::<GhosttyClipboardRead>() == 72);

pub type GhosttyTerminalClipboardReadFn = unsafe extern "C" fn(
    terminal: GhosttyTerminalRaw,
    userdata: *mut c_void,
    read: *const GhosttyClipboardRead,
);

#[repr(C)]
pub struct GhosttyBuffer {
    pub ptr: *mut u8,
    pub cap: usize,
    pub len: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub union GhosttyStyleColorValue {
    pub palette: u8,
    pub rgb: GhosttyColorRgb,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GhosttyStyleColor {
    pub tag: u8,
    pub value: GhosttyStyleColorValue,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GhosttyStyle {
    pub fg_color: GhosttyStyleColor,
    pub bg_color: GhosttyStyleColor,
    pub underline_color: GhosttyStyleColor,
    pub flags: u16,
    pub reserved: u16,
}

impl Default for GhosttyStyle {
    fn default() -> Self {
        let none = GhosttyStyleColor {
            tag: 0,
            value: GhosttyStyleColorValue {
                rgb: GhosttyColorRgb::default(),
            },
        };
        Self {
            fg_color: none,
            bg_color: none,
            underline_color: none,
            flags: 0,
            reserved: 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct GhosttyTerminalScrollbar {
    pub total: u64,
    pub offset: u64,
    pub len: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub union GhosttyTerminalScrollViewportValue {
    pub delta: isize,
    pub row: usize,
    pub delta_prompt: isize,
    pub _padding: [u64; 2],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GhosttyTerminalScrollViewport {
    pub tag: c_int,
    pub value: GhosttyTerminalScrollViewportValue,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GhosttyRenderStateCursor {
    pub size: usize,
    pub viewport_has_value: bool,
    pub viewport_x: u16,
    pub viewport_y: u16,
    pub wide_tail: bool,
    pub visible: bool,
    pub blinking: bool,
    pub password_input: bool,
    pub visual_style: c_int,
}

impl Default for GhosttyRenderStateCursor {
    fn default() -> Self {
        Self {
            size: size_of::<Self>(),
            viewport_has_value: false,
            viewport_x: 0,
            viewport_y: 0,
            wide_tail: false,
            visible: true,
            blinking: false,
            password_input: false,
            visual_style: GHOSTTY_CURSOR_STYLE_BLOCK,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GhosttyRenderStateColors {
    pub size: usize,
    pub background: GhosttyColorRgb,
    pub foreground: GhosttyColorRgb,
    pub cursor: GhosttyColorRgb,
    pub cursor_has_value: bool,
    pub palette: [GhosttyColorRgb; 256],
}

impl Default for GhosttyRenderStateColors {
    fn default() -> Self {
        Self {
            size: size_of::<Self>(),
            background: GhosttyColorRgb::default(),
            foreground: GhosttyColorRgb::default(),
            cursor: GhosttyColorRgb::default(),
            cursor_has_value: false,
            palette: [GhosttyColorRgb::default(); 256],
        }
    }
}

#[repr(C)]
pub struct GhosttyDeviceAttributesPrimary {
    pub conformance_level: u16,
    pub features: [u16; 64],
    pub num_features: usize,
}

#[repr(C)]
pub struct GhosttyDeviceAttributesSecondary {
    pub device_type: u16,
    pub firmware_version: u16,
    pub rom_cartridge: u16,
}

#[repr(C)]
pub struct GhosttyDeviceAttributesTertiary {
    pub unit_id: u32,
}

#[repr(C)]
pub struct GhosttyDeviceAttributes {
    pub primary: GhosttyDeviceAttributesPrimary,
    pub secondary: GhosttyDeviceAttributesSecondary,
    pub tertiary: GhosttyDeviceAttributesTertiary,
}

pub type GhosttyTerminalWritePtyFn =
    unsafe extern "C" fn(GhosttyTerminalRaw, *mut c_void, *const u8, usize);
pub type GhosttyTerminalBellFn = unsafe extern "C" fn(GhosttyTerminalRaw, *mut c_void);
pub type GhosttyTerminalTitleChangedFn = unsafe extern "C" fn(GhosttyTerminalRaw, *mut c_void);
pub type GhosttyTerminalPwdChangedFn = unsafe extern "C" fn(GhosttyTerminalRaw, *mut c_void);

unsafe extern "C" {
    pub fn ghostty_terminal_new(
        allocator: *const c_void,
        terminal: *mut GhosttyTerminalRaw,
        cols: u16,
        rows: u16,
    ) -> c_int;
    pub fn ghostty_terminal_free(terminal: GhosttyTerminalRaw);
    pub fn ghostty_terminal_resize(
        terminal: GhosttyTerminalRaw,
        cols: u16,
        rows: u16,
        cell_width_px: u32,
        cell_height_px: u32,
    ) -> c_int;
    pub fn ghostty_terminal_set(
        terminal: GhosttyTerminalRaw,
        option: c_int,
        value: *const c_void,
    ) -> c_int;
    pub fn ghostty_terminal_get(
        terminal: GhosttyTerminalRaw,
        data: c_int,
        out: *mut c_void,
    ) -> c_int;
    pub fn ghostty_terminal_vt_write(terminal: GhosttyTerminalRaw, data: *const u8, len: usize);
    pub fn ghostty_terminal_scroll_viewport(
        terminal: GhosttyTerminalRaw,
        behavior: GhosttyTerminalScrollViewport,
    ) -> c_int;

    pub fn ghostty_render_state_new(
        allocator: *const c_void,
        state: *mut GhosttyRenderStateRaw,
    ) -> c_int;
    pub fn ghostty_render_state_free(state: GhosttyRenderStateRaw);
    pub fn ghostty_render_state_update(
        state: GhosttyRenderStateRaw,
        terminal: GhosttyTerminalRaw,
    ) -> c_int;
    pub fn ghostty_render_state_clean(state: GhosttyRenderStateRaw) -> c_int;
    pub fn ghostty_render_state_get(
        state: GhosttyRenderStateRaw,
        data: c_int,
        out: *mut c_void,
    ) -> c_int;

    pub fn ghostty_render_state_row_iterator_new(
        allocator: *const c_void,
        out_iterator: *mut GhosttyRowIteratorRaw,
    ) -> c_int;
    pub fn ghostty_render_state_row_iterator_free(iterator: GhosttyRowIteratorRaw);
    pub fn ghostty_render_state_row_iterator_next(iterator: GhosttyRowIteratorRaw) -> bool;
    pub fn ghostty_render_state_row_get(
        iterator: GhosttyRowIteratorRaw,
        data: c_int,
        out: *mut c_void,
    ) -> c_int;

    pub fn ghostty_render_state_row_cells_new(
        allocator: *const c_void,
        out_cells: *mut GhosttyRowCellsRaw,
    ) -> c_int;
    pub fn ghostty_render_state_row_cells_free(cells: GhosttyRowCellsRaw);
    pub fn ghostty_render_state_row_cells_next(cells: GhosttyRowCellsRaw) -> bool;
    pub fn ghostty_render_state_row_cells_get(
        cells: GhosttyRowCellsRaw,
        data: c_int,
        out: *mut c_void,
    ) -> c_int;

    pub fn ghostty_cell_get(cell: u64, data: c_int, out: *mut c_void) -> c_int;
    pub fn ghostty_row_get(row: u64, data: c_int, out: *mut c_void) -> c_int;

    pub fn ghostty_terminal_grid_ref(
        terminal: GhosttyTerminalRaw,
        point: GhosttyPoint,
        out_ref: *mut GhosttyGridRef,
    ) -> c_int;
    pub fn ghostty_grid_ref_row(grid_ref: *const GhosttyGridRef, out_row: *mut u64) -> c_int;

    pub fn ghostty_formatter_terminal_new(
        allocator: *const c_void,
        formatter: *mut GhosttyFormatterRaw,
        terminal: GhosttyTerminalRaw,
    ) -> c_int;
    pub fn ghostty_formatter_set(
        formatter: GhosttyFormatterRaw,
        option: c_int,
        value: *const c_void,
    ) -> c_int;
    pub fn ghostty_formatter_format_buf(
        formatter: GhosttyFormatterRaw,
        buf: *mut u8,
        buf_len: usize,
        out_written: *mut usize,
    ) -> c_int;
    pub fn ghostty_formatter_free(formatter: GhosttyFormatterRaw);

    pub fn ghostty_paste_is_safe(data: *const c_char, len: usize) -> bool;
    pub fn ghostty_paste_encode(
        data: *mut c_char,
        data_len: usize,
        bracketed: bool,
        buf: *mut u8,
        buf_len: usize,
        out_written: *mut usize,
    ) -> c_int;
}

/// Returns `true` if `text` contains no line terminators (`\r`, `\n`) and no bracketed-paste end
/// escape sequence (`\x1b[201~`), matching `libghostty-vt`'s `ghostty_paste_is_safe`.
pub fn is_paste_safe(text: &str) -> bool {
    // SAFETY: `ghostty_paste_is_safe` is a stateless pure utility taking a borrowed byte slice.
    unsafe { ghostty_paste_is_safe(text.as_ptr().cast(), text.len()) }
}

/// Encodes clipboard text for PTY transmission using `libghostty-vt`'s `ghostty_paste_encode`:
/// - Strips unsafe control bytes (including ESC / `\x1b[201~` breakout attempts).
/// - Wraps in `\x1b[200~` ... `\x1b[201~` when `bracketed` is `true`.
/// - Normalizes newlines to `\r` when `bracketed` is `false`.
pub fn encode_paste(text: &str, bracketed: bool) -> Bytes {
    if text.is_empty() && !bracketed {
        return Bytes::new();
    }
    let mut mutable = text.as_bytes().to_vec();
    let mut needed: usize = 0;
    // SAFETY: `ghostty_paste_encode` modifies `mutable` in place and writes required size to `needed`.
    let size_rc = unsafe {
        ghostty_paste_encode(
            mutable.as_mut_ptr().cast(),
            mutable.len(),
            bracketed,
            ptr::null_mut(),
            0,
            &mut needed,
        )
    };
    if size_rc == GHOSTTY_SUCCESS && needed == 0 {
        return Bytes::new();
    }
    if size_rc != GHOSTTY_OUT_OF_SPACE || needed == 0 {
        return Bytes::new();
    }

    let mut out = vec![0u8; needed];
    let mut written: usize = 0;
    // SAFETY: `out` has capacity `needed`; re-encoding sanitized `mutable` is idempotent per paste.h.
    let rc = unsafe {
        ghostty_paste_encode(
            mutable.as_mut_ptr().cast(),
            mutable.len(),
            bracketed,
            out.as_mut_ptr(),
            out.len(),
            &mut written,
        )
    };
    if rc != GHOSTTY_SUCCESS {
        return Bytes::new();
    }
    out.truncate(written);
    Bytes::from(out)
}

/// Callback handlers invoked synchronously during `GhosttyTerminal::vt_write`.
pub struct TerminalCallbacks {
    pub userdata: *mut c_void,
    pub write_pty: GhosttyTerminalWritePtyFn,
    pub bell: GhosttyTerminalBellFn,
    pub title_changed: GhosttyTerminalTitleChangedFn,
    pub pwd_changed: GhosttyTerminalPwdChangedFn,
    pub semantic_prompt: GhosttyTerminalSemanticPromptFn,
    pub reset: GhosttyTerminalResetFn,
    pub clipboard_write: GhosttyTerminalClipboardWriteFn,
    pub clipboard_read: GhosttyTerminalClipboardReadFn,
}

/// `!Send + !Sync` RAII wrapper around `GhosttyTerminal` and its reusable render state handles.
pub struct GhosttyTerminal {
    raw: GhosttyTerminalRaw,
    render_state: GhosttyRenderStateRaw,
    row_iter: GhosttyRowIteratorRaw,
    row_cells: GhosttyRowCellsRaw,
    last_bracketed_paste_mode: bool,
    last_mouse_mode: MouseModeState,
    last_cursor: CursorSnapshot,
    alt_osc133_tracker: AltScreenOsc133Tracker,
    // Statically prevents `Send` and `Sync` (ADR-0001).
    _not_send_sync: PhantomData<*const ()>,
}

/// Lightweight byte-stream tracker distinguishing true OSC 133 passthrough emitted *inside*
/// Alternate Screen (e.g. `tmux`) from stale primary-screen `OSC 133;B` state carried across
/// `\x1b[?1049h` when a remote shell omits `OSC 133;C` before launching `vim`/`htop`.
#[derive(Default)]
struct AltScreenOsc133Tracker {
    in_alt_screen: bool,
    osc133_seen_on_alt: bool,
    tail: Vec<u8>,
}

impl AltScreenOsc133Tracker {
    fn feed(&mut self, bytes: &[u8]) {
        const MAX_INCOMPLETE_TAIL: usize = 64;

        let mut combined = Vec::with_capacity(self.tail.len() + bytes.len());
        combined.extend_from_slice(&self.tail);
        combined.extend_from_slice(bytes);
        self.tail.clear();

        let len = combined.len();
        let mut i = 0usize;
        while i < len {
            if combined[i] != 0x1b {
                i += 1;
                continue;
            }
            if i + 1 >= len {
                self.tail.extend_from_slice(&combined[i..]);
                break;
            }
            match combined[i + 1] {
                // RIS (Reset to Initial State) exits alternate screen without `1049l`.
                b'c' => {
                    self.in_alt_screen = false;
                    self.osc133_seen_on_alt = false;
                    i += 2;
                }
                // DECSET/DECRST private mode parameter lists: `ESC [ ? <p1>;<p2>;... (h|l)`.
                b'[' => {
                    if i + 2 >= len {
                        self.tail.extend_from_slice(&combined[i..]);
                        break;
                    }
                    if combined[i + 2] != b'?' {
                        i += 2;
                        continue;
                    }
                    let mut j = i + 3;
                    while j < len && (combined[j].is_ascii_digit() || combined[j] == b';') {
                        j += 1;
                    }
                    if j >= len {
                        if len - i <= MAX_INCOMPLETE_TAIL {
                            self.tail.extend_from_slice(&combined[i..]);
                        }
                        break;
                    }
                    let final_byte = combined[j];
                    if final_byte == b'h' || final_byte == b'l' {
                        let params = &combined[i + 3..j];
                        let toggles_alt_screen = params
                            .split(|&b| b == b';')
                            .any(|p| p == b"1049" || p == b"1047" || p == b"47");
                        if toggles_alt_screen {
                            self.in_alt_screen = final_byte == b'h';
                            self.osc133_seen_on_alt = false;
                        }
                    }
                    i = j + 1;
                }
                // OSC 133 semantic prompt/input/command/end markers: `ESC ] 133 ; (A|B|C|D)`.
                b']' => {
                    let rest = &combined[i..];
                    if rest.len() < 7 {
                        if b"\x1b]133;".starts_with(rest) || rest.starts_with(b"\x1b]133;") {
                            self.tail.extend_from_slice(rest);
                            break;
                        }
                        i += 2;
                        continue;
                    }
                    if rest.starts_with(b"\x1b]133;") {
                        match rest[6] {
                            b'A' | b'B' => {
                                if self.in_alt_screen {
                                    self.osc133_seen_on_alt = true;
                                }
                            }
                            b'C' | b'D' => {
                                self.osc133_seen_on_alt = false;
                            }
                            _ => {}
                        }
                        i += 7;
                    } else {
                        i += 2;
                    }
                }
                _ => {
                    i += 2;
                }
            }
        }
    }

    fn sync_alt_screen(&mut self, is_alt_screen: bool) {
        if !is_alt_screen {
            if self.in_alt_screen {
                self.tail.clear();
            }
            self.in_alt_screen = false;
            self.osc133_seen_on_alt = false;
        } else {
            self.in_alt_screen = true;
        }
    }
}

impl GhosttyTerminal {
    pub fn new(config: &crate::VtWorkerConfig) -> Result<Self, c_int> {
        let cols = config.cols.max(1);
        let rows = config.rows.max(1);

        let mut raw = ptr::null_mut();
        // SAFETY: Passing NULL allocator uses libghostty-vt's default allocator.
        let rc = unsafe { ghostty_terminal_new(ptr::null(), &mut raw, cols, rows) };
        if rc != GHOSTTY_SUCCESS || raw.is_null() {
            return Err(rc);
        }

        let mut render_state = ptr::null_mut();
        // SAFETY: `render_state` out-pointer is valid.
        let rc = unsafe { ghostty_render_state_new(ptr::null(), &mut render_state) };
        if rc != GHOSTTY_SUCCESS || render_state.is_null() {
            unsafe { ghostty_terminal_free(raw) };
            return Err(rc);
        }

        let mut row_iter = ptr::null_mut();
        let rc = unsafe { ghostty_render_state_row_iterator_new(ptr::null(), &mut row_iter) };
        if rc != GHOSTTY_SUCCESS || row_iter.is_null() {
            unsafe {
                ghostty_render_state_free(render_state);
                ghostty_terminal_free(raw);
            }
            return Err(rc);
        }

        let mut row_cells = ptr::null_mut();
        let rc = unsafe { ghostty_render_state_row_cells_new(ptr::null(), &mut row_cells) };
        if rc != GHOSTTY_SUCCESS || row_cells.is_null() {
            unsafe {
                ghostty_render_state_row_iterator_free(row_iter);
                ghostty_render_state_free(render_state);
                ghostty_terminal_free(raw);
            }
            return Err(rc);
        }

        let mut term = Self {
            raw,
            render_state,
            row_iter,
            row_cells,
            last_bracketed_paste_mode: false,
            last_mouse_mode: MouseModeState::default(),
            last_cursor: CursorSnapshot::default(),
            alt_osc133_tracker: AltScreenOsc133Tracker::default(),
            _not_send_sync: PhantomData,
        };

        // SAFETY: `raw` is valid and `default_device_attributes` matches the C callback ABI.
        unsafe {
            let _ = ghostty_terminal_set(
                term.raw,
                GHOSTTY_TERMINAL_OPT_DEVICE_ATTRIBUTES,
                default_device_attributes as *const c_void,
            );
        }
        term.apply_appearance(&crate::VtAppearanceConfig {
            default_fg: config.default_fg,
            default_bg: config.default_bg,
            cursor_color: config.cursor_color,
            palette: config.palette,
            cursor_style: config.cursor_style,
            cursor_blink: config.cursor_blink,
        });
        term.resize(cols, rows, config.cell_width_px, config.cell_height_px);
        term.last_bracketed_paste_mode = term.is_bracketed_paste_mode();
        term.last_mouse_mode = term.mouse_mode();
        Ok(term)
    }

    /// Applies foreground/background/cursor colors, 256-color palette, and default cursor style
    /// and blink to the active Ghostty terminal instance.
    pub fn apply_appearance(&mut self, cfg: &crate::VtAppearanceConfig) {
        let fg: GhosttyColorRgb = cfg.default_fg.into();
        let bg: GhosttyColorRgb = cfg.default_bg.into();
        let cursor_rgb: Option<GhosttyColorRgb> = cfg.cursor_color.map(Into::into);
        let palette_raw: Option<[GhosttyColorRgb; 256]> =
            cfg.palette.map(|pal| pal.map(GhosttyColorRgb::from));
        let cursor_style_raw: c_int = match cfg.cursor_style {
            CursorShape::Bar => GHOSTTY_CURSOR_STYLE_BAR,
            CursorShape::Block => GHOSTTY_CURSOR_STYLE_BLOCK,
            CursorShape::Underline => GHOSTTY_CURSOR_STYLE_UNDERLINE,
            CursorShape::HollowBlock => GHOSTTY_CURSOR_STYLE_BLOCK_HOLLOW,
        };
        let cursor_blink = cfg.cursor_blink;

        // SAFETY: `self.raw` is valid on this exclusive VT Worker thread, and every option pointer
        // matches the exact C ABI type documented in `terminal.h`.
        unsafe {
            let _ = ghostty_terminal_set(
                self.raw,
                GHOSTTY_TERMINAL_OPT_COLOR_FOREGROUND,
                (&raw const fg).cast(),
            );
            let _ = ghostty_terminal_set(
                self.raw,
                GHOSTTY_TERMINAL_OPT_COLOR_BACKGROUND,
                (&raw const bg).cast(),
            );
            let cursor_ptr = cursor_rgb
                .as_ref()
                .map_or(ptr::null(), |c| (c as *const GhosttyColorRgb).cast());
            let _ = ghostty_terminal_set(self.raw, GHOSTTY_TERMINAL_OPT_COLOR_CURSOR, cursor_ptr);
            let palette_ptr = palette_raw
                .as_ref()
                .map_or(ptr::null(), |p| (p as *const [GhosttyColorRgb; 256]).cast());
            let _ = ghostty_terminal_set(self.raw, GHOSTTY_TERMINAL_OPT_COLOR_PALETTE, palette_ptr);
            let _ = ghostty_terminal_set(
                self.raw,
                GHOSTTY_TERMINAL_OPT_DEFAULT_CURSOR_STYLE,
                (&raw const cursor_style_raw).cast(),
            );
            let _ = ghostty_terminal_set(
                self.raw,
                GHOSTTY_TERMINAL_OPT_DEFAULT_CURSOR_BLINK,
                (&raw const cursor_blink).cast(),
            );
            // Apply DECSCUSR 0 (`CSI 0 SP q`) so the active cursor immediately adopts the newly
            // configured default shape and blinking state without affecting screen contents.
            let decscusr_reset = b"\x1b[0 q";
            ghostty_terminal_vt_write(self.raw, decscusr_reset.as_ptr(), decscusr_reset.len());
        }
    }

    /// Registers synchronous VT callbacks. The caller guarantees `callbacks.userdata` stays alive
    /// and unmoved until `clear_callbacks()` or `Drop`.
    pub unsafe fn set_callbacks(&mut self, callbacks: TerminalCallbacks) {
        // SAFETY: Caller upholds userdata lifetime and thread confinement.
        unsafe {
            let _ = ghostty_terminal_set(
                self.raw,
                GHOSTTY_TERMINAL_OPT_USERDATA,
                callbacks.userdata.cast_const(),
            );
            let _ = ghostty_terminal_set(
                self.raw,
                GHOSTTY_TERMINAL_OPT_WRITE_PTY,
                callbacks.write_pty as *const c_void,
            );
            let _ = ghostty_terminal_set(
                self.raw,
                GHOSTTY_TERMINAL_OPT_BELL,
                callbacks.bell as *const c_void,
            );
            let _ = ghostty_terminal_set(
                self.raw,
                GHOSTTY_TERMINAL_OPT_TITLE_CHANGED,
                callbacks.title_changed as *const c_void,
            );
            let _ = ghostty_terminal_set(
                self.raw,
                GHOSTTY_TERMINAL_OPT_PWD_CHANGED,
                callbacks.pwd_changed as *const c_void,
            );
            let _ = ghostty_terminal_set(
                self.raw,
                GHOSTTY_TERMINAL_OPT_SEMANTIC_PROMPT,
                callbacks.semantic_prompt as *const c_void,
            );
            let _ = ghostty_terminal_set(
                self.raw,
                GHOSTTY_TERMINAL_OPT_RESET,
                callbacks.reset as *const c_void,
            );
            let max_clipboard_bytes: usize = crate::MAX_OSC52_CLIPBOARD_BYTES;
            let _ = ghostty_terminal_set(
                self.raw,
                GHOSTTY_TERMINAL_OPT_CLIPBOARD_WRITE_MAX_BYTES,
                (&raw const max_clipboard_bytes).cast(),
            );
            let _ = ghostty_terminal_set(
                self.raw,
                GHOSTTY_TERMINAL_OPT_CLIPBOARD_WRITE,
                callbacks.clipboard_write as *const c_void,
            );
            let _ = ghostty_terminal_set(
                self.raw,
                GHOSTTY_TERMINAL_OPT_CLIPBOARD_READ,
                callbacks.clipboard_read as *const c_void,
            );
        }
    }

    pub fn clear_callbacks(&mut self) {
        // SAFETY: Passing NULL removes callbacks and userdata per terminal.h.
        unsafe {
            let _ = ghostty_terminal_set(self.raw, GHOSTTY_TERMINAL_OPT_WRITE_PTY, ptr::null());
            let _ = ghostty_terminal_set(self.raw, GHOSTTY_TERMINAL_OPT_BELL, ptr::null());
            let _ = ghostty_terminal_set(self.raw, GHOSTTY_TERMINAL_OPT_TITLE_CHANGED, ptr::null());
            let _ = ghostty_terminal_set(self.raw, GHOSTTY_TERMINAL_OPT_PWD_CHANGED, ptr::null());
            let _ =
                ghostty_terminal_set(self.raw, GHOSTTY_TERMINAL_OPT_SEMANTIC_PROMPT, ptr::null());
            let _ = ghostty_terminal_set(self.raw, GHOSTTY_TERMINAL_OPT_RESET, ptr::null());
            let _ =
                ghostty_terminal_set(self.raw, GHOSTTY_TERMINAL_OPT_CLIPBOARD_WRITE, ptr::null());
            let _ =
                ghostty_terminal_set(self.raw, GHOSTTY_TERMINAL_OPT_CLIPBOARD_READ, ptr::null());
            let _ = ghostty_terminal_set(self.raw, GHOSTTY_TERMINAL_OPT_USERDATA, ptr::null());
        }
    }

    fn active_row_is_wrap_continuation(&self, active_row: u16) -> bool {
        let mut gref = GhosttyGridRef::default();
        let pt = GhosttyPoint {
            tag: GHOSTTY_POINT_TAG_ACTIVE,
            value: GhosttyPointValue {
                coordinate: GhosttyPointCoordinate {
                    x: 0,
                    y: u32::from(active_row),
                },
            },
        };
        // SAFETY: `self.raw` is valid on this exclusive VT Worker thread; `gref` is read before any mutation.
        let rc = unsafe { ghostty_terminal_grid_ref(self.raw, pt, &mut gref) };
        if rc != GHOSTTY_SUCCESS {
            return false;
        }
        let mut raw_row: u64 = 0;
        // SAFETY: `gref` was populated by `ghostty_terminal_grid_ref` above.
        if unsafe { ghostty_grid_ref_row(&gref, &mut raw_row) } != GHOSTTY_SUCCESS {
            return false;
        }
        let mut wrap_continuation = false;
        // SAFETY: `raw_row` is a valid `GhosttyRow` handle.
        let _ = unsafe {
            ghostty_row_get(
                raw_row,
                GHOSTTY_ROW_DATA_WRAP_CONTINUATION,
                (&raw mut wrap_continuation).cast(),
            )
        };
        wrap_continuation
    }

    /// Clears scrollback history and all prior viewport lines while preserving the active
    /// primary-screen prompt/command logical line at row 0 (moving the cursor with it).
    ///
    /// On the alternate screen (no shell prompt), clears the viewport and scrollback directly.
    pub fn clear_buffer(&mut self) {
        self.set_scroll_offset_from_bottom(0);
        if self.is_alt_screen() {
            self.vt_write(b"\x1b[3J\x1b[2J\x1b[H");
            return;
        }

        let mut rows: u16 = 0;
        let mut cursor_x: u16 = 0;
        let mut cursor_y: u16 = 0;
        // SAFETY: `self.raw` is valid on this exclusive VT Worker thread.
        unsafe {
            let _ =
                ghostty_terminal_get(self.raw, GHOSTTY_TERMINAL_DATA_ROWS, (&raw mut rows).cast());
            let _ = ghostty_terminal_get(
                self.raw,
                GHOSTTY_TERMINAL_DATA_CURSOR_X,
                (&raw mut cursor_x).cast(),
            );
            let _ = ghostty_terminal_get(
                self.raw,
                GHOSTTY_TERMINAL_DATA_CURSOR_Y,
                (&raw mut cursor_y).cast(),
            );
        }
        if rows == 0 {
            self.vt_write(b"\x1b[3J\x1b[2J\x1b[H");
            return;
        }

        let cursor_y = cursor_y.min(rows.saturating_sub(1));
        let mut start_row = cursor_y;
        while start_row > 0 && self.active_row_is_wrap_continuation(start_row) {
            start_row -= 1;
        }
        let mut end_row = cursor_y;
        while end_row + 1 < rows && self.active_row_is_wrap_continuation(end_row + 1) {
            end_row += 1;
        }

        // Scroll the active logical line (e.g. `root@xiaojun:~# ` + any typed command, including
        // soft-wrapped rows) to row 0, clear stray lines below it and all scrollback, and position
        // the cursor directly without overwriting the shared DECSC/DECRC slot or sending PTY bytes.
        use std::fmt::Write as _;
        let mut seq = String::with_capacity(64);
        seq.push_str("\x1b[0m\x1b[r");
        if start_row > 0 {
            let _ = write!(seq, "\x1b[{start_row}S");
        }
        let preserved_rows = end_row.saturating_sub(start_row).saturating_add(1);
        if preserved_rows < rows {
            let after_row_1based = preserved_rows.saturating_add(1);
            let _ = write!(seq, "\x1b[{after_row_1based};1H\x1b[0J");
        }
        seq.push_str("\x1b[3J");
        let new_row_1based = cursor_y.saturating_sub(start_row).saturating_add(1);
        let new_col_1based = cursor_x.saturating_add(1);
        let _ = write!(seq, "\x1b[{new_row_1based};{new_col_1based}H");
        self.vt_write(seq.as_bytes());
    }

    pub fn vt_write(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        self.alt_osc133_tracker.feed(bytes);
        // SAFETY: `self.raw` is valid and `bytes` is a live byte slice.
        unsafe {
            ghostty_terminal_vt_write(self.raw, bytes.as_ptr(), bytes.len());
        }
    }

    pub fn resize(&mut self, cols: u16, rows: u16, cell_width_px: u32, cell_height_px: u32) {
        let cols = cols.max(1);
        let rows = rows.max(1);
        // SAFETY: `self.raw` is valid and dimensions are non-zero.
        unsafe {
            let _ = ghostty_terminal_resize(
                self.raw,
                cols,
                rows,
                cell_width_px.max(1),
                cell_height_px.max(1),
            );
        }
    }

    /// Sets the viewport scrollback offset expressed as rows scrolled UP from the live bottom
    /// (`0` = live bottom / active area, `scrollback_len` = top of scrollback).
    pub fn set_scroll_offset_from_bottom(&mut self, offset_from_bottom: usize) {
        let scrollbar = self.scrollbar();
        let max_offset = scrollbar.total.saturating_sub(scrollbar.len) as usize;
        if offset_from_bottom == 0 || max_offset == 0 {
            let behavior = GhosttyTerminalScrollViewport {
                tag: GHOSTTY_TERMINAL_SCROLL_VIEWPORT_BOTTOM,
                value: GhosttyTerminalScrollViewportValue { _padding: [0; 2] },
            };
            // SAFETY: `self.raw` is valid.
            unsafe {
                let _ = ghostty_terminal_scroll_viewport(self.raw, behavior);
            }
            return;
        }
        let clamped = offset_from_bottom.min(max_offset);
        let top_row = max_offset - clamped;
        let behavior = GhosttyTerminalScrollViewport {
            tag: GHOSTTY_TERMINAL_SCROLL_VIEWPORT_ROW,
            value: GhosttyTerminalScrollViewportValue { row: top_row },
        };
        // SAFETY: `self.raw` is valid.
        unsafe {
            let _ = ghostty_terminal_scroll_viewport(self.raw, behavior);
        }
    }

    /// Scrolls the viewport relative to OSC 133 semantic prompt markers (`delta < 0` moves
    /// backward to previous prompts, `delta > 0` moves forward toward newer prompts / active area).
    pub fn scroll_by_prompt(&mut self, delta: isize) {
        if delta == 0 {
            return;
        }
        let behavior = GhosttyTerminalScrollViewport {
            tag: GHOSTTY_TERMINAL_SCROLL_VIEWPORT_DELTA_PROMPT,
            value: GhosttyTerminalScrollViewportValue {
                delta_prompt: delta,
            },
        };
        // SAFETY: `self.raw` is valid on this exclusive VT Worker thread.
        unsafe {
            let _ = ghostty_terminal_scroll_viewport(self.raw, behavior);
        }
    }

    pub fn scrollbar(&self) -> GhosttyTerminalScrollbar {
        let mut sb = GhosttyTerminalScrollbar::default();
        // SAFETY: `self.raw` is valid and `sb` matches `GHOSTTY_TERMINAL_DATA_SCROLLBAR`.
        unsafe {
            let _ = ghostty_terminal_get(
                self.raw,
                GHOSTTY_TERMINAL_DATA_SCROLLBAR,
                (&raw mut sb).cast(),
            );
        }
        sb
    }

    pub fn scrollback_rows(&self) -> usize {
        let mut rows: usize = 0;
        // SAFETY: `self.raw` is valid and `rows` matches `GHOSTTY_TERMINAL_DATA_SCROLLBACK_ROWS`.
        unsafe {
            let _ = ghostty_terminal_get(
                self.raw,
                GHOSTTY_TERMINAL_DATA_SCROLLBACK_ROWS,
                (&raw mut rows).cast(),
            );
        }
        rows
    }

    pub fn is_alt_screen(&self) -> bool {
        let mut screen: c_int = 0;
        // SAFETY: `self.raw` is valid.
        unsafe {
            let _ = ghostty_terminal_get(
                self.raw,
                GHOSTTY_TERMINAL_DATA_ACTIVE_SCREEN,
                (&raw mut screen).cast(),
            );
        }
        screen == GHOSTTY_TERMINAL_SCREEN_ALTERNATE
    }

    fn query_dec_mode(&self, mode: u16) -> bool {
        let mut cfg = GhosttyTerminalModeConfig { mode, value: false };
        // SAFETY: `self.raw` is valid and `cfg` matches `GHOSTTY_TERMINAL_DATA_MODE`.
        let rc = unsafe {
            ghostty_terminal_get(self.raw, GHOSTTY_TERMINAL_DATA_MODE, (&raw mut cfg).cast())
        };
        rc == GHOSTTY_SUCCESS && cfg.value
    }

    pub fn is_bracketed_paste_mode(&self) -> bool {
        self.query_dec_mode(GHOSTTY_MODE_BRACKETED_PASTE)
    }

    pub fn mouse_mode(&self) -> MouseModeState {
        let tracking = if self.query_dec_mode(GHOSTTY_MODE_MOUSE_EVENT_ANY) {
            MouseTrackingMode::AnyEvent
        } else if self.query_dec_mode(GHOSTTY_MODE_MOUSE_EVENT_BUTTON) {
            MouseTrackingMode::ButtonEvent
        } else if self.query_dec_mode(GHOSTTY_MODE_MOUSE_EVENT_NORMAL) {
            MouseTrackingMode::Normal
        } else if self.query_dec_mode(GHOSTTY_MODE_MOUSE_EVENT_X10) {
            MouseTrackingMode::X10
        } else {
            MouseTrackingMode::None
        };
        let format = if self.query_dec_mode(GHOSTTY_MODE_MOUSE_FORMAT_SGR) {
            MouseEncodingFormat::Sgr
        } else {
            MouseEncodingFormat::X10
        };
        let alternate_scroll = self.query_dec_mode(GHOSTTY_MODE_MOUSE_ALTERNATE_SCROLL);
        MouseModeState {
            tracking,
            format,
            alternate_scroll,
        }
    }

    /// Extracts plain UTF-8 text across scrollback and active viewport between `start` and `end`
    /// (inclusive, automatically ordering reversed drag ranges) using Ghostty's formatter without
    /// mutating `render_state` or dirty flags.
    pub fn extract_selection(&self, start: GridPos, end: GridPos) -> String {
        // SAFETY: `self.raw` is valid on this exclusive VT Worker thread.
        unsafe { Self::extract_selection_raw(self.raw, start, end) }
    }

    /// Reads the cursor's current full-screen coordinates (`scrollback_rows + cursor_y`, `cursor_x`)
    /// directly from a raw terminal handle during a synchronous VT callback.
    pub unsafe fn cursor_screen_pos_raw(raw: GhosttyTerminalRaw) -> (GridPos, u16) {
        let mut scrollback_rows: usize = 0;
        let mut cursor_x: u16 = 0;
        let mut cursor_y: u16 = 0;
        let mut cols: u16 = 0;
        // SAFETY: Caller guarantees `raw` is valid on the owning VT Worker thread.
        unsafe {
            let _ = ghostty_terminal_get(
                raw,
                GHOSTTY_TERMINAL_DATA_SCROLLBACK_ROWS,
                (&raw mut scrollback_rows).cast(),
            );
            let _ = ghostty_terminal_get(
                raw,
                GHOSTTY_TERMINAL_DATA_CURSOR_X,
                (&raw mut cursor_x).cast(),
            );
            let _ = ghostty_terminal_get(
                raw,
                GHOSTTY_TERMINAL_DATA_CURSOR_Y,
                (&raw mut cursor_y).cast(),
            );
            let _ = ghostty_terminal_get(raw, GHOSTTY_TERMINAL_DATA_COLS, (&raw mut cols).cast());
        }
        (
            GridPos {
                row: scrollback_rows.saturating_add(usize::from(cursor_y)),
                col: cursor_x,
            },
            cols,
        )
    }

    /// Extracts plain UTF-8 text between `start` and `end` directly from a raw terminal handle
    /// (usable both from `GhosttyTerminal` and synchronous VT callbacks such as OSC 133 `D`).
    pub unsafe fn extract_selection_raw(
        raw: GhosttyTerminalRaw,
        start: GridPos,
        end: GridPos,
    ) -> String {
        let mut cols: u16 = 0;
        let mut sb = GhosttyTerminalScrollbar::default();
        // SAFETY: Caller guarantees `raw` is valid on the owning VT Worker thread.
        unsafe {
            let _ = ghostty_terminal_get(raw, GHOSTTY_TERMINAL_DATA_COLS, (&raw mut cols).cast());
            let _ =
                ghostty_terminal_get(raw, GHOSTTY_TERMINAL_DATA_SCROLLBAR, (&raw mut sb).cast());
        }
        if cols == 0 || sb.total == 0 {
            return String::new();
        }

        let max_col = cols.saturating_sub(1);
        let max_row = sb.total.saturating_sub(1) as usize;
        let clamped_start = GridPos {
            row: start.row.min(max_row),
            col: start.col.min(max_col),
        };
        let clamped_end = GridPos {
            row: end.row.min(max_row),
            col: end.col.min(max_col),
        };
        let (a, b) = if clamped_start <= clamped_end {
            (clamped_start, clamped_end)
        } else {
            (clamped_end, clamped_start)
        };

        let mut start_ref = GhosttyGridRef::default();
        let mut end_ref = GhosttyGridRef::default();
        let start_pt = GhosttyPoint {
            tag: GHOSTTY_POINT_TAG_SCREEN,
            value: GhosttyPointValue {
                coordinate: GhosttyPointCoordinate {
                    x: a.col,
                    y: a.row as u32,
                },
            },
        };
        let end_pt = GhosttyPoint {
            tag: GHOSTTY_POINT_TAG_SCREEN,
            value: GhosttyPointValue {
                coordinate: GhosttyPointCoordinate {
                    x: b.col,
                    y: b.row as u32,
                },
            },
        };

        // SAFETY: `raw` is valid on this thread; refs are used before any terminal mutation.
        let rc_start = unsafe { ghostty_terminal_grid_ref(raw, start_pt, &mut start_ref) };
        let rc_end = unsafe { ghostty_terminal_grid_ref(raw, end_pt, &mut end_ref) };
        if rc_start != GHOSTTY_SUCCESS || rc_end != GHOSTTY_SUCCESS {
            return String::new();
        }

        let selection = GhosttySelection {
            start: start_ref,
            end: end_ref,
            rectangle: false,
        };

        let mut formatter: GhosttyFormatterRaw = ptr::null_mut();
        // SAFETY: Default allocator (`NULL`), `raw` outlives `formatter`.
        let rc = unsafe { ghostty_formatter_terminal_new(ptr::null(), &mut formatter, raw) };
        if rc != GHOSTTY_SUCCESS || formatter.is_null() {
            return String::new();
        }

        struct FormatterGuard(GhosttyFormatterRaw);
        impl Drop for FormatterGuard {
            fn drop(&mut self) {
                // SAFETY: `self.0` was created by `ghostty_formatter_terminal_new`.
                unsafe { ghostty_formatter_free(self.0) };
            }
        }
        let _guard = FormatterGuard(formatter);

        let emit = GHOSTTY_FORMATTER_FORMAT_PLAIN;
        let unwrap = true;
        let trim = true;
        // SAFETY: `formatter` is valid and all option pointers match formatter.h types.
        unsafe {
            let _ = ghostty_formatter_set(
                formatter,
                GHOSTTY_FORMATTER_OPT_EMIT,
                (&raw const emit).cast(),
            );
            let _ = ghostty_formatter_set(
                formatter,
                GHOSTTY_FORMATTER_OPT_UNWRAP,
                (&raw const unwrap).cast(),
            );
            let _ = ghostty_formatter_set(
                formatter,
                GHOSTTY_FORMATTER_OPT_TRIM,
                (&raw const trim).cast(),
            );
            let sel_rc = ghostty_formatter_set(
                formatter,
                GHOSTTY_FORMATTER_OPT_SELECTION,
                (&raw const selection).cast(),
            );
            if sel_rc != GHOSTTY_SUCCESS {
                return String::new();
            }
        }

        let mut needed: usize = 0;
        // SAFETY: `NULL` buffer with `0` length queries exact byte count per formatter.h.
        let size_rc =
            unsafe { ghostty_formatter_format_buf(formatter, ptr::null_mut(), 0, &mut needed) };
        if size_rc == GHOSTTY_SUCCESS && needed == 0 {
            return String::new();
        }
        if size_rc != GHOSTTY_OUT_OF_SPACE || needed == 0 {
            return String::new();
        }

        let mut out = vec![0u8; needed];
        let mut written: usize = 0;
        // SAFETY: `out` has capacity `needed`.
        let fmt_rc = unsafe {
            ghostty_formatter_format_buf(formatter, out.as_mut_ptr(), out.len(), &mut written)
        };
        if fmt_rc != GHOSTTY_SUCCESS {
            return String::new();
        }
        out.truncate(written);
        String::from_utf8_lossy(&out).into_owned()
    }

    /// Extracts plain UTF-8 lines across the entire scrollback + active screen (one entry per
    /// screen row, `UNWRAP = false`, `TRIM = true`, no selection) without mutating `render_state`.
    pub fn extract_full_scrollback_lines(&self) -> Vec<String> {
        let mut formatter: GhosttyFormatterRaw = ptr::null_mut();
        // SAFETY: Default allocator (`NULL`), `self.raw` outlives `formatter`.
        let rc = unsafe { ghostty_formatter_terminal_new(ptr::null(), &mut formatter, self.raw) };
        if rc != GHOSTTY_SUCCESS || formatter.is_null() {
            return Vec::new();
        }

        struct FormatterGuard(GhosttyFormatterRaw);
        impl Drop for FormatterGuard {
            fn drop(&mut self) {
                // SAFETY: `self.0` was created by `ghostty_formatter_terminal_new`.
                unsafe { ghostty_formatter_free(self.0) };
            }
        }
        let _guard = FormatterGuard(formatter);

        let emit = GHOSTTY_FORMATTER_FORMAT_PLAIN;
        let unwrap = false;
        let trim = true;
        // SAFETY: `formatter` is valid and all option pointers match `formatter.h` types;
        // passing NULL for `GHOSTTY_FORMATTER_OPT_SELECTION` formats the entire screen.
        unsafe {
            let _ = ghostty_formatter_set(
                formatter,
                GHOSTTY_FORMATTER_OPT_EMIT,
                (&raw const emit).cast(),
            );
            let _ = ghostty_formatter_set(
                formatter,
                GHOSTTY_FORMATTER_OPT_UNWRAP,
                (&raw const unwrap).cast(),
            );
            let _ = ghostty_formatter_set(
                formatter,
                GHOSTTY_FORMATTER_OPT_TRIM,
                (&raw const trim).cast(),
            );
            let _ = ghostty_formatter_set(formatter, GHOSTTY_FORMATTER_OPT_SELECTION, ptr::null());
        }

        let mut needed: usize = 0;
        // SAFETY: `NULL` buffer with `0` length queries exact byte count per `formatter.h`.
        let size_rc =
            unsafe { ghostty_formatter_format_buf(formatter, ptr::null_mut(), 0, &mut needed) };
        if (size_rc == GHOSTTY_SUCCESS && needed == 0)
            || size_rc != GHOSTTY_OUT_OF_SPACE
            || needed == 0
        {
            return Vec::new();
        }

        let mut out = vec![0u8; needed];
        let mut written: usize = 0;
        // SAFETY: `out` has capacity `needed`.
        let fmt_rc = unsafe {
            ghostty_formatter_format_buf(formatter, out.as_mut_ptr(), out.len(), &mut written)
        };
        if fmt_rc != GHOSTTY_SUCCESS {
            return Vec::new();
        }
        out.truncate(written);
        String::from_utf8_lossy(&out)
            .split('\n')
            .map(str::to_owned)
            .collect()
    }

    unsafe fn read_string_data(raw: GhosttyTerminalRaw, data: c_int) -> Option<String> {
        let mut s = GhosttyString::default();
        // SAFETY: Caller guarantees `raw` is valid on the owning thread.
        let rc = unsafe { ghostty_terminal_get(raw, data, (&raw mut s).cast()) };
        if rc != GHOSTTY_SUCCESS || s.ptr.is_null() {
            return None;
        }
        let slice = unsafe { std::slice::from_raw_parts(s.ptr, s.len) };
        Some(String::from_utf8_lossy(slice).into_owned())
    }

    /// Reads the current terminal title (`GHOSTTY_TERMINAL_DATA_TITLE`).
    pub unsafe fn read_title_raw(raw: GhosttyTerminalRaw) -> Option<String> {
        // SAFETY: Forwarded from caller precondition.
        unsafe { Self::read_string_data(raw, GHOSTTY_TERMINAL_DATA_TITLE) }
    }

    /// Reads the current terminal PWD (`GHOSTTY_TERMINAL_DATA_PWD`).
    pub unsafe fn read_pwd_raw(raw: GhosttyTerminalRaw) -> Option<String> {
        // SAFETY: Forwarded from caller precondition.
        unsafe { Self::read_string_data(raw, GHOSTTY_TERMINAL_DATA_PWD) }
    }

    /// Updates `GhosttyRenderState` and extracts a thread-safe `RenderSnapshot`.
    /// When `force_full` is true (e.g. pane just became visible again), returns a snapshot even if
    /// `libghostty-vt` reports not dirty and marks all rows dirty.
    pub fn extract_snapshot(&mut self, force_full: bool) -> Option<RenderSnapshot> {
        // SAFETY: `self.render_state` and `self.raw` are valid and thread-confined.
        let rc = unsafe { ghostty_render_state_update(self.render_state, self.raw) };
        if rc != GHOSTTY_SUCCESS {
            return None;
        }

        let mut dirty_kind: c_int = GHOSTTY_RENDER_STATE_DIRTY_FALSE;
        let mut cursor_raw = GhosttyRenderStateCursor::default();
        unsafe {
            let _ = ghostty_render_state_get(
                self.render_state,
                GHOSTTY_RENDER_STATE_DATA_DIRTY,
                (&raw mut dirty_kind).cast(),
            );
            let _ = ghostty_render_state_get(
                self.render_state,
                GHOSTTY_RENDER_STATE_DATA_CURSOR,
                (&raw mut cursor_raw).cast(),
            );
        }

        let cursor = CursorSnapshot {
            col: if cursor_raw.viewport_has_value {
                cursor_raw.viewport_x
            } else {
                0
            },
            row: if cursor_raw.viewport_has_value {
                cursor_raw.viewport_y
            } else {
                0
            },
            visible: cursor_raw.visible,
            blinking: cursor_raw.blinking,
            in_viewport: cursor_raw.viewport_has_value,
            wide_tail: cursor_raw.viewport_has_value && cursor_raw.wide_tail,
            shape: match cursor_raw.visual_style {
                GHOSTTY_CURSOR_STYLE_BAR => CursorShape::Bar,
                GHOSTTY_CURSOR_STYLE_UNDERLINE => CursorShape::Underline,
                GHOSTTY_CURSOR_STYLE_BLOCK_HOLLOW => CursorShape::HollowBlock,
                _ => CursorShape::Block,
            },
        };

        let bracketed_paste_mode = self.is_bracketed_paste_mode();
        let mouse_mode = self.mouse_mode();
        let mode_changed = bracketed_paste_mode != self.last_bracketed_paste_mode
            || mouse_mode != self.last_mouse_mode
            || cursor != self.last_cursor;

        if dirty_kind == GHOSTTY_RENDER_STATE_DIRTY_FALSE && !force_full && !mode_changed {
            return None;
        }
        self.last_bracketed_paste_mode = bracketed_paste_mode;
        self.last_mouse_mode = mouse_mode;
        self.last_cursor = cursor;

        let mut cols: u16 = 0;
        let mut rows: u16 = 0;
        let mut colors = GhosttyRenderStateColors::default();
        unsafe {
            let _ = ghostty_render_state_get(
                self.render_state,
                GHOSTTY_RENDER_STATE_DATA_COLS,
                (&raw mut cols).cast(),
            );
            let _ = ghostty_render_state_get(
                self.render_state,
                GHOSTTY_RENDER_STATE_DATA_ROWS,
                (&raw mut rows).cast(),
            );
            let _ = ghostty_render_state_get(
                self.render_state,
                GHOSTTY_RENDER_STATE_DATA_COLORS,
                (&raw mut colors).cast(),
            );
            let _ = ghostty_render_state_get(
                self.render_state,
                GHOSTTY_RENDER_STATE_DATA_ROW_ITERATOR,
                (&raw mut self.row_iter).cast(),
            );
        }

        let default_fg: Rgb = colors.foreground.into();
        let default_bg: Rgb = colors.background.into();
        let cursor_color = colors.cursor_has_value.then(|| colors.cursor.into());
        let full_dirty = force_full || dirty_kind == GHOSTTY_RENDER_STATE_DIRTY_FULL;

        let mut viewport_rows = Vec::with_capacity(usize::from(rows));
        let mut dirty_rows = Vec::with_capacity(usize::from(rows));
        let mut row_semantic_kinds: Vec<Vec<c_int>> = Vec::with_capacity(usize::from(rows));
        let mut row_wrap_continuations: Vec<bool> = Vec::with_capacity(usize::from(rows));
        let mut utf8_buf = vec![0u8; 64];

        // SAFETY: `self.row_iter` was just populated from `self.render_state` before any update.
        while unsafe { ghostty_render_state_row_iterator_next(self.row_iter) } {
            let mut row_dirty = false;
            let mut raw_row: u64 = 0;
            unsafe {
                let _ = ghostty_render_state_row_get(
                    self.row_iter,
                    GHOSTTY_RENDER_STATE_ROW_DATA_DIRTY,
                    (&raw mut row_dirty).cast(),
                );
                let _ = ghostty_render_state_row_get(
                    self.row_iter,
                    GHOSTTY_RENDER_STATE_ROW_DATA_RAW,
                    (&raw mut raw_row).cast(),
                );
                let _ = ghostty_render_state_row_get(
                    self.row_iter,
                    GHOSTTY_RENDER_STATE_ROW_DATA_CELLS,
                    (&raw mut self.row_cells).cast(),
                );
            }

            let mut wrapped = false;
            let mut wrap_continuation = false;
            unsafe {
                let _ = ghostty_row_get(raw_row, GHOSTTY_ROW_DATA_WRAP, (&raw mut wrapped).cast());
                let _ = ghostty_row_get(
                    raw_row,
                    GHOSTTY_ROW_DATA_WRAP_CONTINUATION,
                    (&raw mut wrap_continuation).cast(),
                );
            }

            let mut cells = Vec::with_capacity(usize::from(cols));
            let mut semantic_kinds = Vec::with_capacity(usize::from(cols));

            while unsafe { ghostty_render_state_row_cells_next(self.row_cells) } {
                let mut raw_cell: u64 = 0;
                let mut style_raw = GhosttyStyle::default();
                let mut fg_raw = colors.foreground;
                let mut bg_raw = colors.background;

                unsafe {
                    let _ = ghostty_render_state_row_cells_get(
                        self.row_cells,
                        GHOSTTY_RENDER_STATE_ROW_CELLS_DATA_RAW,
                        (&raw mut raw_cell).cast(),
                    );
                    let _ = ghostty_render_state_row_cells_get(
                        self.row_cells,
                        GHOSTTY_RENDER_STATE_ROW_CELLS_DATA_STYLE,
                        (&raw mut style_raw).cast(),
                    );
                    let fg_rc = ghostty_render_state_row_cells_get(
                        self.row_cells,
                        GHOSTTY_RENDER_STATE_ROW_CELLS_DATA_FG_COLOR,
                        (&raw mut fg_raw).cast(),
                    );
                    if fg_rc == GHOSTTY_NO_VALUE {
                        fg_raw = colors.foreground;
                    }
                    let bg_rc = ghostty_render_state_row_cells_get(
                        self.row_cells,
                        GHOSTTY_RENDER_STATE_ROW_CELLS_DATA_BG_COLOR,
                        (&raw mut bg_raw).cast(),
                    );
                    if bg_rc == GHOSTTY_NO_VALUE {
                        bg_raw = colors.background;
                    }
                }

                let mut wide_raw: c_int = GHOSTTY_CELL_WIDE_NARROW;
                let mut semantic_raw: c_int = 0;
                unsafe {
                    let _ = ghostty_cell_get(
                        raw_cell,
                        GHOSTTY_CELL_DATA_WIDE,
                        (&raw mut wide_raw).cast(),
                    );
                    let _ = ghostty_cell_get(
                        raw_cell,
                        GHOSTTY_CELL_DATA_SEMANTIC_CONTENT,
                        (&raw mut semantic_raw).cast(),
                    );
                }

                let text = read_cell_utf8(self.row_cells, &mut utf8_buf);
                let width = match wide_raw {
                    GHOSTTY_CELL_WIDE_WIDE => CellWidth::Wide,
                    GHOSTTY_CELL_WIDE_SPACER_TAIL => CellWidth::WideTail,
                    GHOSTTY_CELL_WIDE_SPACER_HEAD => CellWidth::SpacerHead,
                    _ => CellWidth::Narrow,
                };

                let flags = style_raw.flags;
                let inverse = (flags & GHOSTTY_STYLE_FLAG_INVERSE) != 0;
                let (fg, bg) = if inverse {
                    (bg_raw.into(), fg_raw.into())
                } else {
                    (fg_raw.into(), bg_raw.into())
                };
                let underline =
                    match (flags & GHOSTTY_STYLE_UNDERLINE_MASK) >> GHOSTTY_STYLE_UNDERLINE_SHIFT {
                        1 => UnderlineStyle::Single,
                        2 => UnderlineStyle::Double,
                        3 => UnderlineStyle::Curly,
                        4 => UnderlineStyle::Dotted,
                        5 => UnderlineStyle::Dashed,
                        _ => UnderlineStyle::None,
                    };

                cells.push(Cell {
                    text,
                    width,
                    style: CellStyle {
                        fg,
                        bg,
                        bold: (flags & GHOSTTY_STYLE_FLAG_BOLD) != 0,
                        italic: (flags & GHOSTTY_STYLE_FLAG_ITALIC) != 0,
                        faint: (flags & GHOSTTY_STYLE_FLAG_FAINT) != 0,
                        inverse,
                        invisible: (flags & GHOSTTY_STYLE_FLAG_INVISIBLE) != 0,
                        strikethrough: (flags & GHOSTTY_STYLE_FLAG_STRIKETHROUGH) != 0,
                        underline,
                    },
                });
                semantic_kinds.push(semantic_raw);
            }

            dirty_rows.push(full_dirty || row_dirty);
            viewport_rows.push(ViewportRow { cells, wrapped });
            row_semantic_kinds.push(semantic_kinds);
            row_wrap_continuations.push(wrap_continuation);
        }

        // Clear dirty flags now that we extracted the frame.
        unsafe {
            let _ = ghostty_render_state_clean(self.render_state);
        }

        let is_alt_screen = self.is_alt_screen();
        self.alt_osc133_tracker.sync_alt_screen(is_alt_screen);
        let sb = self.scrollbar();
        let scrollback_len = self.scrollback_rows();
        let max_top = sb.total.saturating_sub(sb.len);
        let viewport_offset = max_top.saturating_sub(sb.offset) as usize;

        let (current_command_line, has_osc133) = extract_current_command_line(
            &viewport_rows,
            &row_semantic_kinds,
            &row_wrap_continuations,
            cursor,
        );
        let osc133_command_active = if is_alt_screen {
            has_osc133 && self.alt_osc133_tracker.osc133_seen_on_alt
        } else {
            has_osc133
        };

        Some(RenderSnapshot {
            cols,
            rows,
            viewport_offset,
            scrollback_len,
            is_alt_screen,
            bracketed_paste_mode,
            mouse_mode,
            current_command_line,
            osc133_command_active,
            dirty_rows,
            grid: ViewportGrid {
                rows: viewport_rows,
                cursor,
                default_fg,
                default_bg,
                cursor_color,
            },
            search: None,
            last_command_block: None,
        })
    }
}

impl Drop for GhosttyTerminal {
    fn drop(&mut self) {
        self.clear_callbacks();
        // SAFETY: All four handles were allocated in `new` and owned exclusively by `self`.
        unsafe {
            ghostty_render_state_row_cells_free(self.row_cells);
            ghostty_render_state_row_iterator_free(self.row_iter);
            ghostty_render_state_free(self.render_state);
            ghostty_terminal_free(self.raw);
        }
    }
}

fn read_cell_utf8(cells: GhosttyRowCellsRaw, buf: &mut Vec<u8>) -> String {
    let mut gbuf = GhosttyBuffer {
        ptr: buf.as_mut_ptr(),
        cap: buf.len(),
        len: 0,
    };
    // SAFETY: `cells` is positioned on a valid cell and `gbuf` points to `buf`.
    let rc = unsafe {
        ghostty_render_state_row_cells_get(
            cells,
            GHOSTTY_RENDER_STATE_ROW_CELLS_DATA_GRAPHEMES_UTF8,
            (&raw mut gbuf).cast(),
        )
    };
    if rc == GHOSTTY_OUT_OF_SPACE && gbuf.len > buf.len() {
        buf.resize(gbuf.len, 0);
        gbuf.ptr = buf.as_mut_ptr();
        gbuf.cap = buf.len();
        let rc2 = unsafe {
            ghostty_render_state_row_cells_get(
                cells,
                GHOSTTY_RENDER_STATE_ROW_CELLS_DATA_GRAPHEMES_UTF8,
                (&raw mut gbuf).cast(),
            )
        };
        if rc2 != GHOSTTY_SUCCESS {
            return String::new();
        }
    } else if rc != GHOSTTY_SUCCESS || gbuf.len == 0 {
        return String::new();
    }
    String::from_utf8_lossy(&buf[..gbuf.len]).into_owned()
}

/// Extracts the current command line and whether OSC 133 semantic markers are active on the
/// cursor's logical line:
/// 1. When OSC 133 semantic prompt/input markers exist on the cursor's logical line, extract ONLY
///    `INPUT` cells (returning `(None, true)` if the input zone is still empty, never returning
///    the prompt).
/// 2. Fall back to the full logical line containing the cursor only when OSC 133 is absent.
fn extract_current_command_line(
    rows: &[ViewportRow],
    semantic_kinds: &[Vec<c_int>],
    wrap_continuations: &[bool],
    cursor: CursorSnapshot,
) -> (Option<String>, bool) {
    if !cursor.in_viewport {
        return (None, false);
    }
    let cur_row = usize::from(cursor.row);
    if cur_row >= rows.len() {
        return (None, false);
    }

    // Walk backward to the start of the soft-wrapped logical line.
    let mut start_row = cur_row;
    while start_row > 0 && wrap_continuations.get(start_row).copied().unwrap_or(false) {
        start_row -= 1;
    }
    // Walk forward to the end of the soft-wrapped logical line.
    let mut end_row = cur_row;
    while end_row + 1 < rows.len()
        && wrap_continuations
            .get(end_row + 1)
            .copied()
            .unwrap_or(false)
    {
        end_row += 1;
    }

    // 1. Check whether OSC 133 semantic prompt or input markers are present on this logical line.
    let mut osc_input = String::new();
    let mut has_osc133 = false;
    for r in start_row..=end_row {
        let row = &rows[r];
        let kinds = &semantic_kinds[r];
        for (c_idx, cell) in row.cells.iter().enumerate() {
            let kind = kinds.get(c_idx).copied().unwrap_or(0);
            if kind == GHOSTTY_CELL_SEMANTIC_PROMPT {
                has_osc133 = true;
            } else if kind == GHOSTTY_CELL_SEMANTIC_INPUT {
                has_osc133 = true;
                cell.push_plain_text(&mut osc_input);
            }
        }
    }
    if has_osc133 {
        let trimmed = osc_input.trim().to_owned();
        return ((!trimmed.is_empty()).then_some(trimmed), true);
    }

    // 2. Fallback: full logical line text at the cursor when OSC 133 is not in use.
    let mut fallback = String::new();
    for row in &rows[start_row..=end_row] {
        for cell in &row.cells {
            cell.push_plain_text(&mut fallback);
        }
    }
    let trimmed = fallback.trim().to_owned();
    ((!trimmed.is_empty()).then_some(trimmed), false)
}

/// Default VT220 + ANSI color device attributes responder so DA1 (`CSI c`) and DA2 (`CSI > c`)
/// queries complete in-place inside the VT Worker.
unsafe extern "C" fn default_device_attributes(
    _terminal: GhosttyTerminalRaw,
    _userdata: *mut c_void,
    out_attrs: *mut GhosttyDeviceAttributes,
) -> bool {
    if out_attrs.is_null() {
        return false;
    }
    // SAFETY: `out_attrs` is non-null and zero-initialized by libghostty-vt.
    let attrs = unsafe { &mut *out_attrs };
    attrs.primary.conformance_level = GHOSTTY_DA_CONFORMANCE_VT220;
    attrs.primary.features[0] = GHOSTTY_DA_FEATURE_ANSI_COLOR;
    attrs.primary.num_features = 1;
    attrs.secondary.device_type = GHOSTTY_DA_DEVICE_TYPE_VT220;
    attrs.secondary.firmware_version = 1;
    attrs.secondary.rom_cartridge = 0;
    attrs.tertiary.unit_id = 0;
    true
}
