//! Offline asciinema v2 playback. No PTY, clipboard, plugin or shell callbacks are installed.
use std::io::{BufRead, BufReader, Read};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crossbeam_channel::{Receiver, RecvTimeoutError, Sender, bounded};
use parking_lot::Mutex;

use crate::{RenderSnapshot, Rgb, VtWorkerConfig, ffi::GhosttyTerminal};

const INVALID: &str = "录制文件格式无效，请选择 asciinema v2 文件";
const LIMIT: &str = "录制文件超过回放限制";
const VT_ERROR: &str = "无法创建回放画面";
const MAX_BYTES: u64 = 128 * 1024 * 1024;
const MAX_FRAMES: usize = 1_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MarkerKind {
    Prompt,
    Input,
    Output,
    Finished,
    Bookmark,
}

impl MarkerKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Prompt => "提示符",
            Self::Input => "命令输入",
            Self::Output => "命令输出",
            Self::Finished => "命令结束",
            Self::Bookmark => "书签",
        }
    }

    pub fn is_osc133(self) -> bool {
        !matches!(self, Self::Bookmark)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Marker {
    pub at: Duration,
    pub kind: MarkerKind,
}

/// Returns the last marker strictly earlier than `position`.
pub fn prev_marker(markers: &[Marker], position: Duration) -> Option<Marker> {
    let idx = markers.partition_point(|m| m.at < position);
    idx.checked_sub(1).map(|i| markers[i])
}

/// Returns the first marker strictly later than `position`.
pub fn next_marker(markers: &[Marker], position: Duration) -> Option<Marker> {
    let idx = markers.partition_point(|m| m.at <= position);
    markers.get(idx).copied()
}

#[derive(Default)]
struct MarkerScanner {
    prefix: usize,
    kind: Option<MarkerKind>,
}

impl MarkerScanner {
    // OSC sequences can straddle arbitrarily many output records. Keep only the prefix
    // and type, never arbitrary payloads (including escape-sequence parameters).
    fn feed(
        &mut self,
        text: &str,
        at: Duration,
        markers: &mut Vec<Marker>,
    ) -> Result<(), &'static str> {
        const OSC: &[u8] = b"\x1b]133;";
        for b in text.bytes() {
            if self.prefix < OSC.len() {
                self.prefix = if b == OSC[self.prefix] {
                    self.prefix + 1
                } else {
                    usize::from(b == 27)
                };
            } else if self.kind.is_none() {
                self.kind = match b {
                    b'A' => Some(MarkerKind::Prompt),
                    b'B' => Some(MarkerKind::Input),
                    b'C' => Some(MarkerKind::Output),
                    b'D' => Some(MarkerKind::Finished),
                    _ => None,
                };
                if self.kind.is_none() {
                    self.prefix = usize::from(b == 27);
                }
            } else if b == 7 || (self.prefix > OSC.len() && b == b'\\') {
                if markers.len() >= MAX_FRAMES {
                    return Err(LIMIT);
                }
                if let Some(kind) = self.kind.take() {
                    markers.push(Marker { at, kind });
                }
                self.prefix = 0;
            } else if b == 27 {
                self.prefix = OSC.len() + 1;
            } else if self.prefix > OSC.len() {
                self.prefix = if b == b']' { 2 } else { 0 };
                self.kind = None;
            }
        }
        Ok(())
    }
}

enum Event {
    Output(String),
    Resize(u16, u16),
}

struct Cast {
    config: VtWorkerConfig,
    frames: Vec<(Duration, Event)>,
    duration: Duration,
    markers: Arc<[Marker]>,
    timestamp: Option<u64>,
}

fn geometry(cols: u64, rows: u64) -> Result<(u16, u16), &'static str> {
    if cols == 0 || rows == 0 || cols > 1024 || rows > 512 || cols * rows > 131_072 {
        return Err(INVALID);
    }
    Ok((cols as u16, rows as u16))
}

impl Cast {
    fn parse(input: impl Read) -> Result<Self, &'static str> {
        Self::parse_with_limits(input, MAX_BYTES, MAX_FRAMES)
    }

    fn parse_with_limits(
        input: impl Read,
        max_bytes: u64,
        max_frames: usize,
    ) -> Result<Self, &'static str> {
        let mut reader = BufReader::new(input.take(max_bytes.saturating_add(1)));
        let mut line = String::new();
        reader.read_line(&mut line).map_err(|_| INVALID)?;
        if reader.get_ref().limit() == 0 {
            return Err(LIMIT);
        }
        let header: serde_json::Value = serde_json::from_str(&line).map_err(|_| INVALID)?;
        if header["version"] != 2 {
            return Err(INVALID);
        }
        let (cols, rows) = geometry(
            header["width"].as_u64().ok_or(INVALID)?,
            header["height"].as_u64().ok_or(INVALID)?,
        )?;
        let mut frames = Vec::new();
        let mut markers = Vec::new();
        let mut scanner = MarkerScanner::default();
        let mut duration = Duration::ZERO;
        loop {
            line.clear();
            let read = reader.read_line(&mut line).map_err(|_| INVALID)?;
            if reader.get_ref().limit() == 0 {
                return Err(LIMIT);
            }
            if read == 0 {
                break;
            }
            if line.trim().is_empty() {
                continue;
            }
            if frames.len() >= max_frames || markers.len() >= max_frames {
                return Err(LIMIT);
            }
            let (seconds, kind, data): (f64, String, String) =
                serde_json::from_str(&line).map_err(|_| INVALID)?;
            let at = Duration::try_from_secs_f64(seconds).map_err(|_| INVALID)?;
            if at < duration || at > Duration::from_secs(365 * 86_400) {
                return Err(INVALID);
            }
            duration = at;
            match kind.as_str() {
                "o" => {
                    scanner.feed(&data, at, &mut markers)?;
                    if markers.len() > max_frames {
                        return Err(LIMIT);
                    }
                    frames.push((at, Event::Output(data)));
                }
                "r" => {
                    let (w, h) = data.split_once('x').ok_or(INVALID)?;
                    let (w, h) = geometry(
                        w.parse().map_err(|_| INVALID)?,
                        h.parse().map_err(|_| INVALID)?,
                    )?;
                    frames.push((at, Event::Resize(w, h)));
                }
                "m" => markers.push(Marker {
                    at,
                    kind: MarkerKind::Bookmark,
                }),
                // Never display recorded keystrokes (which may include credentials).
                _ => (),
            }
        }
        if reader.get_ref().limit() == 0 {
            return Err(LIMIT);
        }
        Ok(Self {
            config: VtWorkerConfig {
                cols,
                rows,
                default_fg: Rgb::new(0xED, 0xED, 0xEF),
                default_bg: Rgb::new(0x09, 0x09, 0x0B),
                ..Default::default()
            },
            frames,
            duration,
            markers: markers.into(),
            timestamp: header["timestamp"].as_u64(),
        })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Speed {
    Half,
    #[default]
    Normal,
    Double,
    Quadruple,
}

impl Speed {
    pub const ALL: [Self; 4] = [Self::Half, Self::Normal, Self::Double, Self::Quadruple];

    pub fn label(self) -> &'static str {
        match self {
            Self::Half => "0.5x",
            Self::Normal => "1x",
            Self::Double => "2x",
            Self::Quadruple => "4x",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Control {
    Toggle,
    Seek(Duration),
    Speed(Speed),
}

#[derive(Default)]
struct Clock {
    position: Duration,
    playing: bool,
    speed: Speed,
}

impl Clock {
    fn tick(&mut self, elapsed: Duration, duration: Duration, control: Option<Control>) {
        if self.playing {
            self.position += match self.speed {
                Speed::Half => elapsed / 2,
                Speed::Normal => elapsed,
                Speed::Double => elapsed * 2,
                Speed::Quadruple => elapsed * 4,
            };
        }
        match control {
            Some(Control::Toggle) => {
                if self.position >= duration && !self.playing {
                    self.position = Duration::ZERO;
                }
                self.playing = !self.playing;
            }
            Some(Control::Speed(speed)) => self.speed = speed,
            Some(Control::Seek(at)) => self.position = at,
            None => (),
        }
        if self.position >= duration {
            self.position = duration;
            self.playing = false;
        }
    }
}

struct Screen {
    terminal: GhosttyTerminal,
    next: usize,
    snapshot: Option<Arc<RenderSnapshot>>,
}

impl Screen {
    fn new(cast: &Cast) -> Result<Self, &'static str> {
        Ok(Self {
            terminal: GhosttyTerminal::new(&cast.config).map_err(|_| VT_ERROR)?,
            next: 0,
            snapshot: None,
        })
    }

    fn seek(
        &mut self,
        cast: &Cast,
        position: Duration,
    ) -> Result<Arc<RenderSnapshot>, &'static str> {
        let end = cast.frames.partition_point(|(at, _)| *at <= position);
        if end < self.next {
            *self = Self::new(cast)?;
        }
        if end == self.next
            && let Some(snapshot) = &self.snapshot
        {
            return Ok(snapshot.clone());
        }
        for (_, event) in &cast.frames[self.next..end] {
            match event {
                Event::Output(text) => self.terminal.vt_write(text.as_bytes()),
                Event::Resize(w, h) => self.terminal.resize(
                    *w,
                    *h,
                    cast.config.cell_width_px,
                    cast.config.cell_height_px,
                ),
            }
        }
        self.next = end;
        let snapshot = Arc::new(self.terminal.extract_snapshot(true).ok_or(VT_ERROR)?);
        self.snapshot = Some(snapshot.clone());
        Ok(snapshot)
    }
}

#[derive(Debug)]
pub struct Frame {
    pub position: Duration,
    pub duration: Duration,
    pub timestamp: Option<u64>,
    pub playing: bool,
    pub speed: Speed,
    pub snapshot: Arc<RenderSnapshot>,
    pub markers: Arc<[Marker]>,
}

type Updates = Arc<Mutex<Option<Result<Frame, &'static str>>>>;

/// Dropping this handle disconnects the worker even when paused. Frames coalesce in one slot.
pub struct Replay {
    controls: Sender<Control>,
    updates: Updates,
}

impl std::fmt::Debug for Replay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Replay").finish_non_exhaustive()
    }
}

impl Replay {
    pub fn open(path: PathBuf, wake: impl Fn() + Send + 'static) -> Result<Self, &'static str> {
        let (controls, rx) = bounded(64);
        let updates = Updates::default();
        let slot = updates.clone();
        std::thread::Builder::new()
            .name("cast-replay".into())
            .spawn(move || {
                let result = std::fs::File::open(path)
                    .map_err(|_| "无法打开录制文件")
                    .and_then(Cast::parse)
                    .and_then(|cast| play(cast, rx, &slot, &wake));
                if let Err(error) = result {
                    *slot.lock() = Some(Err(error));
                    wake();
                }
            })
            .map_err(|_| "无法启动回放")?;
        Ok(Self { controls, updates })
    }

    pub fn control(&self, control: Control) -> bool {
        self.controls.try_send(control).is_ok()
    }

    pub fn take_update(&self) -> Option<Result<Frame, &'static str>> {
        self.updates.lock().take()
    }
}

fn play(
    cast: Cast,
    rx: Receiver<Control>,
    slot: &Updates,
    wake: &impl Fn(),
) -> Result<(), &'static str> {
    let mut screen = Screen::new(&cast)?;
    let mut clock = Clock::default();
    let mut last = Instant::now();
    loop {
        let snapshot = screen.seek(&cast, clock.position)?;
        let update = Frame {
            position: clock.position,
            duration: cast.duration,
            timestamp: cast.timestamp,
            playing: clock.playing,
            speed: clock.speed,
            snapshot,
            markers: cast.markers.clone(),
        };
        let previous = slot.lock().replace(Ok(update));
        if previous.is_none() {
            wake();
        }
        let command = if clock.playing {
            match rx.recv_timeout(Duration::from_millis(16)) {
                Ok(cmd) => Some(cmd),
                Err(RecvTimeoutError::Timeout) => None,
                Err(RecvTimeoutError::Disconnected) => break,
            }
        } else {
            let Ok(cmd) = rx.recv() else {
                break;
            };
            Some(cmd)
        };
        let now = Instant::now();
        clock.tick(now - last, cast.duration, command);
        last = now;
        for cmd in rx.try_iter().take(63) {
            clock.tick(Duration::ZERO, cast.duration, Some(cmd));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn seeks_rebuild_vt_state_and_ignore_input_across_resizes() {
        let cast = Cast::parse(
            br#"{"version":2,"width":80,"height":24,"timestamp":123}
[0,"o","\u001b[32mhello\u001b[0m\u001b]13"]
[0.1,"i","secret"]
[0.25,"o","3;C\u0007"]
[1,"r","90x32"]
[1,"o"," world\u001b]133;D;0\u001b\\"]
[2,"m","end"]"#
                .as_slice(),
        )
        .unwrap();
        assert_eq!(cast.timestamp, Some(123));
        assert_eq!(cast.markers.len(), 3);
        assert_eq!(
            cast.markers[0],
            Marker {
                at: Duration::from_millis(250),
                kind: MarkerKind::Output
            }
        );
        assert_eq!(cast.markers[1].kind, MarkerKind::Finished);
        assert_eq!(cast.markers[2].kind, MarkerKind::Bookmark);

        // Prev / next marker jump helpers.
        assert_eq!(
            next_marker(&cast.markers, Duration::ZERO),
            Some(cast.markers[0])
        );
        assert_eq!(
            next_marker(&cast.markers, Duration::from_millis(250)),
            Some(cast.markers[1])
        );
        assert_eq!(
            prev_marker(&cast.markers, Duration::from_secs(2)),
            Some(cast.markers[1])
        );
        assert_eq!(prev_marker(&cast.markers, Duration::ZERO), None);

        let mut screen = Screen::new(&cast).unwrap();
        let end = screen.seek(&cast, cast.duration).unwrap();
        assert_eq!(end.cols, 90);
        assert_eq!(end.grid.plain_text().trim(), "hello world");
        assert!(!end.grid.plain_text().contains("secret"));
        let start = screen.seek(&cast, Duration::ZERO).unwrap();
        assert_eq!(start.cols, 80);
        assert_eq!(start.grid.plain_text().trim(), "hello");
        assert_eq!(screen.seek(&cast, cast.duration).unwrap().grid, end.grid);
    }

    #[test]
    fn clock_pauses_scales_seeks_and_restarts() {
        let mut clock = Clock::default();
        let end = Duration::from_secs(10);
        clock.tick(end, end, Some(Control::Toggle));
        for (speed, ms) in [
            (Speed::Half, 500),
            (Speed::Normal, 1000),
            (Speed::Double, 2000),
            (Speed::Quadruple, 4000),
        ] {
            let before = clock.position;
            clock.tick(Duration::ZERO, end, Some(Control::Speed(speed)));
            clock.tick(Duration::from_secs(1), end, None);
            assert_eq!(clock.position - before, Duration::from_millis(ms));
        }
        clock.tick(Duration::ZERO, end, Some(Control::Toggle));
        clock.tick(end, end, None);
        assert_eq!(clock.position, Duration::from_millis(7500));
        clock.tick(end, end, Some(Control::Seek(end * 2)));
        assert!(!clock.playing);
        clock.tick(end, end, Some(Control::Toggle));
        assert!(clock.playing && clock.position.is_zero());
    }

    #[test]
    fn rejects_unsafe_geometry_bad_version_oversize_and_out_of_order_events() {
        for data in [
            "",
            "not json",
            r#"{"version":1,"width":80,"height":24}"#,
            r#"{"version":2,"width":65535,"height":65535}"#,
            r#"{"version":2,"width":0,"height":24}"#,
            "{\"version\":2,\"width\":80,\"height\":24}\n[1,\"r\",\"0x0\"]",
            "{\"version\":2,\"width\":80,\"height\":24}\n[1,\"r\",\"bad\"]",
            "{\"version\":2,\"width\":80,\"height\":24}\n[-1,\"o\",\"x\"]",
            "{\"version\":2,\"width\":80,\"height\":24}\n[1,\"o\",\"x\"]\n[0,\"o\",\"y\"]",
        ] {
            assert!(
                Cast::parse(data.as_bytes()).is_err(),
                "expected parse failure for: {data}"
            );
        }

        // Oversize byte limit rejection.
        let sample = "{\"version\":2,\"width\":80,\"height\":24}\n[0,\"o\",\"hello world\"]\n";
        assert_eq!(
            Cast::parse_with_limits(sample.as_bytes(), 32, 100).err(),
            Some(LIMIT)
        );

        // Oversize frame count rejection.
        let many = "{\"version\":2,\"width\":80,\"height\":24}\n[0,\"o\",\"a\"]\n[1,\"o\",\"b\"]\n[2,\"o\",\"c\"]\n";
        assert_eq!(
            Cast::parse_with_limits(many.as_bytes(), 4096, 2).err(),
            Some(LIMIT)
        );
    }

    #[test]
    fn worker_loads_seeks_scales_and_plays_off_calling_thread() {
        let path =
            std::env::temp_dir().join(format!("vard-vt-replay-test-{}.cast", std::process::id()));
        let payload = concat!(
            "{\"version\":2,\"width\":80,\"height\":24,\"timestamp\":1710000000}\n",
            "[0.0,\"o\",\"\\u001b]133;A\\u0007$ echo first\\r\\n\"]\n",
            "[0.5,\"o\",\"\\u001b]133;C\\u0007first-output\\r\\n\\u001b]133;D;0\\u0007\"]\n",
            "[1.0,\"o\",\"second-output\\r\\n\"]\n"
        );
        std::fs::write(&path, payload).unwrap();

        let wakes = Arc::new(AtomicUsize::new(0));
        let wakes_clone = wakes.clone();
        let replay = Replay::open(path.clone(), move || {
            wakes_clone.fetch_add(1, Ordering::AcqRel);
        })
        .unwrap();

        let wait_frame_matching =
            |replay: &Replay, mut pred: Box<dyn FnMut(&Frame) -> bool>| -> Frame {
                let deadline = Instant::now() + Duration::from_secs(5);
                while Instant::now() < deadline {
                    if let Some(res) = replay.take_update() {
                        let frame = res.expect("valid replay frame");
                        if pred(&frame) {
                            return frame;
                        }
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                panic!("timed out waiting for matching replay frame");
            };

        let first = wait_frame_matching(&replay, Box::new(|_| true));
        assert_eq!(first.duration, Duration::from_secs(1));
        assert_eq!(first.markers.len(), 3);
        assert!(first.snapshot.grid.plain_text().contains("echo first"));
        assert!(!first.snapshot.grid.plain_text().contains("second-output"));
        assert!(wakes.load(Ordering::Acquire) >= 1);

        assert!(replay.control(Control::Speed(Speed::Quadruple)));
        assert!(replay.control(Control::Seek(Duration::from_secs(1))));
        let sought = wait_frame_matching(
            &replay,
            Box::new(|f| f.speed == Speed::Quadruple && f.position == Duration::from_secs(1)),
        );
        assert_eq!(sought.speed, Speed::Quadruple);
        assert_eq!(sought.position, Duration::from_secs(1));
        assert!(sought.snapshot.grid.plain_text().contains("second-output"));

        // Seek back to start and verify state was cleanly rebuilt.
        assert!(replay.control(Control::Seek(Duration::ZERO)));
        let rewound = wait_frame_matching(&replay, Box::new(|f| f.position == Duration::ZERO));
        assert!(!rewound.snapshot.grid.plain_text().contains("second-output"));

        drop(replay);
        let _ = std::fs::remove_file(path);
    }
}
