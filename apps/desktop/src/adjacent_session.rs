//! Creation forms for adjacent terminal transports: Container Exec (`docker` / `kubectl`) and
//! local Serial Console sessions.

use std::path::PathBuf;

use app_kernel::{
    AppCommand, Environment, SavedAdjacentSession, SavedAdjacentTransport, VaultHost,
};
use app_kit::{EnvironmentTokens, icons};
use crossbeam_channel::{Receiver, bounded};
use rune::{Color, El, ScrollSpec, TextStyle, Tx, col, el, icon, row, spacer, text};
use rune_kit::TextInput;
use ssh_core::{
    ContainerExecConfig, ContainerExecKind, DiscoveredContainerTarget, SerialConfig,
    SerialDataBits, SerialFlowControl, SerialParity, SerialStopBits, discover_docker_containers,
    discover_kubernetes_pods, discover_serial_ports,
};

use crate::DesktopApp;
use crate::tick::TickInput;
use crate::ui_overlays::push_centered_modal_opts;

pub const ADJACENT_MODAL_KEY: &str = "vard-adjacent-session-modal";
pub const ADJACENT_MODE_CONTAINER_BTN_KEY: &str = "adjacent-mode-container";
pub const ADJACENT_MODE_SERIAL_BTN_KEY: &str = "adjacent-mode-serial";
pub const ADJACENT_KIND_DOCKER_BTN_KEY: &str = "adjacent-kind-docker";
pub const ADJACENT_KIND_K8S_BTN_KEY: &str = "adjacent-kind-k8s";
pub const ADJACENT_CONTAINER_TARGET_INPUT_KEY: &str = "adjacent-container-target-input";
pub const ADJACENT_NAMESPACE_INPUT_KEY: &str = "adjacent-namespace-input";
pub const ADJACENT_CONTAINER_NAME_INPUT_KEY: &str = "adjacent-container-name-input";
pub const ADJACENT_COMMAND_INPUT_KEY: &str = "adjacent-container-command-input";
pub const ADJACENT_OPEN_CONTAINER_BTN_KEY: &str = "adjacent-open-container-btn";
pub const ADJACENT_SERIAL_PORT_INPUT_KEY: &str = "adjacent-serial-port-input";
pub const ADJACENT_SERIAL_BAUD_INPUT_KEY: &str = "adjacent-serial-baud-input";
pub const ADJACENT_SERIAL_OPEN_BTN_KEY: &str = "adjacent-serial-open-btn";
pub const ADJACENT_SERIAL_ERROR_KEY: &str = "adjacent-serial-error";
pub const ADJACENT_CONTAINER_ERROR_KEY: &str = "adjacent-container-error";
pub const ADJACENT_CANCEL_BTN_KEY: &str = "adjacent-cancel-btn";
pub const ADJACENT_ENV_DEV_BTN_KEY: &str = "adjacent-env-dev";
pub const ADJACENT_ENV_STAGING_BTN_KEY: &str = "adjacent-env-staging";
pub const ADJACENT_ENV_PROD_BTN_KEY: &str = "adjacent-env-prod";
pub const ADJACENT_DISCOVER_BTN_KEY: &str = "adjacent-discover-btn";
pub const ADJACENT_SAVE_BTN_KEY: &str = "adjacent-save-btn";

#[derive(Debug)]
enum AdjacentDiscoveryOutcome {
    Containers {
        kind: ContainerExecKind,
        result: Result<Vec<DiscoveredContainerTarget>, String>,
    },
    SerialPorts(Vec<String>),
}

pub fn adjacent_serial_data_bits_btn_key(bits: SerialDataBits) -> String {
    format!("adjacent-serial-bits-{}", bits as u8)
}

pub fn adjacent_serial_parity_btn_key(parity: SerialParity) -> &'static str {
    match parity {
        SerialParity::None => "adjacent-serial-parity-none",
        SerialParity::Odd => "adjacent-serial-parity-odd",
        SerialParity::Even => "adjacent-serial-parity-even",
    }
}

pub fn adjacent_serial_stop_bits_btn_key(stop: SerialStopBits) -> &'static str {
    match stop {
        SerialStopBits::One => "adjacent-serial-stop-one",
        SerialStopBits::Two => "adjacent-serial-stop-two",
    }
}

pub fn adjacent_serial_flow_btn_key(flow: SerialFlowControl) -> &'static str {
    match flow {
        SerialFlowControl::None => "adjacent-serial-flow-none",
        SerialFlowControl::Software => "adjacent-serial-flow-software",
        SerialFlowControl::Hardware => "adjacent-serial-flow-hardware",
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdjacentSessionMode {
    Container,
    Serial,
}

#[derive(Debug)]
pub struct AdjacentSessionModalState {
    pub mode: AdjacentSessionMode,
    pub environment: Environment,
    pub container_kind: ContainerExecKind,
    pub container_target_edit: rune::TextEdit,
    pub namespace_edit: rune::TextEdit,
    pub container_name_edit: rune::TextEdit,
    pub command_edit: rune::TextEdit,
    pub serial_port_edit: rune::TextEdit,
    pub serial_baud_edit: rune::TextEdit,
    pub data_bits: SerialDataBits,
    pub parity: SerialParity,
    pub stop_bits: SerialStopBits,
    pub flow_control: SerialFlowControl,
    pub discovered_containers: Vec<DiscoveredContainerTarget>,
    pub discovered_serial_ports: Vec<String>,
    pub discover_in_flight: bool,
    discover_rx: Option<Receiver<AdjacentDiscoveryOutcome>>,
    pub pending_delete_id: Option<String>,
    pub notice: Option<String>,
    pub error: Option<String>,
}

impl AdjacentSessionModalState {
    pub fn new(mode: AdjacentSessionMode) -> Self {
        let default_port = if cfg!(windows) {
            "COM1"
        } else {
            "/dev/ttyUSB0"
        };
        Self {
            mode,
            environment: Environment::Dev,
            container_kind: ContainerExecKind::Docker,
            container_target_edit: rune::TextEdit::default(),
            namespace_edit: rune::TextEdit::default(),
            container_name_edit: rune::TextEdit::default(),
            command_edit: rune::TextEdit::new("/bin/sh"),
            serial_port_edit: rune::TextEdit::new(default_port),
            serial_baud_edit: rune::TextEdit::new("115200"),
            data_bits: SerialDataBits::Eight,
            parity: SerialParity::None,
            stop_bits: SerialStopBits::One,
            flow_control: SerialFlowControl::None,
            discovered_containers: Vec::new(),
            discovered_serial_ports: Vec::new(),
            discover_in_flight: false,
            discover_rx: None,
            pending_delete_id: None,
            notice: None,
            error: None,
        }
    }

    /// Spawns a non-blocking background thread to enumerate Docker containers, Kubernetes pods,
    /// or OS serial ports (zero UI-thread I/O).
    pub fn start_discovery(&mut self, wake: impl Fn() + Send + 'static) {
        if self.discover_in_flight {
            return;
        }
        let mode = self.mode;
        let kind = self.container_kind;
        let namespace = trimmed_option(&self.namespace_edit.text);
        let (tx, rx) = bounded(1);
        self.discover_in_flight = true;
        self.discover_rx = Some(rx);
        self.error = None;
        self.notice = Some("正在后台探测本机可用目标…".to_owned());
        let spawned = std::thread::Builder::new()
            .name("vard-adjacent-discover".to_owned())
            .spawn(move || {
                let outcome = match mode {
                    AdjacentSessionMode::Container => {
                        let res = match kind {
                            ContainerExecKind::Docker => discover_docker_containers(),
                            ContainerExecKind::Kubernetes => {
                                discover_kubernetes_pods(namespace.as_deref())
                            }
                        };
                        AdjacentDiscoveryOutcome::Containers { kind, result: res }
                    }
                    AdjacentSessionMode::Serial => {
                        AdjacentDiscoveryOutcome::SerialPorts(discover_serial_ports())
                    }
                };
                let _ = tx.send(outcome);
                wake();
            });
        if spawned.is_err() {
            self.discover_in_flight = false;
            self.discover_rx = None;
            self.error = Some("无法启动后台探测线程，请稍后重试。".to_owned());
        }
    }

    /// Non-blocking `Ingest` poll for background discovery completions.
    pub fn poll_discovery(&mut self) -> bool {
        let Some(rx) = self.discover_rx.as_ref() else {
            return false;
        };
        match rx.try_recv() {
            Ok(outcome) => {
                self.discover_in_flight = false;
                self.discover_rx = None;
                match outcome {
                    AdjacentDiscoveryOutcome::Containers { kind, result } => {
                        if self.mode != AdjacentSessionMode::Container
                            || self.container_kind != kind
                        {
                            self.notice = None;
                            return true;
                        }
                        match result {
                            Ok(list) => {
                                let count = list.len();
                                self.discovered_containers = list;
                                self.error = None;
                                self.notice = Some(if count == 0 {
                                    "未探测到运行中的容器或 Pod。".to_owned()
                                } else {
                                    format!("已探测到 {count} 个容器目标，点击即可填充。")
                                });
                            }
                            Err(err) => {
                                self.notice = None;
                                self.error = Some(err);
                            }
                        }
                    }
                    AdjacentDiscoveryOutcome::SerialPorts(ports) => {
                        if self.mode != AdjacentSessionMode::Serial {
                            self.notice = None;
                            return true;
                        }
                        let count = ports.len();
                        self.discovered_serial_ports = ports;
                        self.error = None;
                        self.notice = Some(if count == 0 {
                            "未探测到本机串口设备。".to_owned()
                        } else {
                            format!("已探测到 {count} 个本机串口，点击即可填充。")
                        });
                    }
                }
                true
            }
            Err(crossbeam_channel::TryRecvError::Empty) => false,
            Err(crossbeam_channel::TryRecvError::Disconnected) => {
                self.discover_in_flight = false;
                self.discover_rx = None;
                self.notice = None;
                true
            }
        }
    }

    pub fn apply_discovered_container(&mut self, item: &DiscoveredContainerTarget) {
        self.container_kind = item.kind;
        self.container_target_edit = rune::TextEdit::new(&item.target);
        if let Some(ns) = item.namespace.as_deref() {
            self.namespace_edit = rune::TextEdit::new(ns);
        }
        if let Some(container) = item.container.as_deref() {
            self.container_name_edit = rune::TextEdit::new(container);
        }
        self.error = None;
    }

    pub fn build_saved_session(&self) -> Result<SavedAdjacentSession, String> {
        match self.mode {
            AdjacentSessionMode::Container => {
                let config = self.build_container_config()?;
                let is_kubernetes = config.kind == ContainerExecKind::Kubernetes;
                let prefix = if is_kubernetes { "k8s" } else { "docker" };
                let id = match (&config.namespace, &config.container) {
                    (Some(ns), Some(c)) => format!("{prefix}:{ns}/{}/{c}", config.target),
                    (Some(ns), None) => format!("{prefix}:{ns}/{}", config.target),
                    _ => format!("{prefix}:{}", config.target),
                };
                let label = match &config.namespace {
                    Some(ns) => format!("{prefix} {ns}/{}", config.target),
                    None => format!("{prefix} {}", config.target),
                };
                let command_text = self.command_edit.text.trim();
                Ok(SavedAdjacentSession {
                    id,
                    label,
                    environment: config.environment,
                    transport: SavedAdjacentTransport::Container {
                        is_kubernetes,
                        target: config.target,
                        namespace: config.namespace,
                        container: config.container,
                        command: if command_text.is_empty() {
                            "/bin/sh".to_owned()
                        } else {
                            command_text.to_owned()
                        },
                    },
                })
            }
            AdjacentSessionMode::Serial => {
                let config = self.build_serial_config()?;
                let port_str = config.port_name.display().to_string();
                let parity = match config.parity {
                    SerialParity::None => "none",
                    SerialParity::Odd => "odd",
                    SerialParity::Even => "even",
                }
                .to_owned();
                let flow_control = match config.flow_control {
                    SerialFlowControl::None => "none",
                    SerialFlowControl::Software => "software",
                    SerialFlowControl::Hardware => "hardware",
                }
                .to_owned();
                Ok(SavedAdjacentSession {
                    id: format!("serial:{port_str}@{}", config.baud_rate),
                    label: format!("{port_str} ({} bps)", config.baud_rate),
                    environment: config.environment,
                    transport: SavedAdjacentTransport::Serial {
                        port_name: port_str,
                        baud_rate: config.baud_rate,
                        data_bits: config.data_bits as u8,
                        parity,
                        stop_bits: match config.stop_bits {
                            SerialStopBits::One => 1,
                            SerialStopBits::Two => 2,
                        },
                        flow_control,
                    },
                })
            }
        }
    }

    pub fn apply_saved_session(&mut self, saved: &SavedAdjacentSession) {
        self.environment = saved.environment;
        self.pending_delete_id = None;
        self.error = None;
        self.notice = Some(format!("已载入配置：{}", saved.label));
        match &saved.transport {
            SavedAdjacentTransport::Container {
                is_kubernetes,
                target,
                namespace,
                container,
                command,
            } => {
                self.mode = AdjacentSessionMode::Container;
                self.container_kind = if *is_kubernetes {
                    ContainerExecKind::Kubernetes
                } else {
                    ContainerExecKind::Docker
                };
                self.container_target_edit = rune::TextEdit::new(target);
                self.namespace_edit = rune::TextEdit::new(namespace.as_deref().unwrap_or(""));
                self.container_name_edit = rune::TextEdit::new(container.as_deref().unwrap_or(""));
                self.command_edit = rune::TextEdit::new(command);
            }
            SavedAdjacentTransport::Serial {
                port_name,
                baud_rate,
                data_bits,
                parity,
                stop_bits,
                flow_control,
            } => {
                self.mode = AdjacentSessionMode::Serial;
                self.serial_port_edit = rune::TextEdit::new(port_name);
                self.serial_baud_edit = rune::TextEdit::new(baud_rate.to_string());
                self.data_bits = match data_bits {
                    5 => SerialDataBits::Five,
                    6 => SerialDataBits::Six,
                    7 => SerialDataBits::Seven,
                    _ => SerialDataBits::Eight,
                };
                self.parity = match parity.as_str() {
                    "odd" => SerialParity::Odd,
                    "even" => SerialParity::Even,
                    _ => SerialParity::None,
                };
                self.stop_bits = if *stop_bits == 2 {
                    SerialStopBits::Two
                } else {
                    SerialStopBits::One
                };
                self.flow_control = match flow_control.as_str() {
                    "software" => SerialFlowControl::Software,
                    "hardware" => SerialFlowControl::Hardware,
                    _ => SerialFlowControl::None,
                };
            }
        }
    }

    pub fn build_container_config(&self) -> Result<ContainerExecConfig, String> {
        let target = self.container_target_edit.text.trim().to_owned();
        if target.is_empty() {
            return Err(if self.container_kind == ContainerExecKind::Kubernetes {
                "请输入 Pod 名称。".to_owned()
            } else {
                "请输入容器名称或 ID。".to_owned()
            });
        }
        let namespace = trimmed_option(&self.namespace_edit.text);
        let container = trimmed_option(&self.container_name_edit.text);
        let command = parse_command_line(&self.command_edit.text)?;
        Ok(ContainerExecConfig {
            kind: self.container_kind,
            target,
            command,
            namespace,
            container,
            cols: 80,
            rows: 24,
            environment: self.environment,
        })
    }

    pub fn build_serial_config(&self) -> Result<SerialConfig, String> {
        let port = self.serial_port_edit.text.trim();
        if port.is_empty() {
            return Err("请输入串口名称（例如 COM1 或 /dev/ttyUSB0）。".to_owned());
        }
        let baud_rate = self
            .serial_baud_edit
            .text
            .trim()
            .parse::<u32>()
            .map_err(|_| "波特率必须是正整数。".to_owned())?;
        if baud_rate == 0 {
            return Err("波特率必须大于 0。".to_owned());
        }
        Ok(SerialConfig {
            port_name: PathBuf::from(port),
            baud_rate,
            data_bits: self.data_bits,
            parity: self.parity,
            stop_bits: self.stop_bits,
            flow_control: self.flow_control,
            environment: self.environment,
        })
    }
}

fn trimmed_option(value: &str) -> Option<String> {
    let trimmed = value.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

/// Splits a container command into argv entries, honoring simple single/double quotes and
/// backslash escapes. An empty command defaults to `/bin/sh`.
pub fn parse_command_line(input: &str) -> Result<Vec<String>, String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut has_token = false;
    let mut quote: Option<char> = None;
    let mut chars = input.chars();
    while let Some(ch) = chars.next() {
        if let Some(active_quote) = quote {
            if ch == active_quote {
                quote = None;
            } else {
                current.push(ch);
            }
            has_token = true;
            continue;
        }
        match ch {
            '\'' | '"' => {
                quote = Some(ch);
                has_token = true;
            }
            '\\' => {
                let Some(escaped) = chars.next() else {
                    return Err("命令不能以反斜杠结尾。".to_owned());
                };
                current.push(escaped);
                has_token = true;
            }
            c if c.is_whitespace() => {
                if has_token {
                    args.push(std::mem::take(&mut current));
                    has_token = false;
                }
            }
            c => {
                current.push(c);
                has_token = true;
            }
        }
    }
    if quote.is_some() {
        return Err("命令中的引号未闭合。".to_owned());
    }
    if has_token {
        args.push(current);
    }
    if args.is_empty() {
        args.push("/bin/sh".to_owned());
    }
    Ok(args)
}

type SegmentedOption = (String, String, Box<dyn Fn(&mut DesktopApp, &mut Tx)>);

fn segmented_row(
    tokens: &EnvironmentTokens,
    key: &str,
    active_index: usize,
    options: Vec<SegmentedOption>,
) -> El {
    let count = options.len();
    let mut row_el = row()
        .key(key.to_owned())
        .w_full()
        .h(28.0)
        .px(2.0)
        .py(2.0)
        .gap(2.0)
        .radius(6.0)
        .fill(tokens.chrome_bg)
        .border(1.0, tokens.border_hairline)
        .items_center()
        .equal_columns(count)
        .child(
            el().h(22.0)
                .radius(5.0)
                .fill(tokens.active_bg)
                .motion(tokens.kit.motion.control)
                .a11y_hidden()
                .grid_cell(active_index),
        );
    for (index, (button_key, label, on_press)) in options.into_iter().enumerate() {
        let active = index == active_index;
        row_el = row_el.child(
            el().key(button_key)
                .role("tab")
                .label(label.clone())
                .h(22.0)
                .px(8.0)
                .radius(5.0)
                .items_center()
                .justify_center()
                .fill(Color::TRANSPARENT)
                .hover_fill(if active {
                    Color::TRANSPARENT
                } else {
                    tokens.hover_bg
                })
                .grid_cell(index)
                .on_press(move |app: &mut DesktopApp, tx: &mut Tx| on_press(app, tx))
                .child(
                    text(label)
                        .font(TextStyle::new(11.0, if active { 600.0 } else { 400.0 }))
                        .color(if active {
                            tokens.terminal_fg
                        } else {
                            tokens.fg_muted
                        })
                        .single_line(),
                ),
        );
    }
    row_el
}

fn field(label: &str, input: El, tokens: &EnvironmentTokens) -> El {
    col()
        .key(format!("adjacent-field-{label}"))
        .w_full()
        .gap(3.0)
        .child(
            text(label)
                .font(TextStyle::new(11.0, 500.0))
                .color(tokens.fg_secondary),
        )
        .child(input)
}

pub fn build_adjacent_session_modal(
    app: &DesktopApp,
    tokens: &EnvironmentTokens,
    overlays: &mut Vec<El>,
) {
    let Some(state) = app.app_state.shell_ui.adjacent_session.as_ref() else {
        return;
    };
    let mode = state.mode;
    let container_kind = state.container_kind;

    let mode_index = usize::from(mode == AdjacentSessionMode::Serial);
    let mode_row = segmented_row(
        tokens,
        "adjacent-mode-row",
        mode_index,
        vec![
            (
                ADJACENT_MODE_CONTAINER_BTN_KEY.to_owned(),
                "容器执行".to_owned(),
                Box::new(|app, _tx| {
                    if let Some(modal) = app.app_state.shell_ui.adjacent_session.as_mut() {
                        modal.mode = AdjacentSessionMode::Container;
                        modal.pending_delete_id = None;
                        modal.error = None;
                    }
                }),
            ),
            (
                ADJACENT_MODE_SERIAL_BTN_KEY.to_owned(),
                "串口控制台".to_owned(),
                Box::new(|app, _tx| {
                    if let Some(modal) = app.app_state.shell_ui.adjacent_session.as_mut() {
                        modal.mode = AdjacentSessionMode::Serial;
                        modal.pending_delete_id = None;
                        modal.error = None;
                    }
                }),
            ),
        ],
    );

    let env_index = match state.environment {
        Environment::Dev => 0,
        Environment::Staging => 1,
        Environment::Prod => 2,
    };
    let env_segmented = segmented_row(
        tokens,
        "adjacent-env-segmented",
        env_index,
        vec![
            (
                ADJACENT_ENV_DEV_BTN_KEY.to_owned(),
                "开发".to_owned(),
                Box::new(|app, _tx| {
                    if let Some(modal) = app.app_state.shell_ui.adjacent_session.as_mut() {
                        modal.environment = Environment::Dev;
                        modal.error = None;
                    }
                }),
            ),
            (
                ADJACENT_ENV_STAGING_BTN_KEY.to_owned(),
                "预发".to_owned(),
                Box::new(|app, _tx| {
                    if let Some(modal) = app.app_state.shell_ui.adjacent_session.as_mut() {
                        modal.environment = Environment::Staging;
                        modal.error = None;
                    }
                }),
            ),
            (
                ADJACENT_ENV_PROD_BTN_KEY.to_owned(),
                "生产".to_owned(),
                Box::new(|app, _tx| {
                    if let Some(modal) = app.app_state.shell_ui.adjacent_session.as_mut() {
                        modal.environment = Environment::Prod;
                        modal.error = None;
                    }
                }),
            ),
        ],
    );
    let env_row = row()
        .key("adjacent-env-row")
        .w_full()
        .gap(6.0)
        .items_center()
        .child(
            text("运行环境")
                .font(TextStyle::new(11.0, 500.0))
                .color(tokens.fg_secondary),
        )
        .child(el().w(0.0).grow(1.0).min_w(0.0).child(env_segmented));

    let body = if mode == AdjacentSessionMode::Container {
        let kind_index = usize::from(container_kind == ContainerExecKind::Kubernetes);
        let kind_row = segmented_row(
            tokens,
            "adjacent-container-kind-row",
            kind_index,
            vec![
                (
                    ADJACENT_KIND_DOCKER_BTN_KEY.to_owned(),
                    "Docker".to_owned(),
                    Box::new(|app, _tx| {
                        if let Some(modal) = app.app_state.shell_ui.adjacent_session.as_mut() {
                            modal.container_kind = ContainerExecKind::Docker;
                            modal.pending_delete_id = None;
                            modal.error = None;
                        }
                    }),
                ),
                (
                    ADJACENT_KIND_K8S_BTN_KEY.to_owned(),
                    "Kubernetes".to_owned(),
                    Box::new(|app, _tx| {
                        if let Some(modal) = app.app_state.shell_ui.adjacent_session.as_mut() {
                            modal.container_kind = ContainerExecKind::Kubernetes;
                            modal.pending_delete_id = None;
                            modal.error = None;
                        }
                    }),
                ),
            ],
        );

        let target_input = TextInput::new(&state.container_target_edit)
            .placeholder(if container_kind == ContainerExecKind::Kubernetes {
                "Pod 名称"
            } else {
                "容器名称或 ID"
            })
            .plain()
            .width(None)
            .height(26.0)
            .text_style(TextStyle::new(12.0, 400.0).lh(18.0))
            .on_edit(|app: &mut DesktopApp| {
                match app.app_state.shell_ui.adjacent_session.as_mut() {
                    Some(modal) => &mut modal.container_target_edit,
                    None => &mut app.app_state.shell_ui.stale_edit_sink,
                }
            })
            .build(&tokens.kit)
            .key(ADJACENT_CONTAINER_TARGET_INPUT_KEY);

        let mut form = col()
            .key("adjacent-container-form")
            .w_full()
            .gap(10.0)
            .child(field("容器运行时", kind_row, tokens));

        let saved_containers: Vec<SavedAdjacentSession> = app
            .host
            .saved_adjacent_sessions()
            .into_iter()
            .filter(|s| matches!(s.transport, SavedAdjacentTransport::Container { .. }))
            .collect();
        if !saved_containers.is_empty() {
            let mut saved_list = col().key("adjacent-saved-containers").w_full().gap(4.0);
            for (idx, item) in saved_containers.into_iter().take(6).enumerate() {
                let item_for_apply = item.clone();
                let id_for_del = item.id.clone();
                saved_list = saved_list.child(
                    row()
                        .key(format!("adjacent-saved-container-{idx}"))
                        .w_full()
                        .gap(6.0)
                        .items_center()
                        .px(8.0)
                        .py(4.0)
                        .radius(5.0)
                        .fill(tokens.chrome_bg)
                        .border(1.0, tokens.border_hairline)
                        .child(
                            el().w(0.0)
                                .grow(1.0)
                                .min_w(0.0)
                                .role("button")
                                .label(format!("载入 {}", item.label))
                                .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                                    if let Some(modal) =
                                        app.app_state.shell_ui.adjacent_session.as_mut()
                                    {
                                        modal.apply_saved_session(&item_for_apply);
                                    }
                                    tx.instant();
                                })
                                .child(
                                    text(item.label.clone())
                                        .font(TextStyle::new(11.0, 500.0).mono())
                                        .color(tokens.terminal_fg)
                                        .truncate(),
                                ),
                        )
                        .child({
                            let confirming =
                                state.pending_delete_id.as_deref() == Some(item.id.as_str());
                            let id_for_btn = id_for_del.clone();
                            if confirming {
                                el().key(format!("adjacent-saved-container-del-confirm-{idx}"))
                                    .role("button")
                                    .label(format!("确认删除 {}", item.label))
                                    .px(6.0)
                                    .py(2.0)
                                    .radius(4.0)
                                    .fill(tokens.err_bg)
                                    .border(1.0, tokens.err_fg.alpha(0.35))
                                    .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                                        if let Some(modal) =
                                            app.app_state.shell_ui.adjacent_session.as_mut()
                                        {
                                            modal.pending_delete_id = None;
                                        }
                                        app.dispatch_input(
                                            TickInput::Command(AppCommand::DeleteAdjacentSession {
                                                id: id_for_btn.clone(),
                                            }),
                                            tx,
                                        );
                                        tx.instant();
                                    })
                                    .child(
                                        text("确认删除")
                                            .font(TextStyle::new(10.0, 600.0))
                                            .color(tokens.err_fg)
                                            .single_line(),
                                    )
                            } else {
                                el().key(format!("adjacent-saved-container-del-{idx}"))
                                    .role("button")
                                    .label(format!("删除 {}", item.label))
                                    .size(20.0, 20.0)
                                    .items_center()
                                    .justify_center()
                                    .radius(4.0)
                                    .hover_fill(tokens.hover_bg)
                                    .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                                        if let Some(modal) =
                                            app.app_state.shell_ui.adjacent_session.as_mut()
                                        {
                                            modal.pending_delete_id = Some(id_for_btn.clone());
                                        }
                                        tx.instant();
                                    })
                                    .child(icon(&icons::CLOSE, 10.0).color(tokens.fg_muted))
                            }
                        }),
                );
            }
            form = form.child(field("已保存配置", saved_list, tokens));
        }

        let discover_btn = el()
            .key(ADJACENT_DISCOVER_BTN_KEY)
            .role("button")
            .label("探测本机目标")
            .disabled(state.discover_in_flight)
            .px(8.0)
            .py(4.0)
            .radius(5.0)
            .fill(tokens.chrome_bg)
            .border(1.0, tokens.border_hairline)
            .hover_fill(tokens.hover_bg)
            .on_press(|app: &mut DesktopApp, tx: &mut Tx| {
                let wake = app.host.wake_callback();
                if let Some(modal) = app.app_state.shell_ui.adjacent_session.as_mut() {
                    modal.start_discovery(wake);
                }
                tx.instant();
            })
            .child(
                text(if state.discover_in_flight {
                    "正在探测…"
                } else {
                    "探测本机目标"
                })
                .font(TextStyle::new(10.5, 500.0))
                .color(tokens.fg_secondary),
            );
        let target_header = row()
            .w_full()
            .items_center()
            .gap(6.0)
            .child(el().w(0.0).grow(1.0).min_w(0.0).child(target_input))
            .child(discover_btn);
        let matching_discovered: Vec<DiscoveredContainerTarget> = state
            .discovered_containers
            .iter()
            .filter(|c| c.kind == container_kind)
            .take(8)
            .cloned()
            .collect();
        let mut target_col = col().w_full().gap(5.0).child(target_header);
        if !matching_discovered.is_empty() {
            let mut list = col()
                .key("adjacent-discovered-containers")
                .w_full()
                .gap(3.0);
            for (idx, item) in matching_discovered.into_iter().enumerate() {
                let display = if item.detail.is_empty() {
                    item.target.clone()
                } else {
                    format!("{}  ({})", item.target, item.detail)
                };
                let picked = item.clone();
                list = list.child(
                    el().key(format!("adjacent-discovered-container-{idx}"))
                        .role("button")
                        .label(format!("填充 {}", item.target))
                        .w_full()
                        .px(8.0)
                        .py(4.0)
                        .radius(4.0)
                        .fill(tokens.surface_bg)
                        .border(1.0, tokens.border_hairline)
                        .hover_fill(tokens.hover_bg)
                        .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                            if let Some(modal) = app.app_state.shell_ui.adjacent_session.as_mut() {
                                modal.apply_discovered_container(&picked);
                            }
                            tx.instant();
                        })
                        .child(
                            text(display)
                                .font(TextStyle::new(10.5, 400.0).mono())
                                .color(tokens.terminal_fg)
                                .truncate(),
                        ),
                );
            }
            target_col = target_col.child(list);
        }
        form = form.child(field(
            if container_kind == ContainerExecKind::Kubernetes {
                "Pod 名称"
            } else {
                "容器名称或 ID"
            },
            target_col,
            tokens,
        ));

        if container_kind == ContainerExecKind::Kubernetes {
            let namespace_input = TextInput::new(&state.namespace_edit)
                .placeholder("命名空间（可选）")
                .plain()
                .width(None)
                .height(26.0)
                .text_style(TextStyle::new(12.0, 400.0).lh(18.0))
                .on_edit(|app: &mut DesktopApp| {
                    match app.app_state.shell_ui.adjacent_session.as_mut() {
                        Some(modal) => &mut modal.namespace_edit,
                        None => &mut app.app_state.shell_ui.stale_edit_sink,
                    }
                })
                .build(&tokens.kit)
                .key(ADJACENT_NAMESPACE_INPUT_KEY);
            let container_input = TextInput::new(&state.container_name_edit)
                .placeholder("容器名（可选，默认取 Pod 首个容器）")
                .plain()
                .width(None)
                .height(26.0)
                .text_style(TextStyle::new(12.0, 400.0).lh(18.0))
                .on_edit(|app: &mut DesktopApp| {
                    match app.app_state.shell_ui.adjacent_session.as_mut() {
                        Some(modal) => &mut modal.container_name_edit,
                        None => &mut app.app_state.shell_ui.stale_edit_sink,
                    }
                })
                .build(&tokens.kit)
                .key(ADJACENT_CONTAINER_NAME_INPUT_KEY);
            form = form
                .child(field("命名空间", namespace_input, tokens))
                .child(field("容器名称", container_input, tokens));
        }

        let command_input = TextInput::new(&state.command_edit)
            .placeholder("默认 /bin/sh，可填写带引号的命令与参数")
            .plain()
            .width(None)
            .height(26.0)
            .text_style(TextStyle::new(12.0, 400.0).mono().lh(18.0))
            .on_edit(|app: &mut DesktopApp| {
                match app.app_state.shell_ui.adjacent_session.as_mut() {
                    Some(modal) => &mut modal.command_edit,
                    None => &mut app.app_state.shell_ui.stale_edit_sink,
                }
            })
            .build(&tokens.kit)
            .key(ADJACENT_COMMAND_INPUT_KEY);
        form = form.child(field("容器内命令", command_input, tokens));

        if let Some(notice) = state.notice.as_ref() {
            form = form.child(
                text(notice.clone())
                    .w_full()
                    .font(TextStyle::new(11.0, 400.0))
                    .color(tokens.fg_secondary)
                    .wrap(),
            );
        }
        if let Some(error) = state.error.as_ref() {
            form = form.child(
                text(error.clone())
                    .key(ADJACENT_CONTAINER_ERROR_KEY)
                    .w_full()
                    .color(tokens.err_fg)
                    .wrap(),
            );
        }

        form
    } else {
        let port_input = TextInput::new(&state.serial_port_edit)
            .placeholder(if cfg!(windows) {
                "COM1、COM3 或 COM10"
            } else {
                "/dev/ttyUSB0 或 /dev/ttyS0"
            })
            .plain()
            .width(None)
            .height(26.0)
            .text_style(TextStyle::new(12.0, 400.0).mono().lh(18.0))
            .on_edit(|app: &mut DesktopApp| {
                match app.app_state.shell_ui.adjacent_session.as_mut() {
                    Some(modal) => &mut modal.serial_port_edit,
                    None => &mut app.app_state.shell_ui.stale_edit_sink,
                }
            })
            .build(&tokens.kit)
            .key(ADJACENT_SERIAL_PORT_INPUT_KEY);
        let baud_input = TextInput::new(&state.serial_baud_edit)
            .placeholder("115200")
            .plain()
            .width(None)
            .height(26.0)
            .text_style(TextStyle::new(12.0, 400.0).mono().lh(18.0))
            .on_edit(|app: &mut DesktopApp| {
                match app.app_state.shell_ui.adjacent_session.as_mut() {
                    Some(modal) => &mut modal.serial_baud_edit,
                    None => &mut app.app_state.shell_ui.stale_edit_sink,
                }
            })
            .build(&tokens.kit)
            .key(ADJACENT_SERIAL_BAUD_INPUT_KEY);

        let mut bits_options = Vec::new();
        for bits in [
            SerialDataBits::Five,
            SerialDataBits::Six,
            SerialDataBits::Seven,
            SerialDataBits::Eight,
        ] {
            bits_options.push((
                adjacent_serial_data_bits_btn_key(bits),
                format!("{} 位", bits as u8),
                Box::new(move |app: &mut DesktopApp, _tx: &mut Tx| {
                    if let Some(modal) = app.app_state.shell_ui.adjacent_session.as_mut() {
                        modal.data_bits = bits;
                        modal.error = None;
                    }
                }) as Box<dyn Fn(&mut DesktopApp, &mut Tx)>,
            ));
        }
        let bits_index = state.data_bits as usize - SerialDataBits::Five as usize;
        let bits_row = segmented_row(tokens, "adjacent-serial-bits", bits_index, bits_options);

        let mut parity_options = Vec::new();
        for (parity, label) in [
            (SerialParity::None, "无校验"),
            (SerialParity::Odd, "奇校验"),
            (SerialParity::Even, "偶校验"),
        ] {
            parity_options.push((
                adjacent_serial_parity_btn_key(parity).to_owned(),
                label.to_owned(),
                Box::new(move |app: &mut DesktopApp, _tx: &mut Tx| {
                    if let Some(modal) = app.app_state.shell_ui.adjacent_session.as_mut() {
                        modal.parity = parity;
                        modal.error = None;
                    }
                }) as Box<dyn Fn(&mut DesktopApp, &mut Tx)>,
            ));
        }
        let parity_index = match state.parity {
            SerialParity::None => 0,
            SerialParity::Odd => 1,
            SerialParity::Even => 2,
        };
        let parity_row = segmented_row(
            tokens,
            "adjacent-serial-parity",
            parity_index,
            parity_options,
        );

        let mut stop_options = Vec::new();
        for (stop, label) in [(SerialStopBits::One, "1 位"), (SerialStopBits::Two, "2 位")] {
            stop_options.push((
                adjacent_serial_stop_bits_btn_key(stop).to_owned(),
                label.to_owned(),
                Box::new(move |app: &mut DesktopApp, _tx: &mut Tx| {
                    if let Some(modal) = app.app_state.shell_ui.adjacent_session.as_mut() {
                        modal.stop_bits = stop;
                        modal.error = None;
                    }
                }) as Box<dyn Fn(&mut DesktopApp, &mut Tx)>,
            ));
        }
        let stop_index = match state.stop_bits {
            SerialStopBits::One => 0,
            SerialStopBits::Two => 1,
        };
        let stop_row = segmented_row(tokens, "adjacent-serial-stop", stop_index, stop_options);

        let mut flow_options = Vec::new();
        for (flow, label) in [
            (SerialFlowControl::None, "无流控"),
            (SerialFlowControl::Software, "软件 XON/XOFF"),
            (SerialFlowControl::Hardware, "硬件 RTS/CTS"),
        ] {
            flow_options.push((
                adjacent_serial_flow_btn_key(flow).to_owned(),
                label.to_owned(),
                Box::new(move |app: &mut DesktopApp, _tx: &mut Tx| {
                    if let Some(modal) = app.app_state.shell_ui.adjacent_session.as_mut() {
                        modal.flow_control = flow;
                        modal.error = None;
                    }
                }) as Box<dyn Fn(&mut DesktopApp, &mut Tx)>,
            ));
        }
        let flow_index = match state.flow_control {
            SerialFlowControl::None => 0,
            SerialFlowControl::Software => 1,
            SerialFlowControl::Hardware => 2,
        };
        let flow_row = segmented_row(tokens, "adjacent-serial-flow", flow_index, flow_options);

        let mut form = col().key("adjacent-serial-form").w_full().gap(10.0);

        let saved_serials: Vec<SavedAdjacentSession> = app
            .host
            .saved_adjacent_sessions()
            .into_iter()
            .filter(|s| matches!(s.transport, SavedAdjacentTransport::Serial { .. }))
            .collect();
        if !saved_serials.is_empty() {
            let mut saved_list = col().key("adjacent-saved-serials").w_full().gap(4.0);
            for (idx, item) in saved_serials.into_iter().take(6).enumerate() {
                let item_for_apply = item.clone();
                let id_for_del = item.id.clone();
                saved_list = saved_list.child(
                    row()
                        .key(format!("adjacent-saved-serial-{idx}"))
                        .w_full()
                        .gap(6.0)
                        .items_center()
                        .px(8.0)
                        .py(4.0)
                        .radius(5.0)
                        .fill(tokens.chrome_bg)
                        .border(1.0, tokens.border_hairline)
                        .child(
                            el().w(0.0)
                                .grow(1.0)
                                .min_w(0.0)
                                .role("button")
                                .label(format!("载入 {}", item.label))
                                .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                                    if let Some(modal) =
                                        app.app_state.shell_ui.adjacent_session.as_mut()
                                    {
                                        modal.apply_saved_session(&item_for_apply);
                                    }
                                    tx.instant();
                                })
                                .child(
                                    text(item.label.clone())
                                        .font(TextStyle::new(11.0, 500.0).mono())
                                        .color(tokens.terminal_fg)
                                        .truncate(),
                                ),
                        )
                        .child({
                            let confirming =
                                state.pending_delete_id.as_deref() == Some(item.id.as_str());
                            let id_for_btn = id_for_del.clone();
                            if confirming {
                                el().key(format!("adjacent-saved-serial-del-confirm-{idx}"))
                                    .role("button")
                                    .label(format!("确认删除 {}", item.label))
                                    .px(6.0)
                                    .py(2.0)
                                    .radius(4.0)
                                    .fill(tokens.err_bg)
                                    .border(1.0, tokens.err_fg.alpha(0.35))
                                    .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                                        if let Some(modal) =
                                            app.app_state.shell_ui.adjacent_session.as_mut()
                                        {
                                            modal.pending_delete_id = None;
                                        }
                                        app.dispatch_input(
                                            TickInput::Command(AppCommand::DeleteAdjacentSession {
                                                id: id_for_btn.clone(),
                                            }),
                                            tx,
                                        );
                                        tx.instant();
                                    })
                                    .child(
                                        text("确认删除")
                                            .font(TextStyle::new(10.0, 600.0))
                                            .color(tokens.err_fg)
                                            .single_line(),
                                    )
                            } else {
                                el().key(format!("adjacent-saved-serial-del-{idx}"))
                                    .role("button")
                                    .label(format!("删除 {}", item.label))
                                    .size(20.0, 20.0)
                                    .items_center()
                                    .justify_center()
                                    .radius(4.0)
                                    .hover_fill(tokens.hover_bg)
                                    .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                                        if let Some(modal) =
                                            app.app_state.shell_ui.adjacent_session.as_mut()
                                        {
                                            modal.pending_delete_id = Some(id_for_btn.clone());
                                        }
                                        tx.instant();
                                    })
                                    .child(icon(&icons::CLOSE, 10.0).color(tokens.fg_muted))
                            }
                        }),
                );
            }
            form = form.child(field("已保存配置", saved_list, tokens));
        }

        let discover_serial_btn = el()
            .key(ADJACENT_DISCOVER_BTN_KEY)
            .role("button")
            .label("探测本机串口")
            .disabled(state.discover_in_flight)
            .px(8.0)
            .py(4.0)
            .radius(5.0)
            .fill(tokens.chrome_bg)
            .border(1.0, tokens.border_hairline)
            .hover_fill(tokens.hover_bg)
            .on_press(|app: &mut DesktopApp, tx: &mut Tx| {
                let wake = app.host.wake_callback();
                if let Some(modal) = app.app_state.shell_ui.adjacent_session.as_mut() {
                    modal.start_discovery(wake);
                }
                tx.instant();
            })
            .child(
                text(if state.discover_in_flight {
                    "正在探测…"
                } else {
                    "探测本机串口"
                })
                .font(TextStyle::new(10.5, 500.0))
                .color(tokens.fg_secondary),
            );
        let mut port_col = col().w_full().gap(5.0).child(
            row()
                .w_full()
                .items_center()
                .gap(6.0)
                .child(el().w(0.0).grow(1.0).min_w(0.0).child(port_input))
                .child(discover_serial_btn),
        );
        if !state.discovered_serial_ports.is_empty() {
            let mut ports_col = col().key("adjacent-discovered-serials").w_full().gap(4.0);
            let ports: Vec<&String> = state.discovered_serial_ports.iter().take(6).collect();
            for (row_idx, chunk) in ports.chunks(3).enumerate() {
                let mut ports_row = row()
                    .key(format!("adjacent-discovered-serials-row-{row_idx}"))
                    .w_full()
                    .gap(6.0);
                for (col_idx, port_name) in chunk.iter().enumerate() {
                    let idx = row_idx * 3 + col_idx;
                    let picked = (*port_name).clone();
                    ports_row = ports_row.child(
                        el().key(format!("adjacent-discovered-serial-{idx}"))
                            .role("button")
                            .label(format!("选择串口 {port_name}"))
                            .shrink()
                            .min_w(0.0)
                            .px(8.0)
                            .py(3.0)
                            .radius(4.0)
                            .fill(tokens.surface_bg)
                            .border(1.0, tokens.border_hairline)
                            .hover_fill(tokens.hover_bg)
                            .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                                if let Some(modal) =
                                    app.app_state.shell_ui.adjacent_session.as_mut()
                                {
                                    modal.serial_port_edit = rune::TextEdit::new(&picked);
                                    modal.error = None;
                                }
                                tx.instant();
                            })
                            .child(
                                text((*port_name).clone())
                                    .font(TextStyle::new(10.5, 500.0).mono())
                                    .color(tokens.terminal_fg)
                                    .truncate()
                                    .single_line(),
                            ),
                    );
                }
                ports_col = ports_col.child(ports_row);
            }
            port_col = port_col.child(ports_col);
        }

        form = form
            .child(field("串口名称", port_col, tokens))
            .child(field("波特率", baud_input, tokens))
            .child(field("数据位", bits_row, tokens))
            .child(field("校验位", parity_row, tokens))
            .child(field("停止位", stop_row, tokens))
            .child(field("流控", flow_row, tokens))
            .child(
                text("串口读写将在后台线程执行；终端输入仍受只读锁与高危防护约束。")
                    .font(TextStyle::new(11.0, 400.0))
                    .color(tokens.fg_muted),
            );

        if let Some(notice) = state.notice.as_ref() {
            form = form.child(
                text(notice.clone())
                    .w_full()
                    .font(TextStyle::new(11.0, 400.0))
                    .color(tokens.fg_secondary)
                    .wrap(),
            );
        }
        if let Some(error) = state.error.as_ref() {
            form = form.child(
                text(error.clone())
                    .key(ADJACENT_SERIAL_ERROR_KEY)
                    .w_full()
                    .color(tokens.err_fg)
                    .wrap(),
            );
        }

        form
    };

    let save_btn = el()
        .key(ADJACENT_SAVE_BTN_KEY)
        .role("button")
        .label("保存配置")
        .px(10.0)
        .py(6.0)
        .radius(5.0)
        .fill(tokens.chrome_bg)
        .border(1.0, tokens.border_hairline)
        .hover_fill(tokens.hover_bg)
        .on_press(|app: &mut DesktopApp, tx: &mut Tx| {
            let built = match app.app_state.shell_ui.adjacent_session.as_ref() {
                Some(modal) => modal.build_saved_session(),
                None => return,
            };
            match built {
                Ok(session) => {
                    app.dispatch_input(
                        TickInput::Command(AppCommand::SaveAdjacentSession { session }),
                        tx,
                    );
                }
                Err(err) => {
                    if let Some(modal) = app.app_state.shell_ui.adjacent_session.as_mut() {
                        modal.error = Some(err);
                    }
                    tx.instant();
                }
            }
        })
        .child(text("保存配置").color(tokens.terminal_fg));

    let footer = if state.mode == AdjacentSessionMode::Container {
        row()
            .key("adjacent-container-actions")
            .w_full()
            .px(16.0)
            .py(12.0)
            .gap(8.0)
            .items_center()
            .child(save_btn)
            .child(spacer())
            .child(
                el().key(ADJACENT_CANCEL_BTN_KEY)
                    .role("button")
                    .label("取消")
                    .px(10.0)
                    .py(6.0)
                    .radius(5.0)
                    .fill(tokens.chrome_bg)
                    .on_press(|app: &mut DesktopApp, tx: &mut Tx| {
                        app.app_state.shell_ui.adjacent_session = None;
                        tx.instant();
                    })
                    .child(text("取消").color(tokens.fg_secondary)),
            )
            .child(
                el().key(ADJACENT_OPEN_CONTAINER_BTN_KEY)
                    .role("button")
                    .label("打开容器终端")
                    .px(10.0)
                    .py(6.0)
                    .radius(5.0)
                    .fill(tokens.btn_primary_bg)
                    .on_press(|app: &mut DesktopApp, tx: &mut Tx| {
                        let result = match app.app_state.shell_ui.adjacent_session.as_ref() {
                            Some(modal) => modal.build_container_config(),
                            None => return,
                        };
                        match result {
                            Ok(config) => {
                                app.dispatch_input(TickInput::OpenContainerExec(config), tx);
                            }
                            Err(err) => {
                                if let Some(modal) =
                                    app.app_state.shell_ui.adjacent_session.as_mut()
                                {
                                    modal.error = Some(err);
                                }
                                tx.instant();
                            }
                        }
                    })
                    .child(text("打开容器终端").color(tokens.btn_primary_fg)),
            )
    } else {
        row()
            .key("adjacent-serial-actions")
            .w_full()
            .px(16.0)
            .py(12.0)
            .gap(8.0)
            .items_center()
            .child(save_btn)
            .child(spacer())
            .child(
                el().key(ADJACENT_CANCEL_BTN_KEY)
                    .role("button")
                    .label("取消")
                    .px(10.0)
                    .py(6.0)
                    .radius(5.0)
                    .fill(tokens.chrome_bg)
                    .on_press(|app: &mut DesktopApp, tx: &mut Tx| {
                        app.app_state.shell_ui.adjacent_session = None;
                        tx.instant();
                    })
                    .child(text("取消").color(tokens.fg_secondary)),
            )
            .child(
                el().key(ADJACENT_SERIAL_OPEN_BTN_KEY)
                    .role("button")
                    .label("打开串口终端")
                    .px(10.0)
                    .py(6.0)
                    .radius(5.0)
                    .fill(tokens.btn_primary_bg)
                    .on_press(|app: &mut DesktopApp, tx: &mut Tx| {
                        let result = match app.app_state.shell_ui.adjacent_session.as_ref() {
                            Some(modal) => modal.build_serial_config(),
                            None => return,
                        };
                        match result {
                            Ok(config) => {
                                app.dispatch_input(TickInput::OpenSerial(config), tx);
                            }
                            Err(err) => {
                                if let Some(modal) =
                                    app.app_state.shell_ui.adjacent_session.as_mut()
                                {
                                    modal.error = Some(err);
                                }
                                tx.instant();
                            }
                        }
                    })
                    .child(text("打开串口终端").color(tokens.btn_primary_fg)),
            )
    };

    let body = body.key("adjacent-session-body");
    let header = col()
        .key("adjacent-header")
        .w_full()
        .gap(8.0)
        .px(16.0)
        .py(14.0)
        .child(
            row()
                .key("adjacent-header-row")
                .w_full()
                .items_center()
                .gap(8.0)
                .child(
                    text("新建容器 / 串口会话")
                        .font(TextStyle::new(14.0, 600.0))
                        .color(tokens.terminal_fg),
                )
                .child(spacer())
                .child(
                    text("本地传输")
                        .font(TextStyle::new(10.5, 500.0))
                        .color(tokens.fg_muted),
                ),
        )
        .child(mode_row)
        .child(env_row);
    let scroll_body = col()
        .key("adjacent-session-scroll")
        .w_full()
        .shrink()
        .min_h(0.0)
        .max_h(380.0)
        .px(16.0)
        .py(10.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(body);
    let card = col()
        .key(ADJACENT_MODAL_KEY)
        .w(520.0)
        .max_w(520.0)
        .shrink()
        .min_h(0.0)
        .max_h(620.0)
        .radius(12.0)
        .fill(tokens.elevated_bg)
        .border(1.0, tokens.border_strong)
        .clip_soft(12.0)
        .child(header)
        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
        .child(scroll_body)
        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
        .child(footer);

    push_centered_modal_opts(
        "vard-adjacent-session",
        card,
        tokens,
        false,
        |app: &mut DesktopApp, tx: &mut Tx| {
            app.app_state.shell_ui.adjacent_session = None;
            tx.instant();
        },
        overlays,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn container_form_defaults_command_and_parses_quoted_arguments() {
        let mut state = AdjacentSessionModalState::new(AdjacentSessionMode::Container);
        assert_eq!(
            state.build_container_config().unwrap_err(),
            "请输入容器名称或 ID。"
        );
        state.container_target_edit = rune::TextEdit::new("api-0");
        state.container_kind = ContainerExecKind::Kubernetes;
        state.namespace_edit = rune::TextEdit::new("prod");
        state.container_name_edit = rune::TextEdit::new("web");
        state.environment = Environment::Prod;
        state.command_edit = rune::TextEdit::new("sh -c \"echo hello world\"");
        let config = state
            .build_container_config()
            .expect("valid container form");
        assert_eq!(config.kind, ContainerExecKind::Kubernetes);
        assert_eq!(config.target, "api-0");
        assert_eq!(config.namespace.as_deref(), Some("prod"));
        assert_eq!(config.container.as_deref(), Some("web"));
        assert_eq!(config.environment, Environment::Prod);
        assert_eq!(config.command, vec!["sh", "-c", "echo hello world"]);

        state.command_edit = rune::TextEdit::new("");
        assert_eq!(
            state.build_container_config().unwrap().command,
            vec!["/bin/sh"]
        );
        state.command_edit = rune::TextEdit::new("echo 'unterminated");
        assert!(state.build_container_config().is_err());
    }

    #[test]
    fn serial_form_validates_port_and_baud_and_maps_all_fields() {
        let mut state = AdjacentSessionModalState::new(AdjacentSessionMode::Serial);
        state.serial_port_edit = rune::TextEdit::new("COM3");
        state.serial_baud_edit = rune::TextEdit::new("9600");
        state.data_bits = SerialDataBits::Seven;
        state.parity = SerialParity::Even;
        state.stop_bits = SerialStopBits::Two;
        state.flow_control = SerialFlowControl::Hardware;
        state.environment = Environment::Staging;
        let config = state.build_serial_config().expect("valid serial form");
        assert_eq!(config.port_name, PathBuf::from("COM3"));
        assert_eq!(config.baud_rate, 9600);
        assert_eq!(config.data_bits, SerialDataBits::Seven);
        assert_eq!(config.parity, SerialParity::Even);
        assert_eq!(config.stop_bits, SerialStopBits::Two);
        assert_eq!(config.flow_control, SerialFlowControl::Hardware);
        assert_eq!(config.environment, Environment::Staging);

        state.serial_port_edit = rune::TextEdit::new("  ");
        assert!(state.build_serial_config().is_err());
        state.serial_port_edit = rune::TextEdit::new("COM1");
        state.serial_baud_edit = rune::TextEdit::new("abc");
        assert!(state.build_serial_config().is_err());
        state.serial_baud_edit = rune::TextEdit::new("0");
        assert!(state.build_serial_config().is_err());
    }
}
