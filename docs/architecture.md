# Vard 软件架构设计文档（Rust + Rune）

> **文档定位**：本架构文档面向自动化工程实现（如 Antigravity）。文中定义的目录结构、依赖红线、线程模型、接口契约与分阶段验收标准均为**强制约束**，实现过程中应严格遵循，禁止破坏分层边界。
>
> **配套文档**：领域术语定义见根目录 [GLOSSARY.md](../GLOSSARY.md)；关键架构权衡见 [docs/adr/](./adr/)（`0001`–`0005`）；UI 与品牌视觉规范见 [docs/ui-design-spec.md](./ui-design-spec.md)；评审期判断规范见 [CODING_STANDARDS.md](../CODING_STANDARDS.md)。

---

## 1. 项目概述与核心目标

### 1.1 产品定位
构建一款原生 GPU 加速、低内存占用、高连接韧性的现代化跨平台 SSH 管理工具（**Vard**）。在满足终端仿真、多级跳板、SFTP 文件管理、端口转发与密钥安全的基础上，通过原生渲染与细节体验解决传统 SSH 客户端的痛点（卡顿、割裂的 SFTP、误操作生产环境、迁移成本高）。

### 1.2 核心技术栈
| 维度 | 选型 | 说明 |
| :--- | :--- | :--- |
| **编程语言** | Rust (Edition 2024 / 稳定版) | 全栈纯 Rust（除 `libghostty-vt` C ABI 绑定外） |
| **UI 与渲染框架** | `anomalyco/rune` + `rune-kit` | 原生 GPU 渲染（Metal / DX12 / Vulkan / WebGPU），All-in Rune 原生范式 |
| **终端仿真内核** | `libghostty-vt` | 顶级 VT 协议兼容、Shell Integration（OSC 7 / OSC 133）、链接识别、粘贴保护；通过 `vt-core/build.rs` 优先链接官方预编译发行库，不强制本机安装 Zig 源码编译 |
| **SSH / SFTP 协议** | `russh` + `russh-sftp` + `russh-keys` | 纯 Rust 异步实现，基于 `tokio`，支持单 **Transport Session** 多 **Channel** 复用 |
| **配置与安全** | `ssh2-config` + `keyring` + `argon2` + `aes-gcm` | **Vault** 为唯一主数据源（默认 `keyring` 托管 DEK，`Argon2id` 用于主密码/无 Keyring 降级/加密备份）；`~/.ssh/config` 只读导入 + 可选 `~/.ssh/config.d/vard.conf` 导出 |
| **脚本与插件引擎** | `rune-psychoscript` | 纯 Rust 同步嵌入式 JS 引擎（无事件循环），支持 `--plugin-hot` 零编译热重载 |

---

## 2. 架构红线（Agent 实现强制约束）

以下规则在任何阶段均不可违反：

1. **Tier 2 零横向依赖**：`features/*` 下的所有功能 Crate 必须完全扁平并行，**严禁在 `Cargo.toml` 中互相依赖**。每个 Feature 私有持有自身 UI 状态，跨功能联动一律通过 `app-kernel` 的共享投影、窄 `*Host` 接口与 `AppCommand` 队列中转（见 ADR-0003）。
2. **非泛型 Host 边界**：Feature 对宿主能力的调用统一使用 `&mut dyn *Host` Trait 对象（定义于 `app-kernel`），避免泛型在多 Crate 间重复单态化拖慢编译。
3. **禁止无界队列**：`russh` 网络读取任务与 VT Worker 线程之间**必须使用有界通道（Bounded Channel）**，依靠 SSH2 `WINDOW_ADJUST` 实现端到端协议级背压，杜绝海量日志导致 OOM。
4. **UI 线程零阻塞 I/O 与零 `unsafe` 终端共享**：Rune 主线程严禁执行同步文件读写、同步网络请求、阻塞发送（向 `tx_pty_input` 必须使用 `try_send`）或长耗时锁竞争；`libghostty-vt::Terminal` 由 VT Worker 线程独占，UI 线程仅在 `Ingest` 阶段微秒级读取/交换可见 **Pane** 的 `RenderSnapshot`（见 ADR-0001）。
5. **终端快捷键零损耗透传**：终端聚焦状态下，只有显式注册在 `Bind` 白名单且标记 `takes_from_pane = true` 的快捷键可由外层拦截，其余键鼠事件必须完整编码透传给远端 PTY。
6. **严禁自动执行高危操作**：所有高危命令拦截（**Danger Guard**）必须阻断发送并弹出确认框；在主屏采用混合读屏 + 粘贴/广播拦截，在 Alternate Screen 下粘贴与 **Snippet** 广播始终拦截、回车读屏默认暂停（支持 OSC 133 透传或 `prod` 严格模式开启）；广播模式命中任一受保护 **Pane** 时整体阻断（见 ADR-0004）。若后续集成 AI 辅助生成命令，只允许填充到命令行，严禁自动回车执行。
7. **Host Key 与用户配置不可破坏**：SSH 连接必须校验 `~/.ssh/known_hosts`（首次 TOFU 弹窗确认，指纹变更默认硬阻断）；严禁直接覆写用户原有的 `~/.ssh/config`（见 ADR-0002）。

---

## 3. Cargo Workspace 目录结构（四层渐进式架构）

对标 `opencode-rune` 的四层组织方式，**按里程碑渐进向 Workspace 加入 Crate**（不在 M1 提前创建空壳 Crate；远期 `apps/web/` 暂不纳入初始 Cargo Workspace，避免 `wasm32` 与原生 C ABI / `keyring` 冲突）：

```text
Vard/
├── Cargo.toml                        # Workspace 定义、锁定 anomalyco/rune git rev、Profile 配置
├── GLOSSARY.md                       # 领域术语表
├── docs/
│   ├── architecture.md               # 本文档
│   ├── adr/                          # 架构决策记录（ADR-0001 ~ 0005+）
│   └── agents/                       # Agent 协作配置（issue-tracker / domain / triage-labels）
│
├── plugins/                          # Tier 1: Psychoscript JS 插件（热重载）[M4]
│   ├── danger-guard/                 # 高危命令正则拦截（rm -rf / reboot / DROP TABLE）
│   ├── log-highlighter/              # 日志关键字/报错/IP 脏行着色规则
│   └── auto-expect/                  # 堡垒机二次验证、交互菜单受控自动应答
│
├── features/                         # Tier 2: 扁平并行 Feature Crates（零互相依赖，私有持有各自 UI State）
│   ├── feature-terminal-surface/     # [M1] Ghostty-VT 快照画布渲染、选区、IME、链接 HoverCard、粘贴保护
│   ├── feature-host-explorer/        # [M2] 左侧 Host 树 Sidebar、~/.ssh/config 只读同步、Cmd+K 快速检索
│   ├── feature-sftp-browser/         # [M3] 基于 rune-kit TableState 的虚拟化文件树、拖拽、保存前 DiffView
│   ├── feature-port-forward/         # [M3] -L / -R / -D Tunnel 卡片开关、连通状态与流量展示
│   ├── feature-snippets/             # [M3] Snippet、Mark::Pill 变量胶囊填充、多 Pane 广播发送
│   └── feature-metrics-bar/          # [M3] 无 Agent 轻量监控（LineChart / 进程表，可一键关闭）
│
├── crates/                           # Tier 3: 核心基础设施（无具体页面视图）
│   ├── app-kernel/                   # [M1] 共享领域 ID/只读投影、窄 &mut dyn *Host 边界、AppCommand/AppEvent、编译期 Bind 表
│   ├── app-kit/                      # [M1] 基于 rune-kit 的语义 Token 扩展（生产/测试 Environment 视觉隔离）
│   ├── ssh-core/                     # [M1] russh TransportSession 池、Channel 多路复用、ProxyJump、known_hosts、断线重连
│   ├── vt-core/                      # [M1] libghostty-vt 独占 Worker、RenderSnapshot 发布、OSC 7/133 解析（零 russh 依赖）
│   ├── vault-core/                   # [M2] AES-256-GCM Vault、SecretStore(keyring)/Argon2id 解锁、ssh2-config 只读导入与 vard.conf 导出
│   ├── sftp-core/                    # [M3] russh-sftp 并发传输队列、断点续传、本地安全临时编辑与冲突校验
│   └── plugin-runtime/               # [M4] 宿主向 rune-psychoscript 暴露的同步拦截、脏行高亮与受控自动应答 API
│
└── apps/                             # Tier 4: 平台装配壳层
    ├── desktop/                      # [M1] 主桌面应用（聚合 AppState、实现 DesktopHost、tick.rs 四阶段帧循环）
    ├── desktop-thin/                 # [M4] Windows 专用薄壳 EXE（加载主 DLL，绕开 Defender 冷扫描）
    └── web/                          # [远期，暂不纳入 Workspace] wasm32 + WebGPU 浏览器入口
```

### 编译 Profile 与本地加速规范（`Cargo.toml` / `.cargo/config.toml`）
- `dev` 模式下，仅对 `vt-core` 及字形/渲染热路径依赖（`rune`、`rune-paint`、`rune-text`、`rune-image`）开启 `opt-level = 3`，业务 crate 保持 `opt-level = 0` 与 `debug = "line-tables-only"`（外部依赖 `debug = false`），以维持极速增量编译；需要断点调试局部变量时按需使用 `[profile.dev-full]`（`debug = 2`）。
- 根目录 `.cargo/config.toml` 启用 `rust-lld` 多线程链接器并将构建产物目录定向至独立 NVMe SSD；日常预览使用 `scripts/dev.ps1`（仅编 `vard-desktop --lib` 并通过 `vard-desktop-thin.exe` 启动，避免双链）。
- 提供 `release-quick`（关闭全量 LTO）用于日常本地打包验证。

---

## 4. 核心并发与线程通信设计

系统划分为三个互不阻塞的执行域：

```text
+-------------------------+     Bounded mpsc (64x16KB)     +------------------------------+
|  Tokio Network Domain   | -----------------------------> |  VT Worker OS Thread (1/Pane)|
|  (ssh-core / sftp-core) | <----------------------------- |          (vt-core)           |
| SessionPool / russh     |   PtyOutbound (try_send /      | owns libghostty_vt::Terminal |
| AuthChallenge oneshot   |   DA1/DSR reply)               | (zero unsafe, !Send confined)|
+------------+------------+                                +--------------+---------------+
             |                                                            |
             | AuthChallenge / ConnectionEvent / SftpEvent      FairMutex<RenderSnapshot>
             |                                                  + AtomicBool(dirty)
             |                                                  + crossbeam VtEffectEvent
             v                                                  ^ VtControl (Resize/Scroll/Copy)
+-------------------------------------------------------------------------+---------------+
|                             Rune GPU Main Thread                                        |
|                         (apps/desktop/src/tick.rs)                                      |
|       Ingest (swap RenderSnapshot) -> Derive -> React (AppCommand) -> Persist           |
+-----------------------------------------------------------------------------------------+
```

### 4.1 `russh` 多路复用会话池与重连语义（`ssh-core`）
- **单连接多通道**：`SessionPool` 以有效端点与 **Jump Chain**（`TransportKey { host_id, user, host, port, jump_chain }`）为键维护已认证的 **Transport Session**（`russh::client::Handle`）。同一 **Host** 的多个终端 **Pane**、侧边 SFTP、**Tunnel** 与轻量监控均通过 `channel_open_session()` / `channel_open_direct_tcpip()` 复用同一条加密连接，避免重复认证。
- **ProxyJump 链式嵌套**：跳板机打开 `direct-tcpip` 拿到 `ChannelStream`，直接传入下一跳的 `russh::client::connect_stream`，支持任意层级跳转。
- **Host Key 校验**：握手阶段通过 `known_hosts` 校验服务器指纹；未知主机发起 `AuthChallenge::HostKeyTofu` 弹窗确认后写入 `~/.ssh/known_hosts`；指纹变更发起 `AuthChallenge::HostKeyMismatch` 默认硬阻断并红色告警，仅允许显式二次确认覆盖。
- **诚实的断线重连语义**：KeepAlive 超时或网络切换触发 `Reconnecting`（指数退避 + 支持手动立即重连）时，**保留各 `Pane` 的 VT 滚动历史并显示断线横幅**。底层 **Transport Session** 重建成功后：
  1. 终端 **Pane** 打开新 PTY **Channel**（若配置了自动 `tmux attach` 则执行，否则在原滚动历史下方追加分隔线并接入新 Shell，不虚假承诺无 `tmux` 下的远端前台进程续跑）；
  2. 所有已启用的 **Tunnel**（`-L` / `-R` / `-D`）自动重建；
  3. SFTP 自动重建 **Channel** 并触发未完成任务的断点续传；
  4. 轻量监控自动恢复低频采集。

### 4.2 端到端背压流控
1. `russh` 读取任务向对应 **Pane** 的 VT Worker 发送字节块时，使用容量为 `64`（每块上限 16 KB，总计约 1 MB）的有界 `tokio::sync::mpsc` 通道。
2. 当远端狂刷日志导致通道满载，`russh` 读取任务阻塞在 `send().await`，停止调用 `channel.wait()`。
3. `russh` 暂停向远端发送 SSH2 `WINDOW_ADJUST`，利用 SSH 协议原生窗口流控将背压传导回远端进程。
4. 由于每个活跃 **Pane** 独占一个轻量 VT Worker OS 线程，单个刷屏 **Pane** 的解析负载绝不会阻塞其他 **Pane**。

### 4.3 VT 线程与 UI 线程桥接契约（`vt-core`）
`vt-core` **严禁依赖 `russh`**，仅使用协议无关类型；`libghostty-vt::Terminal` 严格独占于创建它的 VT Worker OS 线程内（见 ADR-0001）：

```rust
pub struct TerminalBridge {
    /// 只读渲染快照槽位：VT Worker 写完新视口快照后短锁交换，UI 线程在 Ingest 微秒级读取
    pub snapshot: Arc<parking_lot::FairMutex<RenderSnapshot>>,
    /// 合并唤醒标记：同一帧内多次写入仅触发一次 rune_waker.wake()
    pub dirty: Arc<AtomicBool>,
    /// UI -> VT Worker 控制通道（Resize、滚动偏移、跨视口选区复制请求）
    pub tx_vt_ctrl: crossbeam_channel::Sender<VtControl>,
    /// UI / VT Worker -> ssh-core 写入通道（UI 线程仅允许非阻塞 try_send）
    pub tx_pty_input: tokio::sync::mpsc::Sender<PtyOutbound>,
    /// VT Worker -> UI 语义事件通道（OSC 7 目录、标题、Bell、节流输出行）
    pub rx_vt_events: crossbeam_channel::Receiver<VtEffectEvent>,
}

pub struct RenderSnapshot {
    pub cols: u16,
    pub rows: u16,
    pub viewport_offset: usize,
    pub scrollback_len: usize,
    /// 当前是否处于 Alternate Screen（vim / htop / tmux），供 Danger Guard 分层判断
    pub is_alt_screen: bool,
    /// 当前输入行文本（优先 OSC 133 命令区，回退光标逻辑行），供 React 阶段同步校验 Danger Guard
    pub current_command_line: Option<String>,
    /// 脏行掩码与只读单元格/光标状态，供渲染与 log-highlighter 增量着色缓存使用
    pub dirty_rows: Vec<bool>,
    pub grid: ViewportGrid,
}

pub enum VtControl {
    Resize { cols: u16, rows: u16, pixel_w: u16, pixel_h: u16 },
    SetScrollOffset(usize),
    CopySelection { start: GridPos, end: GridPos, reply: crossbeam_channel::Sender<String> },
    SetVisible(bool),
}

pub enum PtyOutbound {
    Bytes(bytes::Bytes),
    Resize { cols: u16, rows: u16, pixel_w: u16, pixel_h: u16 },
    Signal(PtySignal),
}

/// 协议无关信号枚举，在 ssh-core 边界映射为 russh::Sig
pub enum PtySignal {
    Int,
    Term,
    Kill,
    Hup,
    Quit,
    Winch,
}

pub enum VtEffectEvent {
    CwdChanged(String),
    TitleChanged(String),
    Bell,
    /// 仅当开启 auto-expect 且处于允许状态时推送的纯文本输出行
    OutputLine(String),
}
```
- **协议查询就地闭环**：VT Worker 解析到 DA1、DSR、OSC 配色查询等协议级 Effect 时，直接通过 `tx_pty_input` 回复远端，不经过 UI 线程。
- **后台 Tab 零快照开销**：UI 切换可见状态时通过 `VtControl::SetVisible(false)` 通知隐藏 **Pane** 的 VT Worker，跳过 `RenderSnapshot` 生成与唤醒；切回可见时立即补发一次全量视口快照。

### 4.4 异步认证与交互式握手桥接（`ssh-core` ↔ `apps/desktop`）
`russh` 握手过程中的交互确认（`known_hosts` TOFU、指纹变更告警、私钥口令、Keyboard-Interactive / 2FA / TOTP）统一通过一次性应答通道桥接，避免阻塞 UI 或破坏单向数据流：

```rust
pub struct AuthChallenge {
    pub id: ChallengeId,
    pub host_id: HostId,
    pub kind: AuthChallengeKind, // HostKeyTofu | HostKeyMismatch | Passphrase | KeyboardInteractive | Totp
    pub reply: tokio::sync::oneshot::Sender<AuthResponse>,
}
```
`ssh-core` 将 `AuthChallenge` 投递给 `Ingest`，UI 在 `Derive/React` 展示模态 `Dialog`；用户确认或取消（或关闭对应 **Pane**）时通过 `reply` 返回结果，若 `Dialog` 被丢弃则 `oneshot` 自动中断握手并释放资源。

---

## 5. 四阶段 Tick 帧循环（`apps/desktop/src/tick.rs`）

根 `AppState` 定义于 `apps/desktop`，聚合 `app-kernel` 共享状态与各 Tier 2 Feature 的私有状态切片。所有状态流转必须在每帧内按严格单向顺序执行，确保确定性与可回溯性（适配 Rune `Dev > Rewind`）：

```rust
pub fn run_tick(state: &mut AppState, host: &mut DesktopHost, frame: &FrameCtx) {
    phase_ingest(state, host);       // 1. 无阻塞吞入跨线程事实
    phase_derive(state, host);       // 2. 纯计算派生 UI 投影与视觉状态
    phase_react(state, host, frame); // 3. 处理键鼠输入、插件拦截与 AppCommand 路由
    phase_persist(state, host);      // 4. 节流防抖后异步落盘
}
```

1. **Phase 1: `Ingest`**
   - 非阻塞 `try_recv` 消费所有通道：**Transport Session** 状态变更、`AuthChallenge`、SFTP 传输进度、心跳 RTT、轻量监控数据、`VtEffectEvent`。
   - 对屏幕可见且 `dirty.swap(false, Acquire) == true` 的终端 **Pane**，短持 `FairMutex` 交换/读取最新 `RenderSnapshot`。
2. **Phase 2: `Derive`**
   - **环境视觉隔离**：根据**当前聚焦 `Pane`** 所属 **Host** 的 **Environment**（如 `prod`），派生本帧覆盖给 `app-kit` 的警示语义 Token（红线/徽章/边框），避免同一 **Tab** 分屏混开 `dev` 与 `prod` 时误判。
   - **SFTP 目录跟随**：聚焦 **Pane** 收到 `CwdChanged` 且开启跟随时，更新 SFTP 目标路径并标记待刷新。
   - **全局检索与增量高亮**：更新 `Cmd+K` 面板的模糊匹配列表；`log-highlighter` **仅对 `RenderSnapshot.dirty_rows` 标记变化的可见行**执行同步正则并写入行级缓存，严禁每帧对整屏重算。
3. **Phase 3: `React`**
   - **分层快捷键路由**：按 `WindowAccelerator -> BeforePlugins -> AfterPlugins -> Global` 派发；透传事件经 `KeyEncoder` / `MouseEncoder` 非阻塞 `try_send` 写入 `tx_pty_input`。
   - **Danger Guard 与广播**：
     - 粘贴内容与 **Snippet** 广播在任何屏幕模式（含 `tmux`）下始终前置扫描；
     - 回车键在主屏读取 `RenderSnapshot.current_command_line` 校验，在 Alternate Screen 下仅当 OSC 133 透传或 `prod` 严格模式开启时校验；
     - 命中规则即阻断并弹确认 `Dialog`；广播模式中只要任一目标 **Pane** 命中，整体阻断并在确认框列出受影响 **Pane**（突出 `prod` 标识）。
   - **受控 `auto-expect`**：仅在连接认证/堡垒机交互阶段或显式绑定规则的 **Host** 上，以有界步数同步匹配 `VtEffectEvent::OutputLine`，发送前经过速率限制并展示可视触发提示。
   - **窗格 Resize / 滚动与 `AppCommand` 路由**：布局或滚动变化时向 VT Worker 发送 `VtControl`（Resize 同步转发 `PtyOutbound::Resize`）；统一消费本帧各 Feature 产出的 `AppCommand` 完成跨模块联动。
4. **Phase 4: `Persist`**
   - 检测 `layout_dirty` / `vault_dirty` / `vard_ssh_config_dirty`，经 500ms 防抖后投递后台线程以 `write temp + rename`（`0600` 权限）原子落盘。其中 `vard_ssh_config_dirty` 仅写入独立受管文件 `~/.ssh/config.d/vard.conf`，绝不覆写 `~/.ssh/config`。

---

## 6. 核心功能模块规范（All-in `rune-kit`）

| 模块 | 依赖的 Rune / `rune-kit` 能力 | 关键交互与功能要求 |
| :--- | :--- | :--- |
| **终端画布** (`feature-terminal-surface`) | 自定义 GPU 绘制通道、`El::anchored`、`HoverCard` | 消费 `RenderSnapshot` 渲染完整 VT/TrueColor/CJK/IME；支持 `SplitView` 与 `TabStrip` 撕离；悬停路径/报错时弹出 `HoverCard` 快捷操作。 |
| **SFTP 浏览器** (`feature-sftp-browser`) | `TableState`（虚拟行列+冻结列）、`rune_kit::diff::DiffView` | 复用 **Transport Session** 秒开；随聚焦 **Pane** `cd` 自动跟随；支持拖拽上传下载与断点续传；本地编辑使用独立私有临时目录（`0700`/`0600`），上传前展示 `DiffView` 并校验远端哈希/mtime 防止静默覆盖，关闭或退出时清理临时文件。 |
| **主机管理** (`feature-host-explorer`) | `Sidebar`（`virtual_rows`）、`Combobox` / `PopupList` | 多级分组与 **Environment** 标签；只读导入 `~/.ssh/config` 并与 **Vault** 合并视图；`Cmd/Ctrl + K` 全局模糊检索，支持 `#prod` / `@jump` 胶囊过滤。 |
| **命令片段** (`feature-snippets`) | `TextInput` / `TextArea` + `Mark::Pill` | 支持 `{{var}}` 占位符渲染为可 Tab 跳转的胶囊芯片；支持一键广播下发到多 **Pane**（强制经过 **Danger Guard**）。 |
| **端口转发** (`feature-port-forward`) | 卡片列表 + 状态徽章 | 可视化配置 `-L` / `-R` / `-D` **Tunnel** 开关，展示实时连通状态与转发字节数，断线重连后自动恢复。 |
| **轻量监控** (`feature-metrics-bar`) | `LineChart`、`BarChart`、`TableState` | 通过复用 **Transport Session** 的低频 Exec **Channel** 采集 CPU/内存/磁盘/进程，**不装远端 Agent**，支持一键彻底关闭。 |
| **安全与密钥** (`vault-core`) | `argon2`、`aes-gcm`、`keyring`、`ssh2-config` | **Vault** 为唯一主数据源（AES-256-GCM 加密，默认 `keyring` 托管 DEK，支持 `Argon2id` 主密码/无 Keyring 降级/加密备份）；`~/.ssh/config` 只读导入 + 可选 `~/.ssh/config.d/vard.conf` 导出；支持密码、Ed25519/RSA、SSH Agent、FIDO2 与内置 TOTP。 |

---

## 7. 分阶段实现路线图（面向 Agent 执行）

请按以下里程碑顺序推进，每个里程碑**仅引入本阶段所需 Crate**，通过验收检查后再进入下一阶段：

### Milestone 1：最小闭环底座（6 Crate + 单终端通信）
- **引入 Crate**：`crates/app-kernel`、`crates/app-kit`、`crates/ssh-core`、`crates/vt-core`、`features/feature-terminal-surface`、`apps/desktop`。
- **任务**：
  1. 初始化 Cargo Workspace、`Cargo.toml` 依赖锁定、编译 Profile 与 `vt-core/build.rs` 预编译 `libghostty-vt` 链接查找。
  2. 实现 `crates/ssh-core` 的基础 `russh` 连接、密码/私钥认证、`known_hosts` TOFU/变更硬阻断（含 `AuthChallenge` 桥接）与有界通道读取。
  3. 实现 `crates/vt-core` 的独占 `Terminal` Worker 线程、`RenderSnapshot` 交换机制、`VtControl` 与协议级背压。
  4. 实现 `apps/desktop` 的最小四阶段 Tick 框架、`DesktopHost` 窄边界与单个 `feature-terminal-surface` **Pane** 渲染、非阻塞按键透传和 Resize/滚动同步。
- **验收标准**：
  - `cargo check --workspace` 与 `cargo clippy --workspace -- -D warnings` 零错误。
  - 可连接测试 SSH 服务，首次连接弹出 Host Key 指纹确认；流畅运行 `vim`、`htop`，执行 `yes | head -n 500000` 刷屏时 UI 不卡死、内存平稳。

### Milestone 2：桌面壳层、多路复用与 Vault
- **新增 Crate**：`crates/vault-core`、`features/feature-host-explorer`。
- **任务**：
  1. 接入 `rune-kit` 的 `SplitView`、`TabStrip`、`Sidebar` 与 `PopupList`。
  2. 实现 `crates/vault-core` 的加密 **Vault**（`SecretStore` 适配 `keyring` + `Argon2id` 降级/主密码）、`~/.ssh/config` 只读导入与可选 `config.d/vard.conf` 导出。
  3. 实现 `feature-host-explorer`（**Host** 树 + `Cmd+K` 极速连接）与 `app-kernel` 编译期 `Bind` 快捷键表。
  4. 实现 `ssh-core` 的 `SessionPool` 多路复用与 `ProxyJump` 链式跳转。
- **验收标准**：
  - 同一 **Host** 开多个 **Pane** 仅触发一次认证；支持任意分屏与标签拖拽；快捷键不误吞终端 `Ctrl+C` / `Ctrl+R`；绝不修改用户原 `~/.ssh/config`。

### Milestone 3：SFTP 联动与差异化效率功能
- **新增 Crate**：`crates/sftp-core`、`features/feature-sftp-browser`、`features/feature-port-forward`、`features/feature-snippets`、`features/feature-metrics-bar`。
- **任务**：
  1. 实现 `crates/sftp-core` 与 `feature-sftp-browser`（`TableState` 虚拟滚动、OSC 7 目录跟随、安全临时目录本地编辑 + 冲突检测 + `DiffView` 保存前预览）。
  2. 实现 `feature-port-forward`、`feature-snippets`（`Mark::Pill` + 广播输入）与 `feature-metrics-bar`。
  3. 实现 `app-kit` 按聚焦 **Pane** 派生的 `prod` **Environment** 语义 Token 视觉隔离。
- **验收标准**：
  - 终端 `cd` 后侧边 SFTP 自动切换目录；修改远端配置文件保存前可预览 Diff；同一 **Tab** 混开 `dev` 与 `prod` 分屏时，焦点切换至 `prod` **Pane** 立即触发警示视觉样式。

### Milestone 4：插件生态、断线韧性与无头自动化验收
- **新增 Crate / 目录**：`crates/plugin-runtime`、`plugins/danger-guard`、`plugins/log-highlighter`、`plugins/auto-expect`、`apps/desktop-thin`。
- **任务**：
  1. 接入 `crates/plugin-runtime`（`rune-psychoscript`），落地 **Danger Guard**（混合读屏 + Alternate Screen 分层兜底）、脏行缓存 `log-highlighter` 与受控 `auto-expect`。
  2. 完善 `ssh-core` 断线重连状态机（保留 VT 历史 + 重建 PTY/可选 `tmux attach` + 自动恢复 **Tunnel**/SFTP/监控）与 `apps/desktop-thin` Windows 薄壳打包。
  3. 编写 Rune 无头测试脚本，覆盖核心交互路径。
- **验收标准**：
  - 输入或粘贴 `rm -rf /` 触发拦截弹窗（含 `tmux` 粘贴与多窗格广播阻断），`vim` 内正常回车不误报；断网恢复后终端历史保留且 **Tunnel**/SFTP 自动恢复。
  - 通过 Rune 无头模式（`--snap` / `--tree` / `--script`）输出关键界面截图并校验布局无越界、分屏与弹窗定位准确。

---

## 8. 自动化自测与验证指引（供 Antigravity 使用）

日常开发使用 `scripts/dev.ps1`（`check` / `test` / `ssh-test` / `headless` / `run`）保持秒级内循环；新增 `vard-desktop` 或 `ssh-core` 集成测试一律放入 `tests/suites/` 子模块（由 `apps/desktop/tests/architecture_boundaries_seams.rs` 强制守护）。在每次任务收尾前，按以下顺序执行完整验证闭环（里程碑验收执行 `scripts/verify-v1.ps1`）：
1. **静态检查与边界校验**：`cargo fmt --all -- --check`、`cargo check --workspace --all-targets`、`cargo clippy --workspace --all-targets -- -D warnings`，并通过 `architecture_boundaries_seams` 确认 15-crate 边界、Tier-2 零横向依赖、`vt-core` 零 `russh` 依赖、零无界通道、UI 线程零阻塞调用与 UI 开关/文案一致性。
2. **核心接缝单元测试（Seams）**：
   - `ssh-core`：使用进程内 `russh::server` 运行真实 SSH2 协议集成测试（覆盖有界通道背压 `WINDOW_ADJUST`、ProxyJump、`known_hosts` 校验与断线重连状态机）。
   - `vt-core`：输入原始字节流（ANSI / TrueColor / OSC 7 / OSC 133 / Alternate Screen），断言 `RenderSnapshot`、`dirty_rows`、`current_command_line` 与 `VtEffectEvent`。
   - `vault-core`：通过内存 `SecretStore` Adapter 隔离系统 Keyring，测试 AES-256-GCM / Argon2id 信封加解密、`~/.ssh/config` 只读解析与 `vard.conf` 导出。
   - `app-kernel` / `tick`：通过 Fake `*Host` Adapter 对 `Derive`（聚焦 **Pane** 环境隔离、脏行高亮缓存）与 `React`（快捷键透传、**Danger Guard** 分层阻断、`AppCommand` 路由）做纯确定性单测。
3. **无头 UI 回归**：利用 Rune 内置的无头运行参数（`--snap` 导出 PNG、`--tree` 导出元素树、`--script` 回放键鼠操作）验证分屏、`TabStrip` 折叠、`Cmd+K` 面板与高危确认弹窗的渲染与交互正确性。
