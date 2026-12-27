# Vard

[![CI](https://github.com/xiaojun48264/Vard/actions/workflows/ci.yml/badge.svg)](https://github.com/xiaojun48264/Vard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Vard 是一款使用 Rust（Edition 2024）编写的跨平台原生 SSH 工作站，基于 `anomalyco/rune` GPU 渲染、`libghostty-vt` 终端仿真和 `russh` 异步 SSH2 协议栈实现。它面向同时管理多台远程主机的开发者和运维人员，解决高吞吐输出下终端卡顿、SFTP 与终端割裂、误操作生产环境以及破坏 `~/.ssh/config` 的问题。

当前仓库包含 15 个 Workspace Crate、3 个内置 Psychoscript 插件，以及覆盖 Windows、macOS、Linux 的 GitHub Actions 跨平台 CI 矩阵（`.github/workflows/ci.yml`）。

## 核心功能

### 已实现（Desktop v1）

- **终端仿真、多窗口与交互**。每个 `Pane` 在独立的 VT Worker 操作系统线程中运行 `libghostty-vt`，通过 `RenderSnapshot` 向 Rune GPU 线程发布视口状态，UI 线程不持终端锁，也不执行阻塞 I/O。支持 TrueColor、CJK 与 IME 输入、终端内高亮查找（含大小写敏感与正则）、OSC 7 目录跟踪、OSC 133 命令边界与耗时提示、链接悬停操作、原生多窗口 `TabStrip` 撕离与跨窗口合并、可自定义 PTY 安全快捷键、本地原生 Shell（Windows ConPTY / Unix `openpty`）、多窗格广播输入与 asciinema v2 (`.cast`) 会话录制。
- **SSH2 多路复用与背压**。`SessionPool` 按有效端点和 `Jump Chain` 复用单条 `Transport Session`，承载多个 PTY、SFTP、`Tunnel` 和监控 `Channel`。网络读取到 VT Worker 之间使用容量为 `64 x 16 KiB` 的有界通道，依靠 SSH2 `WINDOW_ADJUST` 实施端到端背压。
- **跳板、认证与断线恢复**。支持多级 `ProxyJump`、`~/.ssh/known_hosts` 首次连接 TOFU 确认与指纹变更硬阻断，以及密码、私钥、系统 SSH Agent、Keyboard-Interactive 和内置 RFC 6238 TOTP 认证。断线重连保留各 `Pane` 的滚动历史，支持可选自动 `tmux attach`，并自动重建已启用的 `Tunnel`、SFTP 和监控采集。
- **生产环境隔离与 Danger Guard**。界面根据当前聚焦 `Pane` 所属 `Host` 的 `Environment`（`dev`、`staging`、`prod`）切换警示样式。`Danger Guard` 在发送前拦截高危命令行、粘贴文本和 `Snippet` 广播，命中后弹出确认框，在 Alternate Screen 与 `tmux` 下粘贴和广播同样受保护。编译期 `Bind` 白名单确保未注册快捷键（如 `Ctrl+C` 和 `Ctrl+R`）完整透传给远端 PTY。
- **加密 Vault 与 OpenSSH 配置兼容**。本地 `Vault` 使用 `AES-256-GCM` 加密保存主机、凭据、TOTP 密钥、`Snippet` 和 `Tunnel` 定义。默认使用系统 Keyring 托管数据加密密钥，支持切换为 `Argon2id` 主密码、无 Keyring 降级以及加密备份导入导出。启动时只读导入 `~/.ssh/config`，可选导出到受管文件 `~/.ssh/config.d/vard.conf`，从不修改原有 `~/.ssh/config`。
- **主机检索与分组管理**。侧边栏支持多级分组与环境标签。按下 `Ctrl+K`（macOS 为 `Cmd+K`）打开模糊检索面板，支持 `#prod` 和 `@jump` 过滤。
- **集成 SFTP 与安全本地编辑**。SFTP 浏览器复用当前 `Transport Session`，支持随终端 `cd` 自动跟随目录和并发断点续传。编辑远端文件时使用私密临时目录并调用系统编辑器，上传前展示 `DiffView` 并校验远端哈希和 mtime 冲突。
- **端口转发、命令片段与轻量监控**。端口转发面板管理 `-L`、`-R`、`-D` `Tunnel` 开关并展示连通状态与流量。`Snippet` 支持 `{{var}}` 参数胶囊填充与多 `Pane` 广播。轻量监控通过低频 Exec `Channel` 采集 CPU、内存、磁盘与进程信息，无需在远端安装 Agent，可一键关闭。
- **嵌入式插件与薄壳启动器**。通过 `rune-psychoscript` 运行 `danger-guard`、脏行缓存 `log-highlighter` 与受控 `auto-expect` 三个同步 JS 插件，受步数、CPU 时间片和堆内存上限约束，支持 `--plugin-hot` 热重载。`vard-desktop-thin` 薄壳启动器动态加载 `vard_desktop.dll`（或平台对应共享库），用于降低 Windows 下的可执行文件冷扫描延迟。

- **SSH 用户证书与硬件密钥**。自动发现私钥旁的 `-cert.pub` 用户证书，也可在主机编辑器中指定证书路径。Windows 使用原生 WebAuthn，macOS 与 Linux 按需加载 `libfido2`，支持 USB 安全密钥触摸和 PIN 验证。macOS 可运行 `brew install libfido2`，Ubuntu 可运行 `sudo apt install libfido2-1`，并确保当前用户具有设备的 HID 访问权限。使用 PIN 时请只连接目标安全密钥。

### 规划中与尚未接入的能力

- **Web 前端**。`apps/web/`（wasm32 与 WebGPU）暂未纳入 Desktop v1 Cargo Workspace。

## 技术栈

| 维度 | 选型 | 说明 |
| :--- | :--- | :--- |
| 编程语言 | Rust（Edition 2024） | 全栈 Rust，仅通过 C ABI 链接 `libghostty-vt` |
| UI 与 GPU 渲染 | `anomalyco/rune`、`rune-kit` | 原生 GPU 渲染，支持 DirectX 12、Metal、Vulkan |
| 终端仿真内核 | `libghostty-vt` `1.1.0` | VT 协议解析、OSC 7 与 OSC 133 语义识别 |
| SSH 与 SFTP 协议 | `russh` `0.66.2`、`russh-sftp` `4.0.0`、`tokio` | 纯 Rust 异步多路复用传输与 SFTP 客户端 |
| 加密与配置 | `aes-gcm`、`argon2`、`keyring`、`ssh2-config` | 本地加密 `Vault` 与 `~/.ssh/config` 只读解析 |
| 插件引擎 | `rune-psychoscript` | 无事件循环的纯 Rust 同步 JS 引擎 |

## 环境要求

构建并运行 Vard 需要满足以下条件：

- 支持 Rust Edition 2024 的 `rustc` 和 `cargo`。本文档命令已在 Windows `x86_64-pc-windows-msvc` 环境使用 `rustc 1.99.1` 验证。
- 支持 DirectX 12（Windows）、Metal（macOS）或 Vulkan（Linux）的 GPU 驱动。
- **跨平台 CI 与构建矩阵**。GitHub Actions（`.github/workflows/ci.yml`）在 `windows-latest`（`x86_64-pc-windows-msvc`）、`macos-latest`（`aarch64-apple-darwin`）与 `ubuntu-latest`（`x86_64-unknown-linux-gnu`）上自动执行 `cargo fmt --all -- --check`、`cargo check --workspace --all-targets`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace` 与 `vard-desktop-thin` 薄壳加载验证。
  - Windows（`x86_64`、`aarch64`）与 macOS（`xcframework`）在首次构建时，由 `crates/vt-core/build.rs` 调用 `curl` 从 `https://release.files.ghostty.org/libghostty-vt/1.1.0/` 自动下载官方预编译归档、校验 SHA-256 并缓存到本地，无需安装 Zig。
  - 在 Linux x86_64 上运行 `bash scripts/build-ghostty-vt-linux.sh`，脚本会下载并校验 Zig `0.17.0`、`libghostty-vt 1.1.0` 官方源码和依赖包，构建共享库并写入本地缓存。其他 Linux 架构和 BSD 可按[上游打包说明](https://github.com/ghostty-org/ghostty/blob/vt-1.1.0/PACKAGING-LIBGHOSTTY.md)构建，通过 `GHOSTTY_VT_LIB_DIR` 指定目录（可选 `GHOSTTY_VT_PREFER_SHARED=1` 优先动态链接）。

## 安装与快速开始

克隆仓库并启动桌面应用：

```bash
git clone https://github.com/xiaojun48264/Vard.git
cd Vard
cargo run -p vard-desktop
```

首次启动会初始化或打开 `~/.vard/vault.vard`，并以只读方式读取 `~/.ssh/config` 中的主机列表。你可以从左侧栏或按下 `Ctrl+K`（macOS 为 `Cmd+K`）连接主机。

如需构建优化版本并验证薄壳启动器，使用 `release-quick` 配置（关闭全量 LTO 以缩短链接时间）：

```bash
cargo build --profile release-quick -p vard-desktop -p vard-desktop-thin
```

在 Windows 上运行薄壳启动器，它会自动加载同目录下的 `vard_desktop.dll`：

```powershell
.\target\release-quick\vard-desktop-thin.exe
```

在 macOS 或 Linux 上运行 `./target/release-quick/vard-desktop-thin`（该命令未在非 Windows 环境实测）。

## 使用方法与示例

### 通过命令行直连 SSH 主机

传入 `--ssh` 可在启动时直接建立 SSH2 会话。未指定认证参数时，默认使用系统 SSH Agent：

```bash
cargo run -p vard-desktop -- --ssh ops@10.0.0.5:2222 -i ~/.ssh/id_ed25519 --env prod --tmux-session ops-main
```

支持的直连参数如下：

| 参数 | 说明 |
| :--- | :--- |
| `--ssh <user@host[:port]>` | 目标主机地址，未指定端口时默认 `22`，也可通过 `VARD_SSH_HOST` 设置 |
| `--identity <path>` 或 `-i <path>` | 使用指定私钥文件认证 |
| `--password-env <VAR>` | 从指定环境变量读取密码，避免在命令行暴露明文 |
| `--agent` | 使用系统 SSH Agent（`SSH_AUTH_SOCK`、Windows OpenSSH Agent 或 Pageant） |
| `--keyboard-interactive` | 使用 Keyboard-Interactive 交互式认证 |
| `--known-hosts <path>` | 指定自定义 `known_hosts` 文件路径 |
| `--env dev\|staging\|prod` | 指定会话的 `Environment`，`prod` 会启用生产环境视觉隔离与严格保护 |
| `--tmux-session <name>` | 断线重连后自动执行该名称的 `tmux attach` |

### 插件开发与热重载

为防止误加载未受信任的本地脚本，默认启动始终使用编译内置插件，忽略当前工作目录下的 `./plugins`。如需启用本地插件热重载，显式传入 `--plugin-hot`：

```bash
cargo run -p vard-desktop -- --plugin-hot
```

如需指定自定义插件目录，附加 `--plugins-dir`：

```bash
cargo run -p vard-desktop -- --plugins-dir ./plugins --plugin-hot
```

插件目录结构约定为 `<plugins_dir>/<plugin_id>/index.js`，当前支持 3 个内置插件槽位：`danger-guard`、`log-highlighter` 和 `auto-expect`。

### 常用快捷键

当终端 `Pane` 聚焦时，只有下表所列的编译期白名单快捷键由外层拦截。其余按键（包括 `Ctrl+C` 和 `Ctrl+R`）直接发送到远端 PTY：

| 动作 | Windows 与 Linux | macOS |
| :--- | :--- | :--- |
| 打开快速连接面板 | `Ctrl+K` | `Cmd+K` |
| 新建 `Tab` | `Ctrl+Shift+T` | `Cmd+T` |
| 关闭当前 `Pane` | `Ctrl+Shift+W` | `Cmd+W` |
| 水平分屏 | `Ctrl+Shift+D` | `Cmd+D` |
| 垂直分屏 | `Ctrl+Shift+E` | `Cmd+Shift+D` |
| 切换下一个或上一个 `Pane` | `Ctrl+Shift+]` 与 `Ctrl+Shift+[` | `Cmd+]` 与 `Cmd+[` |
| 复制选区或粘贴剪贴板 | `Ctrl+Shift+C` 与 `Ctrl+Shift+V` | `Cmd+C` 与 `Cmd+V` |
| 滚动翻页、回到顶部或底部 | `Shift+PageUp`、`Shift+PageDown`、`Shift+Home`、`Shift+End` | 同左 |

### 无头场景与界面快照

`vard-desktop` 内置 25 个隔离的无头测试场景，在内存与本地回环运行，不访问真实 OS Keyring 或 `~/.ssh/config`。列出全部场景：

```bash
cargo run -p vard-desktop -- --list-scenes
```

回放交互脚本并导出 PNG 截图：

```bash
cargo run -p vard-desktop -- --headless-scene split-env-isolation --size 1120x700 --scale 1 --settle --script tests/headless-scripts/01-split-env-isolation.script --at mark:focused_prod --snap target/headless-snaps/split-env-isolation.png
```

## 配置说明

### 文件路径

| 路径 | 用途 | 读写策略 |
| :--- | :--- | :--- |
| `~/.vard/vault.vard` | 本地加密 `Vault`，存储主机、凭据、TOTP、`Snippet`、`Tunnel` 与设置 | 临时文件加原子重命名写入，权限 `0600` |
| `~/.vard/workspace-layout.json` | 工作区 `Tab` 与分屏布局持久化 | 500ms 防抖后由后台线程原子写入 |
| `~/.ssh/config` | 现有 OpenSSH 主机配置导入源 | 严格只读，Vard 从不写入或覆盖 |
| `~/.ssh/config.d/vard.conf` | 可选受管 SSH 配置导出文件 | 启用导出后仅写入该文件。在 `~/.ssh/config` 中添加 `Include config.d/vard.conf` 可供 OpenSSH CLI 读取 |
| `~/.ssh/known_hosts` | SSH 主机公钥指纹校验 | 首次连接经 TOFU 弹窗确认后写入，指纹不匹配时默认硬阻断 |

### 环境变量

| 变量名 | 说明 |
| :--- | :--- |
| `VARD_SSH_HOST` | 等效于 `--ssh <user@host[:port]>` |
| `VARD_SSH_PASSWORD` | 未指定私钥或 `--password-env` 时的密码认证回退来源 |
| `VARD_PLUGIN_HOT` | 设为 `1`、`true`、`yes` 或 `on` 时等效于 `--plugin-hot` |
| `VARD_PLUGINS_DIR` | 等效于 `--plugins-dir <path>` |
| `GHOSTTY_VT_LIB_DIR` 或 `GHOSTTY_VT_DIR` | 构建时手动指定本地 `libghostty-vt` 目录，跳过自动下载 |
| `VARD_GHOSTTY_VT_CACHE_DIR` | 自定义 `libghostty-vt` 预编译包本地缓存根目录。Windows 默认 `%LOCALAPPDATA%\vard\ghostty-vt\1.1.0`，Unix 默认 `$XDG_CACHE_HOME/vard/ghostty-vt/1.1.0` 或 `~/.cache/vard/ghostty-vt/1.1.0` |
| `VARD_DESKTOP_DLL_PATH` | 指定 `vard-desktop-thin` 加载的主共享库路径，默认查找同目录的 `vard_desktop.dll`、`libvard_desktop.dylib` 或 `libvard_desktop.so` |
| `VARD_UPDATE_PUBLIC_KEY` | 编译期必需环境变量（正式发行版），用于向桌面端内置官方 Ed25519 更新清单验证公钥；未内置时在线更新将按 fail-closed 原则拒绝校验清单（仅 debug 构建支持运行时环境变量覆盖） |

## 项目结构

Workspace 采用四层架构，当前共 15 个 Cargo Crate，可通过 `cargo metadata --no-deps --format-version 1` 或验收脚本核对：

```text
Vard/
├── apps/                             # Tier 4: 平台装配与启动壳层
│   ├── desktop/                      # 主桌面应用（vard-desktop，同时产出 rlib 与 cdylib）
│   └── desktop-thin/                 # 薄壳启动器（vard-desktop-thin）
├── features/                         # Tier 2: 扁平并行 UI 功能模块（零横向依赖）
│   ├── feature-terminal-surface/     # 终端快照画布、选区、IME 与链接悬停
│   ├── feature-host-explorer/        # 主机树侧边栏与快速检索
│   ├── feature-sftp-browser/         # SFTP 文件表、拖拽传输与保存前 DiffView
│   ├── feature-port-forward/         # -L、-R、-D Tunnel 管理面板
│   ├── feature-snippets/             # {{var}} 变量胶囊命令片段与多 Pane 广播
│   └── feature-metrics-bar/          # 无 Agent 轻量监控面板
├── crates/                           # Tier 3: 核心基础库（无具体页面视图）
│   ├── app-kernel/                   # 领域 ID、只读投影、&mut dyn *Host 边界、AppCommand 与 Bind 表
│   ├── app-kit/                      # Environment 视觉隔离 Token 与图标集
│   ├── ssh-core/                     # russh 会话池、多路复用、ProxyJump、known_hosts、TOTP、FIDO2 接口与重连
│   ├── vt-core/                      # libghostty-vt 独占 Worker 与 RenderSnapshot（零 russh 依赖）
│   ├── vault-core/                   # AES-256-GCM Vault、Keyring 与 Argon2id 解锁、ssh2-config 只读导入
│   ├── sftp-core/                    # 并发断点续传 SFTP 客户端与安全本地临时编辑
│   └── plugin-runtime/               # rune-psychoscript 同步沙箱与后台热重载
├── plugins/                          # Tier 1: 内置 Psychoscript JS 插件
│   ├── danger-guard/
│   ├── log-highlighter/
│   └── auto-expect/
├── scripts/                          # 一键验收脚本（verify-v1.ps1 与 verify-v1.sh）
├── tests/headless-scripts/           # 10 个 Rune 无头回归交互脚本
├── docs/                             # 架构设计文档与 ADR（0001 至 0005）
├── assets/brand/                     # 应用图标与品牌 SVG 资源
└── GLOSSARY.md                       # 领域术语表
```

## 开发与测试

`Cargo.toml` 在 `dev` Profile 下仅对 `vt-core` 和 Rune 渲染热路径开启 `opt-level = 3`，业务 Crate 保持 `opt-level = 0` 以缩短增量编译时间。

以下命令已在 Windows `x86_64-pc-windows-msvc` 环境验证通过：

```bash
cargo fmt --all -- --check
cargo check --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

运行完整 v1 验收门禁（包含静态架构边界校验、格式检查、Clippy、全量测试、`release-quick` 构建和 10 项薄壳无头截图回归）：

- Windows PowerShell：

```powershell
.\scripts\verify-v1.ps1
```

- Linux 与 macOS（未在非 Windows 环境实测）：

```bash
./scripts/verify-v1.sh
```

修改代码前请查阅 [docs/architecture.md](docs/architecture.md) 第 2 节中的架构红线，保持 `features/*` 零横向依赖、`vt-core` 零 `russh` 依赖，以及 Rune UI 线程零阻塞调用。

## 发行版打包与性能基准

### 跨平台发行版打包

推送 `v*.*.*` 标签或手动触发 `.github/workflows/release.yml` 会自动产出 Windows、macOS、Linux 预编译包、用于薄壳 A/B 热更新的运行时增量包（`vard-<version>-<target>-runtime.zip`）、签名更新清单（`latest.json` / `latest.json.sig`）以及统一校验文件 `SHA256SUMS.txt`：

- **Windows（x86_64）**：便携版 `.zip`、薄壳更新包 `vard-<version>-windows-x86_64-runtime.zip` 与 NSIS 安装程序 `.exe`（打包 `vard-desktop-thin.exe`、`vard_desktop.dll`、`ghostty-vt.dll`，保持 GUI 子系统无控制台黑框与 Style A 应用图标）。本地打包验证：
  ```powershell
  .\scripts\package-windows.ps1 -Profile release-quick
  ```
- **macOS（arm64）**：`Vard.app`（内置 `vard.icns` 与 `Info.plist`，默认 ad-hoc 签名）打包为 `.dmg`、`.tar.gz` 与薄壳更新包 `vard-<version>-macos-arm64-runtime.zip`（`./scripts/package-macos.sh`）。
- **Linux（x86_64）**：便携 `.tar.gz`、薄壳更新包 `vard-<version>-linux-x86_64-runtime.zip`、`.deb` 安装包及可选 `.AppImage`（打包 `libghostty-vt.so` 与桌面入口文件，`./scripts/package-linux.sh`）。

### 更新清单生成与 Ed25519 签名验证

仓库内置零第三方依赖的 Node.js 脚本 `scripts/release-manifest.mjs`（基于 `node:crypto` 原生 Ed25519），用于生成并签名 `latest.json`：

1. **生成 Ed25519 签名密钥对**：
   ```bash
   node scripts/release-manifest.mjs keygen --out-private vard-update.key --out-public vard-update.pub --out-public-raw vard-update.pub.b64
   ```
   - 将私钥（`vard-update.key` 的完整 PKCS#8 PEM 内容，或单行 base64）配置到 GitHub Repository Secrets：`VARD_UPDATE_SIGNING_KEY`。
   - **必需配置**：将原始 32 字节公钥（`vard-update.pub.b64`）配置到 Repository Variables：`VARD_UPDATE_PUBLIC_KEY`。CI 会在 Windows、macOS、Linux 三个打包阶段将其作为编译期环境变量内置到桌面端二进制，并在签名后自动复验其与 `VARD_UPDATE_SIGNING_KEY` 一致；未内置有效公钥的构建在检查更新时会直接拒绝校验（fail-closed）。
   - 推送正式版本标签 `v*.*.*` 时，CI 强制要求 `VARD_UPDATE_SIGNING_KEY` 与 `VARD_UPDATE_PUBLIC_KEY` 同时存在且成对匹配；手动触发 `workflow_dispatch` 演练时若未配置密钥，则优雅跳过签名上传。
   - **更新通道清单**：稳定版（`Stable`）默认拉取 `/releases/latest/download/latest.json`；测试版（`Beta`）默认拉取滚动预发布标签 `/releases/download/beta/latest-beta.json`（含对应 `.sig` 签名文件），预发布标签（如 `v0.2.0-beta.1`）发布时由 CI 自动同步更新。

2. **本地生成、签名与校验 `latest.json`**：
   ```bash
   node scripts/release-manifest.mjs generate \
     --assets-dir dist \
     --version 0.2.0 \
     --base-url https://github.com/xiaojun48264/Vard/releases/download/v0.2.0 \
     --out dist/latest.json

   node scripts/release-manifest.mjs sign \
     --input dist/latest.json \
     --output dist/latest.json.sig \
     --key-file vard-update.key

   node scripts/release-manifest.mjs verify \
     --input dist/latest.json \
     --signature dist/latest.json.sig \
     --public-key-file vard-update.pub \
     --assets-dir dist
   ```
   `latest.json.sig` 保存对 `latest.json` 原始字节计算的标准 64 字节 Ed25519 签名（单行 Base64 编码），可直接被客户端内嵌公钥校验。

### 启动、内存与高吞吐背压基准测试

使用内建基准脚本可复现测量冷启动首帧耗时、空载与 4 窗格常驻内存（Peak RSS），以及 `500,000` 行 ANSI 日志洪峰在 `64 x 16 KiB` 有界背压下的吞吐与 UI 快照读取延迟：

```powershell
# Windows
.\scripts\bench.ps1 -Profile release-quick
```

```bash
# macOS / Linux
./scripts/bench.sh
```

## 相关文档

- [GLOSSARY.md](GLOSSARY.md) 定义了 `Host`、`Environment`、`Vault`、`Transport Session`、`Danger Guard` 等领域术语。
- [docs/architecture.md](docs/architecture.md) 描述了分层约束、线程模型、四阶段 Tick 循环与功能规范。
- 架构决策记录位于 `docs/adr/`：
  - [ADR-0001](docs/adr/0001-vt-worker-exclusive-terminal-snapshots.md)：VT Worker 独占终端与渲染快照
  - [ADR-0002](docs/adr/0002-vault-source-of-truth-and-managed-ssh-config.md)：加密 Vault 作为主数据源与受管 SSH 配置导出
  - [ADR-0003](docs/adr/0003-flat-feature-crates-and-narrow-host-seams.md)：扁平 Tier-2 功能模块与窄动态 Host 接口
  - [ADR-0004](docs/adr/0004-danger-guard-hybrid-interception.md)：混合 Danger Guard 拦截与 Alternate Screen 分层策略
  - [ADR-0005](docs/adr/0005-vault-keyring-default-with-argon2-fallback.md)：系统 Keyring 默认解锁与 Argon2id 主密码降级

## 许可证

本项目采用 [MIT 许可证](LICENSE) 开源，与 [Cargo.toml](Cargo.toml) 中的 `license = "MIT"` 声明一致。
