use super::{Backend, Outcome, Reply, Request, Target};
use crate::{DesktopApp, tick::TickInput, ui_overlays::format_unix_epoch_utc};
use app_kit::EnvironmentTokens;
use rune::{El, TextEdit, TextStyle, Tx, col, el, row, text};
use rune_kit::{Spinner, TextInput};
use vault_core::{SecretString, sync::Conflict};
use zeroize::Zeroize;

#[derive(Default)]
pub struct SyncForm {
    pub backend: Backend,
    pub endpoint: TextEdit,
    pub user: TextEdit,
    pub region: TextEdit,
    pub credential: TextEdit,
    pub password: TextEdit,
    pub busy: bool,
    pub last: Option<u64>,
    pub error: Option<String>,
    pub notice: Option<String>,
    pub target_hydrated: bool,
    conflicts: Vec<(Conflict, Option<bool>)>,
}
impl std::fmt::Debug for SyncForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyncForm")
            .field("backend", &self.backend)
            .field("busy", &self.busy)
            .finish_non_exhaustive()
    }
}
fn clear(edit: &mut TextEdit) {
    edit.text.zeroize();
    *edit = TextEdit::default();
}
impl Drop for SyncForm {
    fn drop(&mut self) {
        self.clear_secrets();
        clear(&mut self.endpoint);
    }
}
impl SyncForm {
    pub fn hydrate_target(&mut self, saved: &app_kernel::VaultSyncTargetSettings) {
        self.backend = match saved.backend.as_str() {
            "Basic" => Backend::Basic,
            "Bearer" => Backend::Bearer,
            "Presigned" => Backend::Presigned,
            "S3" => Backend::S3,
            _ => Backend::Folder,
        };
        if self.backend != Backend::Presigned && !saved.endpoint.contains('?') {
            self.endpoint.replace_text(&saved.endpoint);
        }
        self.user.replace_text(&saved.user);
        self.region.replace_text(&saved.region);
        self.target_hydrated = true;
    }

    /// Extracts non-secret target fields for persistence in `VaultSettings` (never persists
    /// passwords, tokens, presigned query URLs, or sync passphrases).
    pub fn persisted_target(&self) -> app_kernel::VaultSyncTargetSettings {
        let endpoint = if self.backend == Backend::Presigned || self.endpoint.text.contains('?') {
            String::new()
        } else {
            self.endpoint.text.trim().to_owned()
        };
        app_kernel::VaultSyncTargetSettings {
            backend: format!("{:?}", self.backend),
            endpoint,
            user: self.user.text.trim().to_owned(),
            region: self.region.text.trim().to_owned(),
        }
    }

    pub fn clear_secrets(&mut self) {
        clear(&mut self.credential);
        clear(&mut self.password);
        if self.backend == Backend::Presigned || self.endpoint.text.contains('?') {
            clear(&mut self.endpoint);
        }
        self.conflicts.clear();
    }
    pub fn request(&self, test: bool) -> Result<Request, String> {
        if !test && self.password.text.chars().count() < 6 {
            return Err("请输入至少 6 位的独立同步口令".into());
        }
        let mut choices = Vec::new();
        if !test {
            for (conflict, choice) in &self.conflicts {
                choices.push(conflict.resolve(choice.ok_or("请为每个冲突选择保留的版本")?));
            }
        }
        let mut target = Target {
            backend: self.backend,
            endpoint: SecretString::new(self.endpoint.text.trim()),
            user: self.user.text.trim().to_owned(),
            region: self.region.text.trim().to_owned(),
            ..Target::default()
        };
        if self.backend == Backend::Presigned {
            target.put_url = SecretString::new(self.credential.text.trim());
        } else {
            target.secret = SecretString::new(self.credential.text.as_str());
        }
        Ok(Request {
            target,
            password: if test {
                SecretString::default()
            } else {
                SecretString::new(self.password.text.as_str())
            },
            test,
            choices,
        })
    }
    pub fn complete(&mut self, result: Reply) {
        self.busy = false;
        self.error = None;
        self.notice = None;
        match result {
            Ok(Outcome::Tested(exists)) => {
                self.notice = Some(
                    if exists {
                        "已读取同步文件，尚未验证口令。"
                    } else {
                        "目标可访问，未找到同步文件。首次同步将创建文件。"
                    }
                    .into(),
                )
            }
            Ok(Outcome::Conflicts(conflicts)) => {
                self.conflicts = conflicts.into_iter().map(|c| (c, None)).collect()
            }
            Ok(Outcome::Applied) => {
                self.clear_secrets();
                self.notice = Some("同步完成".into());
            }
            Ok(Outcome::Synced(_)) => unreachable!("runtime applies synchronized data"),
            Err(error) => self.error = Some(error),
        }
    }
    pub(crate) fn view(&self, t: &EnvironmentTokens) -> El {
        let mut card = col()
            .key("settings-vault-sync")
            .w_full()
            .min_w(0.)
            .gap(9.)
            .px(14.)
            .py(12.)
            .radius(8.)
            .fill(t.surface_bg)
            .border(1., t.border_hairline);
        let last = self
            .last
            .map(format_unix_epoch_utc)
            .unwrap_or_else(|| "尚未同步".into());
        card=card.child(text(format!("多设备加密同步   ·   {last}")).font(TextStyle::new(12.,600.)).color(t.terminal_fg)).child(text("仅同步主机、分组、片段和隧道规则。各设备请使用相同的独立口令，遗失后无法恢复。").font(TextStyle::new(11.,400.)).color(t.fg_muted).w_full().wrap());
        let mut modes = row().w_full().gap(4.).items_center();
        for (backend, label) in [
            (Backend::Folder, "文件夹"),
            (Backend::Basic, "WebDAV 账号"),
            (Backend::Bearer, "WebDAV 令牌"),
            (Backend::Presigned, "S3 预签名"),
            (Backend::S3, "S3 密钥"),
        ] {
            let active = self.backend == backend;
            modes = modes.child(
                el().key(format!("sync-mode-{backend:?}"))
                    .role("radio")
                    .label(label)
                    .px(7.)
                    .h(25.)
                    .radius(5.)
                    .items_center()
                    .justify_center()
                    .fill(if active { t.active_bg } else { t.chrome_bg })
                    .border(
                        1.,
                        if active {
                            t.border_strong
                        } else {
                            t.border_hairline
                        },
                    )
                    .hover_fill(t.hover_bg)
                    .on_press(move |app: &mut DesktopApp, _: &mut Tx| {
                        let form = &mut app.app_state.shell_ui.vault_security.sync;
                        if !form.busy && form.backend != backend {
                            form.clear_secrets();
                            clear(&mut form.endpoint);
                            clear(&mut form.user);
                            form.backend = backend;
                            form.notice = None;
                            form.error = None;
                        }
                    })
                    .child(
                        text(label)
                            .font(TextStyle::new(11., 500.))
                            .color(t.terminal_fg)
                            .single_line(),
                    ),
            );
        }
        card = card.child(modes);
        if self.busy {
            return card.child(
                row()
                    .gap(8.)
                    .items_center()
                    .child(Spinner::new().size(14.).build(&t.kit))
                    .child(text("正在连接并检查同步数据…").color(t.fg_muted)),
            );
        }
        macro_rules! field {
            ($name:ident,$key:literal,$label:expr,$hint:expr,$secure:expr) => {{
                let input = TextInput::new(&self.$name)
                    .label($label)
                    .placeholder($hint)
                    .plain()
                    .width(None)
                    .height(24.)
                    .text_style(TextStyle::new(12., 400.).lh(18.));
                let input = if $secure { input.secure() } else { input };
                card = card.child(
                    row()
                        .key($key)
                        .w_full()
                        .gap(8.)
                        .items_center()
                        .child(
                            el().w(82.).child(
                                text($label)
                                    .font(TextStyle::new(11., 500.))
                                    .color(t.fg_muted),
                            ),
                        )
                        .child(
                            el().w(0.)
                                .grow(1.)
                                .min_w(0.)
                                .h(30.)
                                .px(8.)
                                .radius(5.)
                                .fill(t.chrome_bg)
                                .border(1., t.border_strong)
                                .child(
                                    input
                                        .on_edit(|app: &mut DesktopApp| {
                                            &mut app.app_state.shell_ui.vault_security.sync.$name
                                        })
                                        .on_change(|app: &mut DesktopApp, _: &mut Tx| {
                                            let form =
                                                &mut app.app_state.shell_ui.vault_security.sync;
                                            form.notice = None;
                                            form.error = None;
                                            form.conflicts.clear();
                                        })
                                        .build(&t.kit),
                                ),
                        ),
                );
            }};
        }
        let signed = self.backend == Backend::Presigned;
        let s3 = self.backend == Backend::S3;
        let hint = match self.backend {
            Backend::Folder => "输入已有同步文件夹的绝对路径",
            Backend::S3 => "https://s3.example.com/bucket/vault.sync",
            Backend::Presigned => "粘贴 GET 预签名地址",
            _ => "https://dav.example.com/vault.sync",
        };
        field!(
            endpoint,
            "sync-endpoint",
            if signed {
                "读取地址"
            } else {
                "同步目标"
            },
            hint,
            signed
        );
        if s3 {
            field!(region, "sync-region", "存储区域", "us-east-1", false);
        }
        if matches!(self.backend, Backend::Basic | Backend::S3) {
            field!(
                user,
                "sync-user",
                if s3 { "访问密钥 ID" } else { "用户名" },
                "输入账号",
                false
            );
        }
        if self.backend != Backend::Folder {
            field!(
                credential,
                "sync-credential",
                match self.backend {
                    Backend::Basic => "登录密码",
                    Backend::Bearer => "访问令牌",
                    Backend::Presigned => "写入地址",
                    _ => "访问密钥",
                },
                if signed {
                    "粘贴 PUT 预签名地址"
                } else {
                    "仅用于本次连接"
                },
                true
            );
        }
        field!(
            password,
            "sync-password",
            "同步口令",
            "至少 6 位，仅用于本机加解密",
            true
        );
        if !self.conflicts.is_empty() {
            card = card.child(
                text("两端均有修改，请逐项选择保留的版本，再次同步。")
                    .color(t.terminal_fg)
                    .w_full()
                    .wrap(),
            );
        }
        for (i, (conflict, choice)) in self.conflicts.iter().enumerate() {
            let mut sides = row()
                .key(format!("sync-pair-{i}"))
                .gap(6.)
                .w_full()
                .equal_columns(2);
            for (remote, name, label, time) in [
                (false, "本机", &conflict.local, conflict.local_updated_at),
                (true, "远端", &conflict.remote, conflict.remote_updated_at),
            ] {
                let selected = *choice == Some(remote);
                sides = sides.child(
                    col()
                        .key(format!("sync-choice-{i}-{remote}"))
                        .role("radio")
                        .label(format!("保留{name}版本"))
                        .w(0.)
                        .grow(1.)
                        .min_w(0.)
                        .px(8.)
                        .py(7.)
                        .gap(4.)
                        .radius(5.)
                        .fill(if selected { t.active_bg } else { t.chrome_bg })
                        .on_press(move |app: &mut DesktopApp, _: &mut Tx| {
                            if let Some((_, slot)) = app
                                .app_state
                                .shell_ui
                                .vault_security
                                .sync
                                .conflicts
                                .get_mut(i)
                            {
                                *slot = Some(remote);
                            }
                        })
                        .child(
                            text(format!(
                                "{}{} · {}",
                                if selected { "✓ " } else { "" },
                                name,
                                format_unix_epoch_utc(time)
                            ))
                            .font(TextStyle::new(10., 500.))
                            .color(t.fg_muted),
                        )
                        .child(
                            text(label)
                                .font(TextStyle::new(11., 500.))
                                .color(t.terminal_fg)
                                .w_full()
                                .wrap(),
                        ),
                );
            }
            card = card.child(sides);
        }
        let mut actions = row().w_full().gap(8.).items_center();
        for (test, key, label) in [
            (true, "sync-test", "测试连接"),
            (false, "sync-run", "立即同步"),
        ] {
            let btn = el()
                .key(key)
                .role("button")
                .label(label)
                .h(28.)
                .px(12.)
                .radius(6.)
                .items_center()
                .justify_center()
                .fill(if test { t.chrome_bg } else { t.btn_primary_bg });
            let btn = if test {
                btn.border(1., t.border_strong).hover_fill(t.hover_bg)
            } else {
                btn
            };
            actions = actions.child(
                btn.on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                    tx.instant();
                    app.dispatch_input(TickInput::SyncVault { test }, tx);
                })
                .child(text(label).font(TextStyle::new(11.5, 600.)).color(if test {
                    t.terminal_fg
                } else {
                    t.btn_primary_fg
                })),
            );
        }
        card = card.child(actions);
        if let Some(msg) = self.error.as_ref().or(self.notice.as_ref()) {
            card = card.child(
                text(msg)
                    .color(if self.error.is_some() {
                        t.err_fg
                    } else {
                        t.ok_fg
                    })
                    .font(TextStyle::new(11., 500.))
                    .w_full()
                    .wrap(),
            );
        }
        card
    }
}
