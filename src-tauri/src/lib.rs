//! PatchDrop desktop app: Tauri commands over `patchdrop-core`, the embedded
//! MCP server, keychain-backed secrets and background lore/Patchwork sync.

mod mail;
mod secrets;

use patchdrop_core::approval::{ApprovalRequest, SendKind};
use patchdrop_core::b4::{EngineStatus, B4};
use patchdrop_core::config::{
    patatt_wanted, smtp_preset, Identity, SmtpEncryption, Transport, DEFAULT_WEB_ENDPOINT,
};
use patchdrop_core::dco::{DcoCertification, DCO_VERSION};
use patchdrop_core::hub::{Backend, Discussion, Hub, Metadata, UiEvent, UiSink};
use patchdrop_core::maintainers::Field;
use patchdrop_core::model::Submission;
use patchdrop_core::patch::Mode;
use patchdrop_core::reply::ReplyDraft;
use patchdrop_core::run::git;
use patchdrop_core::send::{self, SendOutcome, SendSecrets};
use patchdrop_core::workspace::{manual_recipient, Paths, Rendered, StageRequest, Workspace};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tauri::{Emitter, Manager, State};

type CmdResult<T> = Result<T, String>;

fn err<E: std::fmt::Display>(e: E) -> String {
    patchdrop_core::run::redact(&e.to_string())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Settings {
    identity: Identity,
    kernel_tree: Option<PathBuf>,
    /// Sign patches with patatt when sending through your own mail account.
    /// Opt-in; separate from the DCO sign-off. (The kernel.org relay always signs.)
    #[serde(default)]
    patatt_signing: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            identity: Identity {
                name: String::new(),
                email: String::new(),
                transport: Transport::None,
            },
            kernel_tree: None,
            patatt_signing: false,
        }
    }
}

pub struct Ctx {
    hub: Arc<Hub>,
    paths: Paths,
    settings: Mutex<Settings>,
    mcp_url: Mutex<Option<String>>,
    _mcp: Mutex<Option<patchdrop_mcp::http::HttpHandle>>,
}

impl Ctx {
    fn save_settings(&self) -> CmdResult<()> {
        let s = self.settings.lock().unwrap().clone();
        let data = serde_json::to_vec_pretty(&s).map_err(err)?;
        patchdrop_core::config::write_private(&self.paths.settings(), &data).map_err(err)?;
        self.hub.set_identity(s.identity.clone());
        let mut st = self.hub.lock();
        st.kernel_tree = s.kernel_tree.clone();
        st.ws.has_signing_key = Some(
            !s.identity.email.is_empty()
                && secrets::get(&format!("patatt:{}", s.identity.email)).is_some(),
        );
        Ok(())
    }
    fn secrets(&self) -> SendSecrets {
        let s = self.settings.lock().unwrap().clone();
        let email = s.identity.email;
        let sign = patatt_wanted(&s.identity.transport, s.patatt_signing);
        SendSecrets {
            smtp_password: secrets::get(&format!("smtp:{email}")),
            signing_key: sign
                .then(|| secrets::get(&format!("patatt:{email}")))
                .flatten(),
        }
    }
    fn kernel_cwd(&self) -> PathBuf {
        self.settings
            .lock()
            .unwrap()
            .kernel_tree
            .clone()
            .unwrap_or_else(|| self.paths.data.clone())
    }
}

struct TauriSink(tauri::AppHandle);
impl UiSink for TauriSink {
    fn emit(&self, e: UiEvent) {
        let focus = matches!(
            e,
            UiEvent::ApprovalRequested { .. }
                | UiEvent::Focus { .. }
                | UiEvent::ReplyDrafted { .. }
        );
        let _ = self.0.emit("patchdrop://event", &e);
        if focus {
            if let Some(w) = self.0.get_webview_window("main") {
                let _ = w.unminimize();
                let _ = w.show();
                let _ = w.set_focus();
            }
        }
    }
}

#[derive(Serialize)]
struct McpInfo {
    url: Option<String>,
    stdio_command: String,
    claude_code: String,
    claude_desktop: String,
}

#[derive(Serialize)]
struct AppState {
    identity: Identity,
    kernel_tree: Option<PathBuf>,
    /// patatt signing is on for the next send (always with the kernel.org relay).
    patatt_signing: bool,
    engine: EngineStatus,
    mcp: McpInfo,
    version: &'static str,
}

fn app_state_of(ctx: &Ctx) -> AppState {
    let s = ctx.settings.lock().unwrap().clone();
    let exe = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "patchdrop".into());
    let mut engine = B4::status(&ctx.paths.venv());
    if engine.b4.is_none() {
        if let Some(b) = ctx.hub.lock().ws.b4.as_ref() {
            engine.b4 = Some(b.version.clone());
            engine.ready = engine.git.is_some() && engine.perl.is_some();
        }
    }
    AppState {
        patatt_signing: patatt_wanted(&s.identity.transport, s.patatt_signing),
        identity: s.identity,
        kernel_tree: s.kernel_tree,
        engine,
        mcp: McpInfo {
            url: ctx.mcp_url.lock().unwrap().clone(),
            claude_code: format!("claude mcp add patchdrop -- \"{exe}\" --mcp-stdio"),
            claude_desktop: serde_json::to_string_pretty(&serde_json::json!({
                "mcpServers": {"patchdrop": {"command": exe, "args": ["--mcp-stdio"]}}
            }))
            .unwrap_or_default(),
            stdio_command: format!("{exe} --mcp-stdio"),
        },
        version: env!("CARGO_PKG_VERSION"),
    }
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> CmdResult<T> + Send + 'static,
) -> CmdResult<T> {
    tauri::async_runtime::spawn_blocking(f).await.map_err(err)?
}

// ---------------------------------------------------------------- setup

#[tauri::command]
fn app_state(ctx: State<'_, Arc<Ctx>>) -> AppState {
    app_state_of(&ctx)
}

#[tauri::command]
async fn install_engine(ctx: State<'_, Arc<Ctx>>) -> CmdResult<AppState> {
    let c = ctx.inner().clone();
    blocking(move || {
        let b = B4::ensure(&c.paths.venv(), true).map_err(err)?;
        c.hub.lock().ws.b4 = Some(b);
        Ok(app_state_of(&c))
    })
    .await
}

#[tauri::command]
fn set_kernel_tree(ctx: State<'_, Arc<Ctx>>, path: PathBuf) -> CmdResult<AppState> {
    if !path.join("MAINTAINERS").is_file() || !path.join("scripts/get_maintainer.pl").is_file() {
        return Err(format!(
            "{} doesn't look like a Linux kernel source folder (no MAINTAINERS file).",
            path.display()
        ));
    }
    ctx.settings.lock().unwrap().kernel_tree = Some(path);
    ctx.save_settings()?;
    Ok(app_state_of(&ctx))
}

#[tauri::command]
fn list_branches(ctx: State<'_, Arc<Ctx>>) -> CmdResult<Vec<String>> {
    let tree = ctx
        .settings
        .lock()
        .unwrap()
        .kernel_tree
        .clone()
        .ok_or("Choose your kernel source folder first.")?;
    let o = git(&tree)
        .args([
            "for-each-ref",
            "--sort=-committerdate",
            "--count=60",
            "--format=%(refname:short)",
            "refs/heads",
        ])
        .check("Listing branches")
        .map_err(err)?;
    Ok(o.stdout
        .lines()
        .filter(|b| !b.starts_with("patchdrop/") && !b.starts_with("b4/"))
        .take(40)
        .map(str::to_string)
        .collect())
}

// ---------------------------------------------------------------- accounts

#[tauri::command]
async fn start_web_relay(
    ctx: State<'_, Arc<Ctx>>,
    name: String,
    email: String,
) -> CmdResult<AppState> {
    let c = ctx.inner().clone();
    blocking(move || {
        let (name, email) = (name.trim().to_string(), email.trim().to_string());
        if name.len() < 2 || !email.contains('@') {
            return Err("Enter your name and email address.".into());
        }
        let key_id = format!("patatt:{email}");
        let key = match secrets::get(&key_id) {
            Some(k) => k,
            None => {
                let k = send::new_signing_key();
                secrets::set(&key_id, &k)?;
                k
            }
        };
        {
            let mut s = c.settings.lock().unwrap();
            s.identity = Identity {
                name,
                email,
                transport: Transport::WebRelay {
                    endpoint: DEFAULT_WEB_ENDPOINT.into(),
                    verified: false,
                },
            };
            s.patatt_signing = true;
        }
        c.save_settings()?;
        let st = c.hub.lock();
        send::web_auth_new(
            &st.ws,
            &c.kernel_cwd(),
            &SendSecrets {
                smtp_password: None,
                signing_key: Some(key),
            },
        )
        .map_err(err)?;
        drop(st);
        Ok(app_state_of(&c))
    })
    .await
}

#[tauri::command]
async fn verify_web_relay(ctx: State<'_, Arc<Ctx>>, code: String) -> CmdResult<AppState> {
    let c = ctx.inner().clone();
    blocking(move || {
        let secrets = c.secrets();
        {
            let st = c.hub.lock();
            send::web_auth_verify(&st.ws, &c.kernel_cwd(), &code, &secrets).map_err(err)?;
        }
        {
            let mut s = c.settings.lock().unwrap();
            if let Transport::WebRelay { verified, .. } = &mut s.identity.transport {
                *verified = true;
            }
            s.patatt_signing = true;
        }
        c.save_settings()?;
        Ok(app_state_of(&c))
    })
    .await
}

#[derive(Deserialize)]
struct SmtpSetup {
    name: String,
    email: String,
    password: String,
    server: Option<String>,
    port: Option<u16>,
    encryption: Option<SmtpEncryption>,
    user: Option<String>,
}

#[tauri::command]
async fn save_smtp(ctx: State<'_, Arc<Ctx>>, setup: SmtpSetup) -> CmdResult<AppState> {
    let c = ctx.inner().clone();
    blocking(move || {
        let email = setup.email.trim().to_string();
        let preset = smtp_preset(&email);
        let server = setup.server.filter(|s| !s.is_empty()).or(preset.as_ref().map(|p| p.0.clone())).ok_or(
            "PatchDrop doesn't know this provider's mail server. Click “Show server settings” and enter it (your provider's help pages list it).",
        )?;
        let port = setup.port.or(preset.as_ref().map(|p| p.1)).unwrap_or(587);
        let encryption = setup.encryption.or(preset.as_ref().map(|p| p.2)).unwrap_or(if port == 465 { SmtpEncryption::Ssl } else { SmtpEncryption::Tls });
        let user = setup.user.filter(|u| !u.is_empty()).unwrap_or(email.clone());
        let password = setup.password.trim().to_string();
        send::smtp_test(&server, port, encryption, &user, &password).map_err(err)?;
        secrets::set(&format!("smtp:{email}"), &password)?;
        {
            let mut s = c.settings.lock().unwrap();
            s.identity = Identity { name: setup.name.trim().into(), email, transport: Transport::Smtp { server, port, encryption, user } };
        }
        c.save_settings()?;
        Ok(app_state_of(&c))
    })
    .await
}

/// Settings switch: "Cryptographic signature (patatt), separate from your sign-off".
#[tauri::command]
async fn set_patatt_signing(ctx: State<'_, Arc<Ctx>>, enabled: bool) -> CmdResult<AppState> {
    let c = ctx.inner().clone();
    blocking(move || {
        let email = c.settings.lock().unwrap().identity.email.clone();
        if enabled && !email.is_empty() {
            let key_id = format!("patatt:{email}");
            if secrets::get(&key_id).is_none() {
                secrets::set(&key_id, &send::new_signing_key())?;
            }
        }
        c.settings.lock().unwrap().patatt_signing = enabled;
        c.save_settings()?;
        Ok(app_state_of(&c))
    })
    .await
}

#[tauri::command]
fn forget_account(ctx: State<'_, Arc<Ctx>>) -> CmdResult<AppState> {
    let email = ctx.settings.lock().unwrap().identity.email.clone();
    secrets::delete(&format!("smtp:{email}"));
    secrets::delete(&format!("patatt:{email}"));
    ctx.settings.lock().unwrap().identity = Settings::default().identity;
    ctx.save_settings()?;
    Ok(app_state_of(&ctx))
}

// ---------------------------------------------------------------- submissions

#[derive(Deserialize)]
struct StageArgs {
    #[serde(default)]
    paths: Vec<PathBuf>,
    branch: Option<String>,
    mode: Mode,
}

#[tauri::command]
async fn stage(ctx: State<'_, Arc<Ctx>>, req: StageArgs) -> CmdResult<Submission> {
    let c = ctx.inner().clone();
    blocking(move || {
        let r = StageRequest {
            paths: req.paths,
            branch: req.branch,
            mode: req.mode,
            kernel_tree: None,
            base: None,
        };
        c.hub.stage_patch(r, "ui").map_err(err)
    })
    .await
}

#[tauri::command]
fn list_submissions(ctx: State<'_, Arc<Ctx>>) -> Vec<Submission> {
    ctx.hub.lock().store.all().to_vec()
}

#[tauri::command]
fn get_submission(ctx: State<'_, Arc<Ctx>>, id: String) -> CmdResult<Submission> {
    ctx.hub.get(&id).map_err(err)
}

#[derive(Deserialize)]
struct MetaArgs {
    mode: Option<Mode>,
    cover_subject: Option<String>,
    cover_body: Option<String>,
    testing: Option<String>,
    changelog: Option<String>,
    #[serde(default)]
    subject_extra: Option<Vec<String>>,
}

#[tauri::command]
async fn set_metadata(
    ctx: State<'_, Arc<Ctx>>,
    id: String,
    meta: MetaArgs,
) -> CmdResult<Submission> {
    let c = ctx.inner().clone();
    blocking(move || {
        let m = Metadata {
            mode: meta.mode,
            cover_subject: meta.cover_subject,
            cover_body: meta.cover_body,
            testing: meta.testing,
            changelog: meta.changelog,
            subject_extra: meta.subject_extra,
        };
        let s = c.hub.set_submission_metadata(&id, m, "ui").map_err(err)?;
        Ok(s)
    })
    .await
}

#[tauri::command]
fn set_recipient(
    ctx: State<'_, Arc<Ctx>>,
    id: String,
    email: String,
    removed: Option<bool>,
    field: Option<Field>,
) -> CmdResult<Submission> {
    ctx.hub
        .set_recipient(&id, &email, removed, field)
        .map_err(err)
}

#[tauri::command]
fn add_recipient(
    ctx: State<'_, Arc<Ctx>>,
    id: String,
    address: String,
    field: Field,
) -> CmdResult<Submission> {
    let r = manual_recipient(&address, field).ok_or("That doesn't look like an email address.")?;
    ctx.hub.add_recipient(&id, r).map_err(err)
}

#[tauri::command]
async fn rerun_preflight(ctx: State<'_, Arc<Ctx>>, id: String) -> CmdResult<Submission> {
    let c = ctx.inner().clone();
    blocking(move || c.hub.rerun_preflight(&id).map_err(err)).await
}

#[derive(Deserialize)]
struct CertifyArgs {
    /// The submission version the human was looking at when they ticked the box.
    version: u32,
    /// The DCO version shown to them.
    dco_version: String,
    /// Must be ticked; the button is disabled until it is.
    certified: bool,
}

/// The Sign-off (DCO) step's button, after the human ticked "I certify the
/// Developer Certificate of Origin 1.1 for these patches". The only caller of
/// `Hub::certify_dco`; the MCP server has no path to it. Signs as the From
/// identity in Settings.
#[tauri::command]
async fn certify_dco(
    ctx: State<'_, Arc<Ctx>>,
    id: String,
    req: CertifyArgs,
) -> CmdResult<Submission> {
    if !req.certified {
        return Err("Tick the box to certify the Developer Certificate of Origin first.".into());
    }
    if req.dco_version != DCO_VERSION {
        return Err(format!(
            "PatchDrop asks you to certify DCO {DCO_VERSION}; reload the Sign-off step."
        ));
    }
    let c = ctx.inner().clone();
    blocking(move || {
        let who = c.settings.lock().unwrap().identity.clone();
        let cert = DcoCertification {
            name: who.name,
            email: who.email,
            dco_version: req.dco_version,
            certified_at: 0,
            version: req.version,
            tip: String::new(),
            added_to: vec![],
        };
        c.hub.certify_dco(&id, cert).map_err(err)
    })
    .await
}

#[tauri::command]
async fn discard(ctx: State<'_, Arc<Ctx>>, id: String) -> CmdResult<()> {
    let c = ctx.inner().clone();
    blocking(move || c.hub.discard(&id).map_err(err)).await
}

#[derive(Serialize)]
struct Exported {
    dir: PathBuf,
    mbox: PathBuf,
    files: usize,
    command: String,
}

/// No working mail? Write the series exactly as Submit would send it (same
/// checks, so the DCO must be certified) for `git send-email`. Sends nothing.
#[tauri::command]
async fn export_series(ctx: State<'_, Arc<Ctx>>, id: String) -> CmdResult<Exported> {
    let c = ctx.inner().clone();
    blocking(move || {
        let sub = c.hub.get(&id).map_err(err)?;
        let blockers = sub
            .preflight
            .as_ref()
            .map(|p| p.blockers.clone())
            .unwrap_or_default();
        if !blockers.is_empty() {
            return Err(format!(
                "Fix these first (the same checks as Submit): {}",
                blockers.join(" ")
            ));
        }
        let rendered = c.hub.render(&id).map_err(err)?;
        let dir = c.paths.data.join("outbox").join(format!(
            "{}-v{}",
            patchdrop_core::util::slug(&sub.title),
            sub.version
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).map_err(err)?;
        let mut mbox = String::new();
        for (i, r) in rendered.iter().enumerate() {
            let name = format!("{i:04}-{}.eml", patchdrop_core::util::slug(&r.subject));
            patchdrop_core::config::write_private(&dir.join(name), r.raw.as_bytes())
                .map_err(err)?;
            mbox.push_str("From patchdrop Mon Sep 17 00:00:00 2001\n");
            for line in r.raw.lines() {
                if line.starts_with("From ") {
                    mbox.push('>');
                }
                mbox.push_str(line);
                mbox.push('\n');
            }
            mbox.push('\n');
        }
        let mbox_path = dir.join("series.mbox");
        patchdrop_core::config::write_private(&mbox_path, mbox.as_bytes()).map_err(err)?;
        let q = |s: &str| format!("'{}'", s.replace('\'', "'\\''"));
        Ok(Exported {
            command: format!(
                "git send-email --no-thread --confirm=always {}/*.eml",
                q(&dir.display().to_string())
            ),
            files: rendered.len(),
            mbox: mbox_path,
            dir,
        })
    })
    .await
}

// ---------------------------------------------------------------- sending (human only)

#[derive(Serialize)]
struct SendPreview {
    request: ApprovalRequest,
    submission: Submission,
    rendered: Vec<Rendered>,
    reply: Option<ReplyDraft>,
    warnings: Vec<String>,
    /// Checks that must be sorted out before a real submission (sending is refused).
    blockers: Vec<String>,
}

fn preview_of(ctx: &Ctx, req: ApprovalRequest) -> CmdResult<SendPreview> {
    let sub = ctx.hub.get(&req.submission_id).map_err(err)?;
    let rendered = if req.kind == SendKind::ThreadReply {
        vec![]
    } else {
        ctx.hub.render(&sub.id).map_err(err)?
    };
    let warnings = sub
        .preflight
        .as_ref()
        .map(|p| {
            p.issues
                .iter()
                .filter(|i| {
                    i.severity == patchdrop_core::checkpatch::Severity::Error && !i.autofixable
                })
                .map(|i| i.title.clone())
                .collect()
        })
        .unwrap_or_default();
    let blockers = if req.kind == SendKind::SubmitToMaintainers {
        sub.preflight
            .as_ref()
            .map(|p| p.blockers.clone())
            .unwrap_or_default()
    } else {
        vec![]
    };
    Ok(SendPreview {
        blockers,
        reply: sub.reply_draft.clone(),
        request: req,
        submission: sub,
        rendered,
        warnings,
    })
}

#[tauri::command]
async fn prepare_send(
    ctx: State<'_, Arc<Ctx>>,
    id: String,
    kind: SendKind,
) -> CmdResult<SendPreview> {
    let c = ctx.inner().clone();
    blocking(move || {
        let r = c.hub.gate.request(&id, kind, "ui", "");
        preview_of(&c, r)
    })
    .await
}

#[tauri::command]
async fn preview_request(ctx: State<'_, Arc<Ctx>>, request_id: String) -> CmdResult<SendPreview> {
    let c = ctx.inner().clone();
    blocking(move || {
        let r = c
            .hub
            .gate
            .get(&request_id)
            .ok_or("This send request has already been used or cancelled.")?;
        preview_of(&c, r)
    })
    .await
}

#[tauri::command]
async fn pending_approvals(ctx: State<'_, Arc<Ctx>>) -> CmdResult<Vec<SendPreview>> {
    let c = ctx.inner().clone();
    blocking(move || {
        Ok(c.hub
            .gate
            .pending()
            .into_iter()
            .filter(|r| r.origin == "mcp")
            .filter_map(|r| preview_of(&c, r).ok())
            .collect())
    })
    .await
}

/// The human clicked Send in the confirmation modal. The only path to `confirm_send`.
#[tauri::command]
async fn confirm_send(ctx: State<'_, Arc<Ctx>>, request_id: String) -> CmdResult<SendOutcome> {
    let c = ctx.inner().clone();
    blocking(move || {
        let secrets = c.secrets();
        c.hub.confirm_send(&request_id, &secrets).map_err(err)
    })
    .await
}

#[tauri::command]
fn cancel_approval(ctx: State<'_, Arc<Ctx>>, request_id: String) {
    ctx.hub.gate.cancel(&request_id);
}

// ---------------------------------------------------------------- tracking & review

#[tauri::command]
async fn sync(ctx: State<'_, Arc<Ctx>>, id: String) -> CmdResult<Submission> {
    let c = ctx.inner().clone();
    blocking(move || c.hub.sync(&id).map_err(err)).await
}

#[tauri::command]
async fn sync_all(ctx: State<'_, Arc<Ctx>>) -> CmdResult<Vec<Submission>> {
    let c = ctx.inner().clone();
    blocking(move || {
        sync_sent(&c.hub);
        Ok(c.hub.lock().store.all().to_vec())
    })
    .await
}

fn sync_sent(hub: &Hub) {
    let ids: Vec<String> = hub
        .lock()
        .store
        .all()
        .iter()
        .filter(|s| s.current_msgid().is_some())
        .map(|s| s.id.clone())
        .collect();
    for id in ids {
        let _ = hub.sync(&id);
    }
}

#[tauri::command]
async fn import_sent(ctx: State<'_, Arc<Ctx>>, msgid: String) -> CmdResult<Submission> {
    let c = ctx.inner().clone();
    blocking(move || c.hub.import_sent(&msgid).map_err(err)).await
}

#[tauri::command]
async fn discussion(ctx: State<'_, Arc<Ctx>>, id: String, refresh: bool) -> CmdResult<Discussion> {
    let c = ctx.inner().clone();
    blocking(move || {
        // First open after a restart: the thread cache is empty, so fetch it.
        let need = refresh
            || (c.hub.thread_messages(&id).is_empty()
                && c.hub
                    .get(&id)
                    .map(|s| s.current_msgid().is_some())
                    .unwrap_or(false));
        c.hub.get_rfc_discussion(&id, need).map_err(err)
    })
    .await
}

#[tauri::command]
fn mark_read(ctx: State<'_, Arc<Ctx>>, id: String) -> CmdResult<()> {
    ctx.hub.mark_read(&id).map_err(err)
}

#[tauri::command]
fn draft_reply(
    ctx: State<'_, Arc<Ctx>>,
    id: String,
    msgid: Option<String>,
    body: String,
) -> CmdResult<ReplyDraft> {
    ctx.hub
        .draft_thread_reply(&id, msgid.as_deref(), &body, "ui")
        .map_err(err)
}

#[tauri::command]
fn save_reply(ctx: State<'_, Arc<Ctx>>, id: String, draft: ReplyDraft) -> CmdResult<Submission> {
    ctx.hub
        .with_sub(&id, |_, s| {
            let mut d = draft;
            d.body = patchdrop_core::reply::wrap(&d.body, patchdrop_core::reply::WRAP);
            s.reply_draft = Some(d);
            s.last_actor = "ui".into();
            Ok(s.clone())
        })
        .map_err(err)
}

#[derive(Deserialize)]
struct RerollArgs {
    #[serde(default)]
    paths: Vec<PathBuf>,
    branch: Option<String>,
    #[serde(default)]
    changelog: String,
}

#[tauri::command]
async fn reroll(ctx: State<'_, Arc<Ctx>>, id: String, req: RerollArgs) -> CmdResult<Submission> {
    let c = ctx.inner().clone();
    blocking(move || {
        c.hub
            .reroll(&id, req.paths, req.branch, &req.changelog)
            .map_err(err)
    })
    .await
}

// ---------------------------------------------------------------- entry

pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let data = app.path().app_data_dir()?;
            std::fs::create_dir_all(&data)?;
            let paths = Paths::new(&data);
            let settings: Settings = std::fs::read(paths.settings())
                .ok()
                .and_then(|b| serde_json::from_slice(&b).ok())
                .unwrap_or_default();
            let mut ws = Workspace::new(paths.clone(), settings.identity.clone());
            ws.has_signing_key = Some(
                !settings.identity.email.is_empty()
                    && secrets::get(&format!("patatt:{}", settings.identity.email)).is_some(),
            );
            ws.b4 = B4::ensure(&paths.venv(), false).ok();
            let need_engine = ws.b4.is_none();
            let hub = Arc::new(Hub::new(ws, Arc::new(TauriSink(app.handle().clone())))?);
            hub.lock().kernel_tree = settings.kernel_tree.clone();
            let mcp = Arc::new(patchdrop_mcp::McpServer::new(
                hub.clone() as Arc<dyn Backend>
            ));
            let port = std::env::var("PATCHDROP_MCP_PORT")
                .ok()
                .and_then(|p| p.parse().ok())
                .unwrap_or(0);
            let handle = patchdrop_mcp::http::serve(mcp, &data, port).ok();
            let ctx = Arc::new(Ctx {
                hub: hub.clone(),
                paths: paths.clone(),
                settings: Mutex::new(settings),
                mcp_url: Mutex::new(handle.as_ref().map(|h| h.discovery.url.clone())),
                _mcp: Mutex::new(handle),
            });
            app.manage(ctx.clone());
            let mail_ctx = mail::MailCtx::new(ctx.clone());
            *hub.mail.lock().unwrap() = Some(Arc::new(mail::MailBridge(mail_ctx.clone())));
            app.manage(mail_ctx.clone());
            // Check mail and lore every 10 minutes.
            std::thread::spawn(move || loop {
                std::thread::sleep(std::time::Duration::from_secs(10 * 60));
                let _ = mail_ctx.sync_all();
            });
            // First run: set up b4 in the background.
            if need_engine {
                let c = ctx.clone();
                std::thread::spawn(move || {
                    if let Ok(b) = B4::ensure(&c.paths.venv(), true) {
                        c.hub.lock().ws.b4 = Some(b);
                    }
                });
            }
            // Check lore/Patchwork for replies every 15 minutes.
            let h = hub.clone();
            std::thread::spawn(move || loop {
                std::thread::sleep(std::time::Duration::from_secs(15 * 60));
                sync_sent(&h);
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            app_state,
            install_engine,
            set_kernel_tree,
            list_branches,
            start_web_relay,
            verify_web_relay,
            save_smtp,
            forget_account,
            set_patatt_signing,
            stage,
            list_submissions,
            get_submission,
            set_metadata,
            set_recipient,
            add_recipient,
            rerun_preflight,
            certify_dco,
            discard,
            export_series,
            prepare_send,
            preview_request,
            pending_approvals,
            confirm_send,
            cancel_approval,
            sync,
            sync_all,
            import_sent,
            discussion,
            mark_read,
            draft_reply,
            save_reply,
            reroll,
            mail::mail_accounts,
            mail::mail_discover,
            mail::mail_deliverability,
            mail::mail_probe,
            mail::mail_trust_cert,
            mail::mail_oauth_start,
            mail::mail_save_account,
            mail::mail_remove_account,
            mail::mail_set_default_from,
            mail::mail_use_for_patches,
            mail::mail_inbox,
            mail::mail_sync,
            mail::mail_thread,
            mail::mail_set_read,
            mail::mail_draft_reply,
            mail::mail_drafts,
            mail::mail_save_draft,
            mail::mail_discard_draft,
            mail::mail_check,
            mail::mail_request_send,
            mail::mail_confirm_send,
            mail::mail_cancel_send,
            mail::mail_apply_to_tree,
            mail::mail_fallback_command,
        ])
        .run(tauri::generate_context!())
        .expect("error while running PatchDrop");
}
