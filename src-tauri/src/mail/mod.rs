//! The kernel mail client: account linking (patchdrop-connect), the IMAP
//! inbox with lore.kernel.org as a read-only "virtual inbox", list-correct
//! replies and "Apply to my tree" (patchdrop-mail).
//!
//! Mail leaves the computer in exactly one place, [`mail_confirm_send`], which
//! the confirmation dialog calls after a human click. It needs a
//! `HumanApproval` from this module's own approval gate; the MCP server has
//! no handle to that gate. AI assistants can read and draft (see
//! [`MailBridge`]), never send.

mod convert;

use crate::{blocking, err, secrets, CmdResult, Ctx};
use convert::*;
use patchdrop_connect as connect;
use patchdrop_core::approval::{ApprovalGate, SendKind};
use patchdrop_core::config::{Identity, SmtpEncryption, Transport};
use patchdrop_core::hub::MailReader;
use patchdrop_core::util::now;
use patchdrop_mail as mail;
use patchdrop_mail::cache::Cache;
use patchdrop_mail::compose::{self, Draft};
use patchdrop_mail::inbox::{Inbox, Me};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tauri::State;

pub const LORE: &str = "https://lore.kernel.org";
const CACHE_KEY: &str = "mail-cache-key";

/// One linked account as stored in `mail-accounts.json` (no secrets).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Stored {
    pub account: connect::Account,
    pub default_from: String,
    #[serde(default)]
    pub last_sync: Option<i64>,
    #[serde(default)]
    pub problem: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredDraft {
    pub draft: Draft,
    pub account_id: String,
    pub origin: String,
}

struct Pending {
    out: compose::Outgoing,
    account_id: String,
    draft_id: String,
}

pub struct MailCtx {
    app: Arc<Ctx>,
    dir: PathBuf,
    accounts: Mutex<Vec<Stored>>,
    drafts: Mutex<HashMap<String, StoredDraft>>,
    cache: Mutex<Option<Cache>>,
    /// Separate from the submission gate: only `mail_confirm_send` consumes it.
    gate: ApprovalGate,
    pending: Mutex<HashMap<String, Pending>>,
    /// Accepted login resolved during `mail_probe` (e.g. iCloud bare local part),
    /// keyed by `(smtp_host_lower, input_login_lower)`.
    resolved_logins: Mutex<HashMap<(String, String), String>>,
    /// lore.kernel.org (a mock server in tests).
    pub lore: String,
}

fn read_json<T: for<'de> Deserialize<'de> + Default>(p: &std::path::Path) -> T {
    std::fs::read(p)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

impl MailCtx {
    pub fn new(app: Arc<Ctx>) -> Arc<Self> {
        let dir = app.paths.data.join("mail");
        let _ = std::fs::create_dir_all(&dir);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        }
        let accounts: Vec<Stored> = read_json(&dir.join("accounts.json"));
        let drafts: HashMap<String, StoredDraft> = read_json(&dir.join("drafts.json"));
        Arc::new(Self {
            app,
            dir,
            accounts: Mutex::new(accounts),
            drafts: Mutex::new(drafts),
            cache: Mutex::new(None),
            gate: ApprovalGate::new(),
            pending: Mutex::new(HashMap::new()),
            resolved_logins: Mutex::new(HashMap::new()),
            // A local lore mirror or mock (demos, offline testing); the public one otherwise.
            lore: std::env::var("PATCHDROP_LORE").unwrap_or_else(|_| LORE.into()),
        })
    }

    fn save(&self) -> CmdResult<()> {
        let a = serde_json::to_vec_pretty(&*self.accounts.lock().unwrap()).map_err(err)?;
        patchdrop_core::config::write_private(&self.dir.join("accounts.json"), &a).map_err(err)?;
        let d = serde_json::to_vec_pretty(&*self.drafts.lock().unwrap()).map_err(err)?;
        patchdrop_core::config::write_private(&self.dir.join("drafts.json"), &d).map_err(err)
    }

    /// Run with the encrypted cache (key in the OS keychain, created on first use).
    fn with_cache<T>(&self, f: impl FnOnce(&Cache) -> CmdResult<T>) -> CmdResult<T> {
        let mut g = self.cache.lock().unwrap();
        if g.is_none() {
            let key = match secrets::get(CACHE_KEY) {
                Some(k) => k,
                None => {
                    let k = hex32();
                    secrets::set(CACHE_KEY, &k)?;
                    k
                }
            };
            let bytes = unhex32(&key).ok_or("The mail cache key in your keychain is damaged. Remove PatchDrop's mail accounts and link them again.")?;
            *g = Some(Cache::open(&self.dir.join("cache"), &bytes).map_err(err)?);
        }
        f(g.as_ref().unwrap())
    }

    /// Every address that is "me": all send-as identities + the PatchDrop identity.
    pub fn me(&self) -> Me {
        let mut addresses: Vec<String> = self
            .accounts
            .lock()
            .unwrap()
            .iter()
            .flat_map(|s| {
                let mut v: Vec<String> = s
                    .account
                    .identities
                    .iter()
                    .map(|i| i.email.clone())
                    .collect();
                v.push(s.account.login.clone());
                v
            })
            .collect();
        let id = self.app.settings.lock().unwrap().identity.email.clone();
        if !id.is_empty() {
            addresses.push(id);
        }
        addresses.sort();
        addresses.dedup();
        let submissions: HashSet<String> = self
            .app
            .hub
            .lock()
            .store
            .all()
            .iter()
            .flat_map(|s| s.all_msgids())
            .collect();
        Me {
            addresses,
            submissions,
        }
    }

    fn inbox(&self) -> CmdResult<Inbox> {
        let me = self.me();
        self.with_cache(|c| Inbox::from_cache(c, &me).map_err(err))
    }

    fn account(&self, id: &str) -> CmdResult<Stored> {
        self.accounts
            .lock()
            .unwrap()
            .iter()
            .find(|s| s.account.id == id)
            .cloned()
            .ok_or_else(|| "That mail account isn't linked any more.".to_string())
    }

    /// The account that owns `from`, else the first one.
    fn account_for(&self, from: &str) -> Option<Stored> {
        let a = self.accounts.lock().unwrap();
        a.iter()
            .find(|s| s.account.owns_address(from))
            .or(a.first())
            .cloned()
    }

    fn credential(&self, s: &Stored) -> CmdResult<mail::Credential> {
        credential_for(&s.account)
    }

    fn sender(&self, from: Option<&str>) -> compose::Identity {
        let st = self.app.settings.lock().unwrap();
        let acct = from
            .and_then(|f| self.account_for(f))
            .or_else(|| self.account_for(&st.identity.email));
        let email = from
            .map(str::to_string)
            .or_else(|| acct.as_ref().map(|a| a.default_from.clone()))
            .unwrap_or_else(|| st.identity.email.clone());
        let name = acct
            .as_ref()
            .and_then(|a| a.account.identity_for(&email).map(|i| i.name.clone()))
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| st.identity.name.clone());
        compose::Identity { name, email }
    }

    /// Fetch new mail from every account and lore. Returns plain-English problems.
    pub fn sync_all(&self) -> Vec<String> {
        let mut problems = vec![];
        let accounts = self.accounts.lock().unwrap().clone();
        for s in &accounts {
            let r = (|| -> CmdResult<()> {
                let imap = s
                    .account
                    .imap
                    .as_ref()
                    .ok_or("This account can only send mail.")?;
                let cred = self.credential(s)?;
                let mut client =
                    mail::imap::ImapClient::connect(&imap_config(imap, &s.account.login), &cred)
                        .map_err(err)?;
                let folders = client.list().map_err(err)?;
                let mut names = vec!["INBOX".to_string()];
                if let Some(f) = mail::imap::find_role(&folders, mail::imap::SpecialUse::Sent) {
                    names.push(f.raw_name.clone());
                }
                self.with_cache(|c| {
                    for n in &names {
                        mail::sync::sync_folder(
                            &mut client,
                            c,
                            &s.account.id,
                            n,
                            &Default::default(),
                            now(),
                        )
                        .map_err(err)?;
                    }
                    mail::sync::push_flags(&mut client, c, &s.account.id).map_err(err)?;
                    Ok(())
                })?;
                let _ = client.logout();
                Ok(())
            })();
            let mut a = self.accounts.lock().unwrap();
            if let Some(x) = a.iter_mut().find(|x| x.account.id == s.account.id) {
                match r {
                    Ok(()) => {
                        x.last_sync = Some(now());
                        x.problem = None;
                    }
                    Err(e) => {
                        problems.push(format!("{}: {e}", s.account.login));
                        x.problem = Some(e);
                    }
                }
            }
        }
        // lore.kernel.org: threads to/from/cc any of my addresses in the last 30 days.
        let me = self.me();
        if !me.addresses.is_empty() {
            let q = mail::lore::LoreQuery {
                addresses: me.addresses.clone(),
                since: Some(now() - 30 * 86400),
                whole_threads: true,
                ..Default::default()
            };
            match mail::lore::LoreInbox::new(&self.lore).search(&q) {
                Ok(msgs) => {
                    if let Err(e) =
                        self.with_cache(|c| mail::inbox::ingest_lore(c, &msgs).map_err(err))
                    {
                        problems.push(e);
                    }
                }
                Err(e) => problems.push(format!("lore.kernel.org: {}", err(e))),
            }
        }
        let _ = self.save();
        problems
    }
}

fn hex32() -> String {
    use rand::RngCore;
    let mut b = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex32(s: &str) -> Option<[u8; 32]> {
    let s = s.trim();
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

fn secret_key(account_id: &str) -> String {
    format!("mail:{account_id}")
}

pub(crate) fn credential_for(a: &connect::Account) -> CmdResult<mail::Credential> {
    let raw = secrets::get(&secret_key(&a.id)).ok_or(
        "PatchDrop couldn't find this account's password in your keychain. Link the account again.",
    )?;
    match &a.auth {
        connect::AuthMethod::OAuth2 { provider } => {
            let mut t = connect::oauth::TokenSet::from_keychain_string(&raw)
                .ok_or("The saved sign-in is damaged. Sign in again.")?;
            if t.expires_within(std::time::Duration::from_secs(120)) {
                let cfg = connect::oauth::OAuthConfig::for_provider(*provider)?;
                let rt = t
                    .refresh_token
                    .clone()
                    .ok_or("Your sign-in expired. Sign in again.")?;
                let mut n = connect::oauth::refresh(&cfg, &connect::UreqFetcher::new(), &rt)
                    .map_err(err)?;
                if n.refresh_token.is_none() {
                    n.refresh_token = Some(rt);
                }
                secrets::set(&secret_key(&a.id), &n.to_keychain_string())?;
                t = n;
            }
            Ok(mail::Credential::XOAuth2 {
                user: a.login.clone(),
                token: t.access_token.expose().to_string(),
            })
        }
        _ => Ok(mail::Credential::Password(raw)),
    }
}

/// Read/draft access for the MCP server. Nothing here can send.
pub struct MailBridge(pub Arc<MailCtx>);

impl MailReader for MailBridge {
    fn list_threads(&self, unread_only: bool) -> Result<serde_json::Value, String> {
        let inbox = self.0.inbox()?;
        let v: Vec<UiThread> = inbox
            .visible()
            .filter(|t| !unread_only || t.unread > 0)
            .take(100)
            .map(|t| ui_thread(&inbox, t))
            .collect();
        serde_json::to_value(v).map_err(err)
    }
    fn read_thread(&self, id: &str) -> Result<serde_json::Value, String> {
        let inbox = self.0.inbox()?;
        serde_json::to_value(ui_mail_thread(&inbox, id)?).map_err(err)
    }
    fn draft_reply(&self, msgid: &str, body: &str) -> Result<serde_json::Value, String> {
        let d = new_reply(&self.0, msgid, None, "mcp")?;
        let mut sd = d.clone();
        if !body.trim().is_empty() {
            sd.draft.body = format!("{}{}\n", sd.draft.body, body.trim_end());
        }
        self.0
            .drafts
            .lock()
            .unwrap()
            .insert(sd.draft.id.clone(), sd.clone());
        self.0.save()?;
        serde_json::to_value(ui_draft(&sd)).map_err(err)
    }
}

fn new_reply(m: &MailCtx, msgid: &str, from: Option<&str>, origin: &str) -> CmdResult<StoredDraft> {
    let inbox = m.inbox()?;
    let parent = inbox
        .messages
        .get(msgid)
        .ok_or("That message isn't in your inbox any more. Check mail and try again.")?;
    let me = m.me();
    let ident = m.sender(from);
    let draft = compose::reply_to(&parent.message, &ident, &me, 72);
    let account_id = m
        .account_for(&ident.email)
        .map(|a| a.account.id)
        .unwrap_or_default();
    let sd = StoredDraft {
        draft,
        account_id,
        origin: origin.into(),
    };
    m.drafts
        .lock()
        .unwrap()
        .insert(sd.draft.id.clone(), sd.clone());
    m.save()?;
    Ok(sd)
}

// ---------------------------------------------------------------- commands

type M<'a> = State<'a, Arc<MailCtx>>;

#[tauri::command]
pub fn mail_accounts(m: M<'_>) -> Vec<UiAccount> {
    m.accounts.lock().unwrap().iter().map(ui_account).collect()
}

#[tauri::command]
pub async fn mail_discover(email: String) -> CmdResult<UiDiscovery> {
    blocking(move || {
        let resolver = connect::SystemResolver::new().map_err(err)?;
        let http = connect::UreqFetcher::new();
        let d = connect::discover(
            email.trim(),
            &connect::DiscoveryOptions::new(&resolver, &http),
        );
        if let Some(e) = &d.error {
            return Err(e.clone());
        }
        Ok(ui_discovery(&d))
    })
    .await
}

#[tauri::command]
pub async fn mail_deliverability(email: String) -> CmdResult<UiDeliverability> {
    blocking(move || {
        let resolver = connect::SystemResolver::new().map_err(err)?;
        Ok(ui_deliverability(&connect::check_domain(
            email.trim(),
            &resolver,
        )))
    })
    .await
}

fn setup_credential(setup: &AccountSetup, secret: &str) -> CmdResult<connect::Credential> {
    Ok(match setup.auth.as_str() {
        "oauth2" => {
            let raw = secrets::get(&format!("oauth-pending:{}", setup.email))
                .ok_or("Sign in in your browser first.")?;
            let t = connect::oauth::TokenSet::from_keychain_string(&raw)
                .ok_or("The sign-in didn't finish. Try again.")?;
            connect::Credential::OAuth2Token(t.access_token)
        }
        _ => connect::Credential::Password(connect::Secret::new(secret.trim())),
    })
}

#[tauri::command]
pub async fn mail_probe(m: M<'_>, setup: AccountSetup, secret: String) -> CmdResult<Vec<UiProbe>> {
    let m = m.inner().clone();
    blocking(move || {
        if !secret.is_empty() {
            patchdrop_core::run::register_secret(secret.trim());
        }
        let resolver = connect::SystemResolver::new().map_err(err)?;
        let mut opts = connect::ProbeOptions::new(&resolver);
        opts.provider = Some(setup.provider.clone()).filter(|p| !p.is_empty() && p != "custom");
        let cred = setup_credential(&setup, &secret)?;
        let from = setup
            .identities
            .first()
            .map(|i| i.email.clone())
            .unwrap_or(setup.email.clone());
        let mut imap_rep = if !setup.imap.host.is_empty() {
            Some(connect::probe_imap(&setup.imap, &setup.login, &cred, &opts))
        } else {
            None
        };
        let smtp_login = imap_rep
            .as_ref()
            .and_then(|r| r.accepted_login.as_deref())
            .unwrap_or(&setup.login)
            .to_string();
        let smtp_rep = connect::probe_smtp(&setup.smtp, &smtp_login, &cred, &from, &opts);
        // If SMTP required a fallback login (e.g. iCloud bare local part) that differs
        // from what IMAP used, re-verify IMAP with that login so the single saved login
        // works for IMAP, SMTP, and b4 send.
        if let (Some(ir), Some(s_login)) = (imap_rep.as_ref(), smtp_rep.accepted_login.as_deref()) {
            if ir.ok() && smtp_rep.ok() && ir.accepted_login.as_deref() != Some(s_login) {
                imap_rep = Some(connect::probe_imap(&setup.imap, s_login, &cred, &opts));
            }
        }
        let all_ok = smtp_rep.ok() && imap_rep.as_ref().is_none_or(|r| r.ok());
        if all_ok {
            let key = (
                setup.smtp.host.trim().to_ascii_lowercase(),
                setup.login.trim().to_ascii_lowercase(),
            );
            let accepted = smtp_rep
                .accepted_login
                .as_deref()
                .or_else(|| imap_rep.as_ref().and_then(|r| r.accepted_login.as_deref()));
            let mut rl = m.resolved_logins.lock().unwrap();
            if let Some(a) = accepted.filter(|a| !a.eq_ignore_ascii_case(setup.login.trim())) {
                rl.insert(key, a.to_string());
            } else {
                rl.remove(&key);
            }
        }
        let mut out = vec![];
        if let Some(ir) = imap_rep.as_ref() {
            out.push(ui_probe("imap", ir));
        }
        out.push(ui_probe("smtp", &smtp_rep));
        Ok(out)
    })
    .await
}

#[tauri::command]
pub fn mail_trust_cert(
    mut setup: AccountSetup,
    service: String,
    sha256: String,
) -> CmdResult<AccountSetup> {
    let fp = Some(connect::cert::normalize_fingerprint(&sha256));
    match service.as_str() {
        "imap" => setup.imap.trusted_cert_sha256 = fp,
        "smtp" => setup.smtp.trusted_cert_sha256 = fp,
        _ => return Err("Unknown service.".into()),
    }
    Ok(setup)
}

#[tauri::command]
pub async fn mail_oauth_start(
    mut setup_email: String,
    provider: String,
) -> CmdResult<AccountSetup> {
    blocking(move || {
        setup_email = setup_email.trim().to_string();
        let p = oauth_provider(&provider)
            .ok_or("This provider has no browser sign-in. Use an app password instead.")?;
        connect::oauth::availability(p)?;
        let cfg = connect::oauth::OAuthConfig::for_provider(p)?;
        let req = connect::oauth::begin(&cfg, Some(&setup_email)).map_err(err)?;
        open_browser(&req.url)?;
        let t = req
            .finish(
                &cfg,
                &connect::UreqFetcher::new(),
                std::time::Duration::from_secs(300),
            )
            .map_err(err)?;
        secrets::set(
            &format!("oauth-pending:{setup_email}"),
            &t.to_keychain_string(),
        )?;
        let resolver = connect::SystemResolver::new().map_err(err)?;
        let d = connect::discover(
            &setup_email,
            &connect::DiscoveryOptions::new(&resolver, &connect::UreqFetcher::new()),
        );
        let c = d
            .candidates
            .first()
            .ok_or("No server settings found for this address.")?;
        Ok(AccountSetup {
            email: setup_email.clone(),
            name: String::new(),
            login: c.login.clone().unwrap_or(setup_email.clone()),
            imap: c
                .imap
                .clone()
                .unwrap_or_else(|| connect::Endpoint::new("", 993, connect::Security::ImplicitTls)),
            smtp: c
                .smtp
                .clone()
                .ok_or("No outgoing server found for this address.")?,
            auth: "oauth2".into(),
            provider,
            identities: vec![c.identity.clone()],
        })
    })
    .await
}

fn open_browser(url: &str) -> CmdResult<()> {
    let r = if cfg!(target_os = "macos") {
        std::process::Command::new("open").arg(url).status()
    } else if cfg!(target_os = "windows") {
        std::process::Command::new("rundll32")
            .args(["url.dll,FileProtocolHandler", url])
            .status()
    } else {
        std::process::Command::new("xdg-open").arg(url).status()
    };
    r.map(|_| ())
        .map_err(|_| format!("Couldn't open your browser. Open this address yourself: {url}"))
}

impl MailCtx {
    pub fn save_account(&self, setup: AccountSetup, secret: String) -> CmdResult<UiAccount> {
        let id = format!("acct-{}", patchdrop_core::util::random_id(8));
        let auth = auth_method(&setup)?;
        let resolved_login = {
            let key = (
                setup.smtp.host.trim().to_ascii_lowercase(),
                setup.login.trim().to_ascii_lowercase(),
            );
            self.resolved_logins
                .lock()
                .unwrap()
                .remove(&key)
                .unwrap_or_else(|| setup.login.trim().to_string())
        };
        let account = connect::Account {
            id: id.clone(),
            login: resolved_login,
            display_name: setup.name.trim().to_string(),
            imap: Some(setup.imap.clone()).filter(|e| !e.host.is_empty()),
            smtp: setup.smtp.clone(),
            auth: auth.clone(),
            identities: setup.identities.clone(),
            provider: Some(setup.provider.clone()).filter(|p| !p.is_empty()),
        };
        let problems = account.validate();
        if !problems.is_empty() {
            return Err(problems.join(" "));
        }
        let stored_secret = match &auth {
            connect::AuthMethod::OAuth2 { .. } => {
                let k = format!("oauth-pending:{}", setup.email);
                let v = secrets::get(&k).ok_or("Sign in in your browser first.")?;
                secrets::delete(&k);
                v
            }
            _ => secret.trim().to_string(),
        };
        secrets::set(&secret_key(&id), &stored_secret)?;
        let default_from = setup
            .identities
            .first()
            .map(|i| i.email.clone())
            .unwrap_or(setup.email.clone());
        let stored = Stored {
            account,
            default_from: default_from.clone(),
            last_sync: None,
            problem: None,
        };
        {
            let mut a = self.accounts.lock().unwrap();
            // Re-linking the same login replaces the old entry.
            if let Some(old) = a
                .iter()
                .find(|x| x.account.login.eq_ignore_ascii_case(&stored.account.login))
            {
                secrets::delete(&secret_key(&old.account.id));
            }
            a.retain(|x| !x.account.login.eq_ignore_ascii_case(&stored.account.login));
            a.push(stored.clone());
        }
        self.save()?;
        adopt_for_patches(self, &stored, Some(&stored_secret))?;
        Ok(ui_account(&stored))
    }
}

#[tauri::command]
pub async fn mail_save_account(
    m: M<'_>,
    setup: AccountSetup,
    secret: String,
) -> CmdResult<UiAccount> {
    let m = m.inner().clone();
    blocking(move || m.save_account(setup, secret)).await
}

/// If patches have no working way out yet, use this account's SMTP for them too,
/// as the chosen From (the login stays the SMTP user: the iCloud alias split).
fn adopt_for_patches(m: &MailCtx, s: &Stored, password: Option<&str>) -> CmdResult<()> {
    adopt_account_for_patches(m, s, password, false)
}

fn adopt_account_for_patches(
    m: &MailCtx,
    s: &Stored,
    password: Option<&str>,
    force: bool,
) -> CmdResult<()> {
    if matches!(s.account.auth, connect::AuthMethod::OAuth2 { .. }) {
        if force {
            return Err("Sending patches with b4 needs an app password (OAuth sign-in isn't supported for patch sending yet).".into());
        }
        return Ok(());
    }
    let ident = s.account.identity_for(&s.default_from).cloned();
    let mut st = m.app.settings.lock().unwrap();
    if !force {
        let ours = match &st.identity.transport {
            Transport::None => true,
            Transport::Smtp { user, .. } => user.eq_ignore_ascii_case(&s.account.login),
            Transport::WebRelay { verified, .. } => {
                !*verified || secrets::get(&format!("patatt:{}", st.identity.email)).is_none()
            }
        };
        if !ours {
            return Ok(());
        }
    }
    let pw = match password {
        Some(p) => p.to_string(),
        None => secrets::get(&secret_key(&s.account.id)).unwrap_or_default(),
    };
    let old_email = st.identity.email.clone();
    let name = ident
        .as_ref()
        .map(|i| i.name.clone())
        .filter(|n| !n.is_empty())
        .unwrap_or(st.identity.name.clone());
    st.identity = Identity {
        name,
        email: s.default_from.clone(),
        transport: Transport::Smtp {
            server: s.account.smtp.host.clone(),
            port: s.account.smtp.port,
            encryption: match s.account.smtp.security {
                connect::Security::ImplicitTls => SmtpEncryption::Ssl,
                connect::Security::StartTls => SmtpEncryption::Tls,
                connect::Security::Plain => SmtpEncryption::Plain,
            },
            user: s.account.login.clone(),
        },
    };
    drop(st);
    if old_email != s.default_from && !old_email.is_empty() {
        secrets::delete(&format!("smtp:{old_email}"));
    }
    secrets::set(&format!("smtp:{}", s.default_from), &pw)?;
    m.app.save_settings()
}

#[tauri::command]
pub fn mail_use_for_patches(m: M<'_>, id: String) -> CmdResult<()> {
    let s = m.account(&id)?;
    adopt_account_for_patches(&m, &s, None, true)
}

#[tauri::command]
pub fn mail_remove_account(m: M<'_>, id: String) -> CmdResult<()> {
    secrets::delete(&secret_key(&id));
    m.accounts.lock().unwrap().retain(|s| s.account.id != id);
    m.save()
}

#[tauri::command]
pub fn mail_set_default_from(m: M<'_>, id: String, email: String) -> CmdResult<UiAccount> {
    let s = {
        let mut a = m.accounts.lock().unwrap();
        let s = a
            .iter_mut()
            .find(|s| s.account.id == id)
            .ok_or("That account isn't linked any more.")?;
        if !s
            .account
            .identities
            .iter()
            .any(|i| i.email.eq_ignore_ascii_case(&email))
        {
            return Err(format!(
                "{email} isn't one of this account's addresses. Add it first."
            ));
        }
        s.default_from = email;
        s.clone()
    };
    m.save()?;
    adopt_for_patches(&m, &s, None)?;
    Ok(ui_account(&s))
}

#[derive(Deserialize, Default)]
pub struct Filter {
    category: Option<String>,
    #[serde(default)]
    unread_only: bool,
    include_lore: Option<bool>,
}

fn inbox_state(m: &MailCtx, f: &Filter, problems: Vec<String>) -> CmdResult<UiInbox> {
    let inbox = m.inbox()?;
    let mut threads: Vec<UiThread> = inbox
        .threads
        .iter()
        .filter(|t| {
            let cat = category_name(t.category);
            match f.category.as_deref() {
                None | Some("all") => !t.hidden,
                Some(c) => c == cat,
            }
        })
        .filter(|t| !f.unread_only || t.unread > 0)
        .map(|t| ui_thread(&inbox, t))
        .filter(|t| f.include_lore != Some(false) || t.sources.iter().any(|s| s == "imap"))
        .collect();
    threads.sort_by_key(|t| std::cmp::Reverse(t.last_date));
    let synced_at = m
        .accounts
        .lock()
        .unwrap()
        .iter()
        .filter_map(|s| s.last_sync)
        .max();
    let mut problems = problems;
    problems.extend(m.accounts.lock().unwrap().iter().filter_map(|s| {
        s.problem
            .as_ref()
            .map(|p| format!("{}: {p}", s.account.login))
    }));
    problems.sort();
    problems.dedup();
    Ok(UiInbox {
        threads,
        synced_at,
        problems,
    })
}

#[tauri::command]
pub async fn mail_inbox(m: M<'_>, filter: Option<Filter>) -> CmdResult<UiInbox> {
    let m = m.inner().clone();
    blocking(move || inbox_state(&m, &filter.unwrap_or_default(), vec![])).await
}

#[tauri::command]
pub async fn mail_sync(m: M<'_>) -> CmdResult<UiInbox> {
    let m = m.inner().clone();
    blocking(move || {
        let p = m.sync_all();
        inbox_state(&m, &Filter::default(), p)
    })
    .await
}

#[tauri::command]
pub async fn mail_thread(m: M<'_>, id: String) -> CmdResult<UiMailThread> {
    let m = m.inner().clone();
    blocking(move || ui_mail_thread(&m.inbox()?, &id)).await
}

#[tauri::command]
pub async fn mail_set_read(m: M<'_>, msgids: Vec<String>, read: bool) -> CmdResult<()> {
    let m = m.inner().clone();
    blocking(move || {
        m.with_cache(|c| {
            for id in &msgids {
                c.set_seen(id, read).map_err(err)?;
            }
            Ok(())
        })?;
        // Push the flag change to the server now; a failure retries at the next sync.
        let mm = m.clone();
        std::thread::spawn(move || {
            let accounts = mm.accounts.lock().unwrap().clone();
            for s in accounts {
                let (Some(imap), Ok(cred)) = (s.account.imap.as_ref(), mm.credential(&s)) else {
                    continue;
                };
                if let Ok(mut client) =
                    mail::imap::ImapClient::connect(&imap_config(imap, &s.account.login), &cred)
                {
                    let _ = mm.with_cache(|c| {
                        mail::sync::push_flags(&mut client, c, &s.account.id).map_err(err)
                    });
                    let _ = client.logout();
                }
            }
        });
        Ok(())
    })
    .await
}

#[tauri::command]
pub async fn mail_draft_reply(m: M<'_>, msgid: String, from: Option<String>) -> CmdResult<UiDraft> {
    let m = m.inner().clone();
    blocking(move || Ok(ui_draft(&new_reply(&m, &msgid, from.as_deref(), "ui")?))).await
}

#[tauri::command]
pub fn mail_drafts(m: M<'_>) -> Vec<UiDraft> {
    m.drafts.lock().unwrap().values().map(ui_draft).collect()
}

/// Apply the editable fields of a UI draft (body, recipients, subject) to the stored one.
fn merge_draft(m: &MailCtx, d: &UiDraft) -> CmdResult<StoredDraft> {
    let mut g = m.drafts.lock().unwrap();
    let sd = g
        .get_mut(&d.id)
        .ok_or("This draft is gone. Start the reply again.")?;
    sd.draft.body = d.body.clone();
    sd.draft.to = d.to.clone();
    sd.draft.cc = d.cc.clone();
    sd.draft.subject = d.subject.clone();
    Ok(sd.clone())
}

#[tauri::command]
pub fn mail_save_draft(m: M<'_>, draft: UiDraft) -> CmdResult<UiDraft> {
    let sd = merge_draft(&m, &draft)?;
    m.save()?;
    Ok(ui_draft(&sd))
}

#[tauri::command]
pub fn mail_discard_draft(m: M<'_>, id: String) -> CmdResult<()> {
    m.drafts.lock().unwrap().remove(&id);
    m.save()
}

#[tauri::command]
pub fn mail_check(m: M<'_>, draft: UiDraft) -> CmdResult<Vec<UiFinding>> {
    let sd = merge_draft(&m, &draft)?;
    Ok(mail::netiquette::check(&sd.draft)
        .iter()
        .map(ui_finding)
        .collect())
}

impl MailCtx {
    pub fn request_send(&self, draft: UiDraft) -> CmdResult<UiSendPreview> {
        let sd = merge_draft(self, &draft)?;
        self.save()?;
        let account = self
            .account_for(&sd.draft.from.email)
            .ok_or("Link a mail account to send replies (Mail accounts).")?;
        let out = compose::render(&sd.draft, now()).map_err(err)?;
        let mut findings = mail::netiquette::check(&sd.draft);
        findings.extend(mail::netiquette::check_raw(&out.raw));
        findings.sort_by_key(|f| std::cmp::Reverse(f.severity));
        findings.dedup_by(|a, b| a.code == b.code);
        let note = if sd.origin == "mcp" {
            "Drafted by an AI assistant."
        } else {
            ""
        };
        // The approval is only created here; it is consumed by mail_confirm_send.
        let req = self
            .gate
            .request(&sd.draft.id, SendKind::ThreadReply, "ui", note);
        let raw = String::from_utf8_lossy(&out.raw).to_string();
        self.pending.lock().unwrap().insert(
            req.id.clone(),
            Pending {
                out,
                account_id: account.account.id.clone(),
                draft_id: sd.draft.id.clone(),
            },
        );
        Ok(UiSendPreview {
            request_id: req.id,
            draft: ui_draft(&sd),
            raw,
            findings: findings.iter().map(ui_finding).collect(),
        })
    }
}

#[tauri::command]
pub async fn mail_request_send(m: M<'_>, draft: UiDraft) -> CmdResult<UiSendPreview> {
    let m = m.inner().clone();
    blocking(move || m.request_send(draft)).await
}

#[derive(Debug, Serialize)]
pub struct Delivered {
    delivered: Vec<String>,
}

/// THE send path for replies: called by the confirmation dialog after the human clicks Send.
impl MailCtx {
    pub fn confirm_send(&self, request_id: String) -> CmdResult<Delivered> {
        let p = self
            .pending
            .lock()
            .unwrap()
            .remove(&request_id)
            .ok_or("This send request expired. Open the reply again.")?;
        let findings = mail::netiquette::check_raw(&p.out.raw);
        if !mail::netiquette::sendable(&findings) {
            return Err(format!(
                "Fix this first: {}",
                findings
                    .iter()
                    .map(|f| f.message.clone())
                    .collect::<Vec<_>>()
                    .join(" ")
            ));
        }
        let approval = self.gate.confirm(&request_id)?;
        let s = self.account(&p.account_id)?;
        let cred = self.credential(&s)?;
        let smtp = smtp_config(&s.account.smtp, &s.account.login);
        let imap_cfg = s
            .account
            .imap
            .as_ref()
            .map(|i| imap_config(i, &s.account.login));
        let copy = match &imap_cfg {
            Some(i) if !mail::send::provider_saves_sent(&smtp.host) => Some(mail::send::SentCopy {
                imap: i,
                credential: &cred,
                folder: None,
            }),
            _ => None,
        };
        let receipt = mail::send::send_reply(&smtp, &cred, &p.out, approval, copy).map_err(err)?;
        // Show the sent reply in its thread right away.
        let _ = self.with_cache(|c| {
            c.upsert(mail::cache::CachedMessage {
                msgid: p.out.message_id.clone(),
                raw: p.out.raw.clone(),
                seen: true,
                locations: vec![],
                from_lore: false,
                added: now(),
            })
            .map(|_| ())
            .map_err(err)
        });
        self.drafts.lock().unwrap().remove(&p.draft_id);
        self.save()?;
        Ok(Delivered {
            delivered: receipt.accepted,
        })
    }
}

#[tauri::command]
#[allow(non_snake_case)]
pub async fn mail_confirm_send(m: M<'_>, requestId: String) -> CmdResult<Delivered> {
    let m = m.inner().clone();
    blocking(move || m.confirm_send(requestId)).await
}

#[tauri::command]
#[allow(non_snake_case)]
pub fn mail_cancel_send(m: M<'_>, requestId: String) {
    m.pending.lock().unwrap().remove(&requestId);
    m.gate.cancel(&requestId);
}

#[derive(Serialize)]
pub struct ApplyResult {
    branch: String,
    applied: usize,
    message: String,
}

#[tauri::command]
pub async fn mail_apply_to_tree(m: M<'_>, msgid: String) -> CmdResult<ApplyResult> {
    let m = m.inner().clone();
    blocking(move || {
        let repo = m.app.settings.lock().unwrap().kernel_tree.clone().ok_or("Choose your kernel source folder first (Settings).")?;
        let (b4, env) = {
            let st = m.app.hub.lock();
            (st.ws.b4.clone().ok_or("The patch tools are still being set up. Try again in a minute.")?, st.ws.env(false).map_err(err)?)
        };
        let inbox = m.inbox()?;
        let mbox = m.with_cache(|c| mail::inbox::thread_mbox(c, &inbox, &msgid).map_err(err))?;
        let o = mail::apply::apply_to_tree(
            &b4,
            &mail::apply::ApplyRequest { repo, msgid, branch: None, base: None, mbox, lore_base: Some(m.lore.clone()), env },
        )
        .map_err(err)?;
        let n = o.commits.len();
        Ok(ApplyResult {
            message: format!(
                "Applied {n} patch{} to a new branch {} (on {}). Your current branch wasn't touched.",
                if n == 1 { "" } else { "es" },
                o.branch,
                o.base
            ),
            branch: o.branch,
            applied: n,
        })
    })
    .await
}

#[derive(Serialize)]
pub struct Fallback {
    mbox_path: String,
    command: String,
}

/// No working SMTP? Save the reply as an mbox and give the git send-email command.
#[tauri::command]
#[allow(non_snake_case)]
pub fn mail_fallback_command(m: M<'_>, draftId: String) -> CmdResult<Fallback> {
    fallback_command(&m, &draftId)
}

fn fallback_command(m: &MailCtx, draft_id: &str) -> CmdResult<Fallback> {
    let sd = m
        .drafts
        .lock()
        .unwrap()
        .get(draft_id)
        .cloned()
        .ok_or("This draft is gone.")?;
    let out = compose::render(&sd.draft, now()).map_err(err)?;
    let dir = m.dir.join("outbox");
    std::fs::create_dir_all(&dir).map_err(err)?;
    let path = dir.join(format!(
        "{}.eml",
        patchdrop_core::util::slug(&sd.draft.subject)
    ));
    // LF line ends: git send-email would send the CRs as part of the text.
    let text = String::from_utf8_lossy(&out.raw).replace("\r\n", "\n");
    patchdrop_core::config::write_private(&path, text.as_bytes()).map_err(err)?;
    let q = |s: &str| format!("'{}'", s.replace('\'', "'\\''"));
    let mut cmd = format!(
        "git send-email --from={} --suppress-cc=all",
        q(&sd.draft.from.header())
    );
    for t in &sd.draft.to {
        cmd.push_str(&format!(" --to={}", q(t)));
    }
    for c in &sd.draft.cc {
        cmd.push_str(&format!(" --cc={}", q(c)));
    }
    if let Some(r) = &sd.draft.in_reply_to {
        cmd.push_str(&format!(" --in-reply-to={}", q(&format!("<{r}>"))));
    }
    cmd.push_str(&format!(" {}", q(&path.display().to_string())));
    Ok(Fallback {
        mbox_path: path.display().to_string(),
        command: cmd,
    })
}

#[cfg(test)]
mod tests;
