//! User identity, mail transport and the app-managed git configuration.
//!
//! PatchDrop never edits the user's `~/.gitconfig`. All settings b4 and git need
//! are written to a private config file that is passed via `GIT_CONFIG_GLOBAL`;
//! secrets (SMTP password, signing key) are only materialised for the length of
//! one command, in a 0600 file that is removed afterwards.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const DEFAULT_WEB_ENDPOINT: &str = "https://lkml.kernel.org/_b4_submit";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Transport {
    /// Not set up yet.
    None,
    /// kernel.org web relay: no SMTP needed. `verified` once the emailed code was accepted.
    WebRelay { endpoint: String, verified: bool },
    /// The user's own mail server with an app password (kept in the OS keychain).
    Smtp {
        server: String,
        port: u16,
        encryption: SmtpEncryption,
        user: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SmtpEncryption {
    /// STARTTLS (port 587).
    Tls,
    /// Implicit TLS (port 465).
    Ssl,
    /// No encryption. Only accepted for servers on this computer (e.g. Proton Mail Bridge, tests).
    Plain,
}

pub fn is_loopback(server: &str) -> bool {
    matches!(server, "127.0.0.1" | "localhost" | "::1" | "[::1]")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    pub name: String,
    pub email: String,
    pub transport: Transport,
}

impl Identity {
    pub fn address(&self) -> String {
        format!("{} <{}>", self.name, self.email)
    }
    pub fn ready(&self) -> bool {
        match &self.transport {
            Transport::None => false,
            Transport::WebRelay { verified, .. } => *verified,
            Transport::Smtp { .. } => true,
        }
    }
}

/// Whether to sign patches with patatt (a cryptographic signature, separate from
/// the DCO sign-off). The kernel.org web relay requires it, because that is how
/// the relay knows the mail is from you; with your own mail account it is an
/// explicit opt-in setting and off by default.
pub fn patatt_wanted(transport: &Transport, opted_in: bool) -> bool {
    match transport {
        Transport::WebRelay { .. } => true,
        Transport::Smtp { .. } => opted_in,
        Transport::None => false,
    }
}

/// Well-known providers so users only type an email + app password.
pub fn smtp_preset(email: &str) -> Option<(String, u16, SmtpEncryption)> {
    let domain = email.rsplit('@').next()?.to_ascii_lowercase();
    let p = |s: &str, port, enc| Some((s.to_string(), port, enc));
    match domain.as_str() {
        "gmail.com" | "googlemail.com" => p("smtp.gmail.com", 587, SmtpEncryption::Tls),
        "outlook.com" | "hotmail.com" | "live.com" => {
            p("smtp-mail.outlook.com", 587, SmtpEncryption::Tls)
        }
        "fastmail.com" | "fastmail.fm" => p("smtp.fastmail.com", 465, SmtpEncryption::Ssl),
        "icloud.com" | "me.com" => p("smtp.mail.me.com", 587, SmtpEncryption::Tls),
        "yahoo.com" => p("smtp.mail.yahoo.com", 465, SmtpEncryption::Ssl),
        "proton.me" | "protonmail.com" => p("127.0.0.1", 1025, SmtpEncryption::Tls),
        "posteo.de" | "posteo.net" => p("posteo.de", 465, SmtpEncryption::Ssl),
        _ => None,
    }
}

/// Quote a value for a git config file.
pub fn git_quote(v: &str) -> String {
    let mut s = String::from("\"");
    for c in v.chars() {
        match c {
            '"' => s.push_str("\\\""),
            '\\' => s.push_str("\\\\"),
            '\n' => s.push_str("\\n"),
            '\t' => s.push_str("\\t"),
            c => s.push(c),
        }
    }
    s.push('"');
    s
}

pub struct GitConfigInputs<'a> {
    pub identity: &'a Identity,
    pub smtp_password: Option<&'a str>,
    pub signing_key_path: Option<&'a Path>,
    /// Thread v2+ as replies to v1 (b4.send-same-thread).
    pub same_thread: bool,
}

/// Render the private gitconfig b4 runs with.
pub fn render_gitconfig(i: &GitConfigInputs) -> String {
    let id = i.identity;
    let mut s = format!(
        "# Managed by PatchDrop. Do not edit; changes are overwritten.\n[user]\n\tname = {}\n\temail = {}\n",
        git_quote(&id.name),
        git_quote(&id.email)
    );
    s.push_str("[b4]\n\tprep-cover-strategy = branch-description\n\tprep-pre-flight-checks = disable-all\n");
    if i.same_thread {
        s.push_str("\tsend-same-thread = yes\n");
    }
    if let Transport::WebRelay { endpoint, .. } = &id.transport {
        s.push_str(&format!("\tsend-endpoint-web = {}\n", git_quote(endpoint)));
    }
    if let Some(p) = i.signing_key_path {
        s.push_str(&format!(
            "[patatt]\n\tsigningkey = {}\n\tselector = patchdrop\n",
            git_quote(&format!("ed25519:{}", p.display()))
        ));
    }
    if let Transport::Smtp {
        server,
        port,
        encryption,
        user,
    } = &id.transport
    {
        s.push_str(&format!(
            "[sendemail]\n\tsmtpServer = {}\n\tsmtpServerPort = {port}\n\tsmtpEncryption = {}\n\tsmtpUser = {}\n\tfrom = {}\n",
            git_quote(server),
            match encryption {
                SmtpEncryption::Tls => "tls",
                SmtpEncryption::Ssl => "ssl",
                SmtpEncryption::Plain => "",
            },
            git_quote(user),
            git_quote(&id.address()),
        ));
        if let Some(pw) = i.smtp_password {
            crate::run::register_secret(pw);
            s.push_str(&format!("\tsmtpPass = {}\n", git_quote(pw)));
        }
    }
    s
}

/// A config file that exists only while it is alive. Created 0600, deleted on drop.
pub struct EphemeralFile {
    pub path: PathBuf,
}

impl EphemeralFile {
    pub fn create(dir: &Path, name: &str, contents: &str) -> std::io::Result<Self> {
        std::fs::create_dir_all(dir)?;
        let path = dir.join(format!("{name}-{}", crate::util::random_id(8)));
        write_private(&path, contents.as_bytes())?;
        Ok(Self { path })
    }
}

impl Drop for EphemeralFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

pub fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(data)
}

/// Environment that makes git/b4 read only PatchDrop's config, not the user's.
pub fn git_env(global_config: &Path, cache_dir: &Path) -> BTreeMap<String, String> {
    let mut e = BTreeMap::new();
    e.insert(
        "GIT_CONFIG_GLOBAL".into(),
        global_config.display().to_string(),
    );
    e.insert("GIT_CONFIG_NOSYSTEM".into(), "1".into());
    e.insert("XDG_CACHE_HOME".into(), cache_dir.display().to_string());
    e
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gitconfig_quotes_and_never_leaks_password_without_request() {
        let id = Identity {
            name: "Jane \"JD\" Doe".into(),
            email: "jane@fastmail.com".into(),
            transport: Transport::Smtp {
                server: "smtp.fastmail.com".into(),
                port: 465,
                encryption: SmtpEncryption::Ssl,
                user: "jane@fastmail.com".into(),
            },
        };
        let base = render_gitconfig(&GitConfigInputs {
            identity: &id,
            smtp_password: None,
            signing_key_path: None,
            same_thread: false,
        });
        assert!(base.contains("name = \"Jane \\\"JD\\\" Doe\""));
        assert!(!base.contains("smtpPass"));
        let send = render_gitconfig(&GitConfigInputs {
            identity: &id,
            smtp_password: Some("app-pass-1234"),
            signing_key_path: None,
            same_thread: true,
        });
        assert!(send.contains("smtpPass = \"app-pass-1234\""));
        assert!(send.contains("send-same-thread = yes"));
        assert_eq!(crate::run::redact("x app-pass-1234 y"), "x ******** y");
    }

    #[test]
    fn patatt_is_opt_in_except_for_the_relay() {
        let smtp = Transport::Smtp {
            server: "smtp.example.org".into(),
            port: 587,
            encryption: SmtpEncryption::Tls,
            user: "a@example.org".into(),
        };
        assert!(!patatt_wanted(&smtp, false), "off by default");
        assert!(patatt_wanted(&smtp, true));
        let relay = Transport::WebRelay {
            endpoint: DEFAULT_WEB_ENDPOINT.into(),
            verified: true,
        };
        assert!(patatt_wanted(&relay, false));
        assert!(!patatt_wanted(&Transport::None, true));
    }

    #[test]
    fn presets() {
        assert_eq!(smtp_preset("a@gmail.com").unwrap().0, "smtp.gmail.com");
        assert!(smtp_preset("a@example.org").is_none());
    }

    #[test]
    fn ephemeral_file_is_private_and_removed() {
        let d = tempfile::tempdir().unwrap();
        let p;
        {
            let f = EphemeralFile::create(d.path(), "cfg", "secret").unwrap();
            p = f.path.clone();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(
                    std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
                    0o600
                );
            }
        }
        assert!(!p.exists());
    }
}
