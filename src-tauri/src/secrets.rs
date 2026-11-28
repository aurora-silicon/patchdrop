//! Secrets live in the OS keychain (macOS Keychain, Windows Credential Manager,
//! Secret Service on Linux). Nothing secret is written to settings.json.
//!
//! For headless CI/demo machines without a keychain, `PATCHDROP_SECRETS_DIR`
//! may name a directory for 0600 files instead; the app never does this on its own.

const SERVICE: &str = "org.aurorasilicon.patchdrop";

fn file_dir() -> Option<std::path::PathBuf> {
    std::env::var_os("PATCHDROP_SECRETS_DIR").map(std::path::PathBuf::from)
}

fn file_name(key: &str) -> String {
    key.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

pub fn get(key: &str) -> Option<String> {
    let v = match file_dir() {
        Some(d) => std::fs::read_to_string(d.join(file_name(key))).ok(),
        None => keyring::Entry::new(SERVICE, key).ok()?.get_password().ok(),
    };
    if let Some(s) = &v {
        patchdrop_core::run::register_secret(s);
    }
    v
}

pub fn set(key: &str, value: &str) -> Result<(), String> {
    patchdrop_core::run::register_secret(value);
    if let Some(d) = file_dir() {
        std::fs::create_dir_all(&d).map_err(|e| e.to_string())?;
        return patchdrop_core::config::write_private(&d.join(file_name(key)), value.as_bytes())
            .map_err(|e| e.to_string());
    }
    keyring::Entry::new(SERVICE, key)
        .and_then(|e| e.set_password(value))
        .map_err(|e| format!("Couldn't save to your system keychain: {e}"))
}

pub fn delete(key: &str) {
    if let Some(d) = file_dir() {
        let _ = std::fs::remove_file(d.join(file_name(key)));
        return;
    }
    if let Ok(e) = keyring::Entry::new(SERVICE, key) {
        let _ = e.delete_credential();
    }
}
