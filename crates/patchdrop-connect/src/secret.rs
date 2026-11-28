//! A string that never prints itself.

use std::fmt;

/// A password, app password or OAuth token.
///
/// `Debug` and `Display` print `********`; there is deliberately no
/// `Serialize`. Read the value with [`Secret::expose`] only at the moment it
/// goes on the wire.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    /// Wrap a secret value.
    pub fn new(s: impl Into<String>) -> Self {
        Self(s.into())
    }
    /// The raw value. Only call this to put it on the wire or in the keychain.
    pub fn expose(&self) -> &str {
        &self.0
    }
    /// True if the secret is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<&str> for Secret {
    fn from(s: &str) -> Self {
        Self::new(s)
    }
}

impl From<String> for Secret {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(********)")
    }
}

impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("********")
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        // Best effort: overwrite the bytes before the allocation is freed.
        // SAFETY: we write only NUL bytes, which keeps the buffer valid UTF-8.
        unsafe {
            for b in self.0.as_bytes_mut() {
                std::ptr::write_volatile(b, 0);
            }
        }
    }
}

/// Replaces every occurrence of a set of secrets (and their common encodings)
/// in text that is about to be shown or logged.
#[derive(Default, Clone)]
pub(crate) struct Redactor {
    needles: Vec<String>,
}

impl Redactor {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Register a secret (also its base64 form, and SASL blobs built from it
    /// are registered separately by the caller).
    pub(crate) fn add(&mut self, s: &str) {
        use base64::Engine;
        if s.len() >= 3 && !self.needles.iter().any(|n| n == s) {
            self.needles.push(s.to_string());
            self.needles
                .push(base64::engine::general_purpose::STANDARD.encode(s));
        }
        self.needles.sort_by_key(|n| std::cmp::Reverse(n.len()));
    }

    pub(crate) fn redact(&self, text: &str) -> String {
        let mut out = text.to_string();
        for n in &self.needles {
            if out.contains(n.as_str()) {
                out = out.replace(n.as_str(), "********");
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_never_prints() {
        let s = Secret::new("hunter2-app-pass");
        assert_eq!(format!("{s:?}"), "Secret(********)");
        assert_eq!(format!("{s}"), "********");
        assert_eq!(s.expose(), "hunter2-app-pass");
    }

    #[test]
    fn redactor_hides_plain_and_base64() {
        use base64::Engine;
        let mut r = Redactor::new();
        r.add("hunter2-app-pass");
        let b64 = base64::engine::general_purpose::STANDARD.encode("hunter2-app-pass");
        let t = r.redact(&format!("x hunter2-app-pass y {b64} z"));
        assert_eq!(t, "x ******** y ******** z");
    }
}
