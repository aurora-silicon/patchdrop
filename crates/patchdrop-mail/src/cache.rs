//! The local mail cache: per account+folder sync state, messages by
//! Message-ID, and the queue of read/unread changes waiting to go back to the
//! server.
//!
//! Everything is encrypted at rest with ChaCha20-Poly1305 under a 32-byte key
//! the app keeps in the OS keychain. File names are keyed hashes, so not even
//! Message-IDs or folder names are visible on disk. Directories are 0700 and
//! files 0600 on unix.

use crate::error::{MailError, Result};
use crate::net::hex;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305, NONCE_LEN};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 4] = b"PDM1";

/// Where a message lives on an IMAP server.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ImapLocation {
    /// Caller's account id.
    pub account: String,
    /// Folder name.
    pub folder: String,
    /// UIDVALIDITY the UID belongs to.
    pub uidvalidity: u32,
    /// UID.
    pub uid: u32,
}

/// One cached message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedMessage {
    /// Message-ID without angle brackets.
    pub msgid: String,
    /// The full RFC 822 message.
    #[serde(with = "b64")]
    pub raw: Vec<u8>,
    /// Read state. IMAP flags win over anything lore-derived.
    pub seen: bool,
    /// Every IMAP copy of this message (the same mail in INBOX and a list folder).
    pub locations: Vec<ImapLocation>,
    /// Also (or only) seen on lore.
    pub from_lore: bool,
    /// When it entered the cache (unix seconds).
    pub added: i64,
}

/// Per account+folder sync position.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderState {
    /// Caller's account id.
    pub account: String,
    /// Folder name.
    pub folder: String,
    /// UIDVALIDITY of the last sync.
    pub uidvalidity: u32,
    /// Highest UID fetched.
    pub last_uid: u32,
    /// UIDNEXT at the last sync.
    pub uidnext: Option<u32>,
    /// When the last sync finished.
    pub synced_at: i64,
}

/// A queued read/unread change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlagOp {
    /// The server copy to update.
    pub location: ImapLocation,
    /// Desired `\Seen` state.
    pub seen: bool,
}

mod b64 {
    use base64::Engine as _;
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&base64::engine::general_purpose::STANDARD.encode(v))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        base64::engine::general_purpose::STANDARD
            .decode(s)
            .map_err(serde::de::Error::custom)
    }
}

/// The encrypted cache. Methods take `&self` but read-modify-write files:
/// use one `Cache` per data directory from one thread at a time (the app
/// wraps it in a `Mutex`).
pub struct Cache {
    root: PathBuf,
    key: LessSafeKey,
    names: hmac::Key,
    rng: SystemRandom,
}

impl std::fmt::Debug for Cache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cache").field("root", &self.root).finish()
    }
}

fn cache_err(what: &str, e: impl std::fmt::Display) -> MailError {
    MailError::Cache(format!("The mail cache couldn't {what}: {e}"))
}

#[cfg(unix)]
fn make_private_dir(p: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(p)
        .map_err(|e| cache_err("create its folder", e))?;
    fs::set_permissions(p, fs::Permissions::from_mode(0o700))
        .map_err(|e| cache_err("protect its folder", e))
}

#[cfg(not(unix))]
fn make_private_dir(p: &Path) -> Result<()> {
    fs::create_dir_all(p).map_err(|e| cache_err("create its folder", e))
}

fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    {
        let mut o = fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut f = o.open(&tmp).map_err(|e| cache_err("write", e))?;
        std::io::Write::write_all(&mut f, data).map_err(|e| cache_err("write", e))?;
        f.sync_all().ok();
    }
    fs::rename(&tmp, path).map_err(|e| cache_err("write", e))
}

impl Cache {
    /// Open (or create) the cache under `app_data_dir` with the caller's key.
    pub fn open(app_data_dir: &Path, key: &[u8; 32]) -> Result<Cache> {
        let root = app_data_dir.join("mail-cache").join("v1");
        for d in [
            app_data_dir.join("mail-cache"),
            root.clone(),
            root.join("msg"),
            root.join("state"),
        ] {
            make_private_dir(&d)?;
        }
        // Independent subkeys for encryption and file naming.
        let master = hmac::Key::new(hmac::HMAC_SHA256, key);
        let enc = hmac::sign(&master, b"patchdrop-mail cache encryption v1");
        let nam = hmac::sign(&master, b"patchdrop-mail cache names v1");
        let key = LessSafeKey::new(
            UnboundKey::new(&CHACHA20_POLY1305, enc.as_ref())
                .map_err(|_| MailError::Cache("bad cache key".into()))?,
        );
        let c = Cache {
            root,
            key,
            names: hmac::Key::new(hmac::HMAC_SHA256, nam.as_ref()),
            rng: SystemRandom::new(),
        };
        // A fixed-name check file tells a wrong key apart from an empty cache.
        let check = c.root.join("keycheck.bin");
        match fs::read(&check) {
            Ok(d) => {
                c.open_sealed("keycheck", &d)?;
            }
            Err(_) => write_private(&check, &c.seal("keycheck", b"patchdrop")?)?,
        }
        Ok(c)
    }

    /// The directory holding the cache files.
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn path(&self, kind: &str, logical: &str) -> PathBuf {
        let h = hmac::sign(&self.names, format!("{kind}\0{logical}").as_bytes());
        self.root
            .join(kind)
            .join(format!("{}.bin", hex(&h.as_ref()[..20])))
    }

    fn seal(&self, aad: &str, plain: &[u8]) -> Result<Vec<u8>> {
        let mut nonce = [0u8; NONCE_LEN];
        self.rng
            .fill(&mut nonce)
            .map_err(|_| MailError::Cache("no randomness available".into()))?;
        let mut buf = plain.to_vec();
        self.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad.as_bytes()),
                &mut buf,
            )
            .map_err(|_| MailError::Cache("encryption failed".into()))?;
        let mut out = Vec::with_capacity(4 + NONCE_LEN + buf.len());
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&buf);
        Ok(out)
    }

    fn open_sealed(&self, aad: &str, data: &[u8]) -> Result<Vec<u8>> {
        let bad = || {
            MailError::Cache(
                "The mail cache can't be unlocked with this key (it may belong to another installation). Clear it in Settings to download your mail again.".into(),
            )
        };
        if data.len() < 4 + NONCE_LEN || &data[..4] != MAGIC {
            return Err(bad());
        }
        let nonce = Nonce::try_assume_unique_for_key(&data[4..4 + NONCE_LEN]).map_err(|_| bad())?;
        let mut buf = data[4 + NONCE_LEN..].to_vec();
        let plain = self
            .key
            .open_in_place(nonce, Aad::from(aad.as_bytes()), &mut buf)
            .map_err(|_| bad())?;
        Ok(plain.to_vec())
    }

    fn put<T: Serialize>(&self, kind: &str, logical: &str, v: &T) -> Result<()> {
        let json = serde_json::to_vec(v).map_err(|e| cache_err("encode", e))?;
        // The logical name is the AAD, so a file can't be swapped for another.
        let sealed = self.seal(&format!("{kind}\0{logical}"), &json)?;
        write_private(&self.path(kind, logical), &sealed)
    }

    fn get<T: DeserializeOwned>(&self, kind: &str, logical: &str) -> Result<Option<T>> {
        let p = self.path(kind, logical);
        let data = match fs::read(&p) {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(cache_err("read", e)),
        };
        let plain = self.open_sealed(&format!("{kind}\0{logical}"), &data)?;
        serde_json::from_slice(&plain)
            .map(Some)
            .map_err(|e| cache_err("decode", e))
    }

    /// Store (replace) a message.
    pub fn put_message(&self, m: &CachedMessage) -> Result<()> {
        self.put("msg", &m.msgid, m)
    }

    /// A message by Message-ID.
    pub fn get_message(&self, msgid: &str) -> Result<Option<CachedMessage>> {
        self.get("msg", msgid.trim_matches(['<', '>']))
    }

    /// Every cached message (oldest first).
    pub fn messages(&self) -> Result<Vec<CachedMessage>> {
        let mut out = Vec::new();
        for id in self.message_ids()? {
            if let Some(m) = self.get_message(&id)? {
                out.push(m);
            }
        }
        out.sort_by_key(|m| m.added);
        Ok(out)
    }

    /// Insert or merge a message: locations are unioned, lore-ness is sticky,
    /// and `seen` follows IMAP when the new data comes from IMAP.
    pub fn upsert(&self, mut m: CachedMessage) -> Result<CachedMessage> {
        if let Some(old) = self.get_message(&m.msgid)? {
            let from_imap = !m.locations.is_empty();
            let mut locs = old.locations.clone();
            for l in m.locations.drain(..) {
                locs.retain(|o| !(o.account == l.account && o.folder == l.folder));
                locs.push(l);
            }
            m.locations = locs;
            m.from_lore |= old.from_lore;
            m.added = old.added;
            if !from_imap {
                m.seen = old.seen;
            }
            if m.raw.is_empty() {
                m.raw = old.raw;
            }
        } else {
            self.index_add(&m.msgid)?;
        }
        self.put_message(&m)?;
        Ok(m)
    }

    fn index_add(&self, msgid: &str) -> Result<()> {
        let mut idx: Vec<String> = self.get("state", "msg-index")?.unwrap_or_default();
        if !idx.iter().any(|x| x == msgid) {
            idx.push(msgid.to_string());
            self.put("state", "msg-index", &idx)?;
        }
        Ok(())
    }

    /// Message-IDs in the cache (oldest first).
    pub fn message_ids(&self) -> Result<Vec<String>> {
        Ok(self.get("state", "msg-index")?.unwrap_or_default())
    }

    /// Sync position of a folder.
    pub fn folder_state(&self, account: &str, folder: &str) -> Result<Option<FolderState>> {
        self.get("state", &format!("folder\0{account}\0{folder}"))
    }

    /// Save a folder's sync position.
    pub fn set_folder_state(&self, s: &FolderState) -> Result<()> {
        self.put("state", &format!("folder\0{}\0{}", s.account, s.folder), s)
    }

    /// Read/unread changes not yet on the server.
    pub fn pending_flags(&self) -> Result<Vec<FlagOp>> {
        Ok(self.get("state", "pending-flags")?.unwrap_or_default())
    }

    /// Replace the pending queue.
    pub fn set_pending_flags(&self, ops: &[FlagOp]) -> Result<()> {
        self.put("state", "pending-flags", &ops)
    }

    /// Mark a message read or unread locally and queue the change for every
    /// IMAP copy. Idempotent: the latest wish per copy wins.
    pub fn set_seen(&self, msgid: &str, seen: bool) -> Result<bool> {
        let Some(mut m) = self.get_message(msgid)? else {
            return Ok(false);
        };
        m.seen = seen;
        self.put_message(&m)?;
        let mut ops = self.pending_flags()?;
        for l in &m.locations {
            ops.retain(|o| o.location != *l);
            ops.push(FlagOp {
                location: l.clone(),
                seen,
            });
        }
        self.set_pending_flags(&ops)?;
        Ok(true)
    }

    /// Delete everything (the "clear cache" button, or a lost key).
    pub fn clear(&self) -> Result<()> {
        for d in ["msg", "state"] {
            let p = self.root.join(d);
            let _ = fs::remove_dir_all(&p);
            make_private_dir(&p)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(id: &str) -> CachedMessage {
        CachedMessage {
            msgid: id.into(),
            raw: format!("Message-ID: <{id}>\r\nSubject: secret subject\r\n\r\nbody\r\n")
                .into_bytes(),
            seen: false,
            locations: vec![ImapLocation {
                account: "a".into(),
                folder: "INBOX".into(),
                uidvalidity: 7,
                uid: 3,
            }],
            from_lore: false,
            added: 1,
        }
    }

    #[test]
    fn encrypted_private_roundtrip() {
        let t = tempfile::tempdir().unwrap();
        let c = Cache::open(t.path(), &[7u8; 32]).unwrap();
        c.upsert(msg("m1@example.org")).unwrap();
        assert_eq!(c.messages().unwrap().len(), 1);
        assert_eq!(
            c.get_message("<m1@example.org>").unwrap().unwrap().raw,
            msg("m1@example.org").raw
        );
        // Nothing readable on disk: no subject, no Message-ID, not even in names.
        for e in walk(t.path()) {
            let name = e.to_string_lossy().to_string();
            assert!(!name.contains("m1@"), "{name}");
            if e.is_file() {
                let d = fs::read(&e).unwrap();
                let s = String::from_utf8_lossy(&d);
                assert!(!s.contains("secret subject") && !s.contains("m1@example"));
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    assert_eq!(
                        fs::metadata(&e).unwrap().permissions().mode() & 0o777,
                        0o600
                    );
                }
            } else {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if e.starts_with(c.root().parent().unwrap()) {
                        assert_eq!(
                            fs::metadata(&e).unwrap().permissions().mode() & 0o777,
                            0o700,
                            "{name}"
                        );
                    }
                }
            }
        }
        // Wrong key: a plain-English refusal, not garbage or an empty inbox.
        let e = Cache::open(t.path(), &[8u8; 32]).unwrap_err();
        assert!(e.to_string().contains("can't be unlocked"), "{e}");
        // Tampering is detected.
        let p = c.path("msg", "m1@example.org");
        let mut d = fs::read(&p).unwrap();
        let n = d.len() - 1;
        d[n] ^= 1;
        fs::write(&p, d).unwrap();
        assert!(c.get_message("m1@example.org").is_err());
    }

    fn walk(p: &Path) -> Vec<PathBuf> {
        let mut out = vec![p.to_path_buf()];
        if p.is_dir() {
            for e in fs::read_dir(p).unwrap() {
                out.extend(walk(&e.unwrap().path()));
            }
        }
        out
    }

    #[test]
    fn merge_and_flag_queue() {
        let t = tempfile::tempdir().unwrap();
        let c = Cache::open(t.path(), &[1u8; 32]).unwrap();
        let mut lore = msg("m2@x");
        lore.locations.clear();
        lore.from_lore = true;
        lore.seen = true;
        c.upsert(lore).unwrap();
        // IMAP copy arrives unread: IMAP wins.
        let m = c.upsert(msg("m2@x")).unwrap();
        assert!(m.from_lore && !m.seen && m.locations.len() == 1);
        assert!(c.set_seen("m2@x", true).unwrap());
        assert!(c.set_seen("m2@x", true).unwrap());
        let ops = c.pending_flags().unwrap();
        assert_eq!(ops.len(), 1, "idempotent: one op per copy");
        assert!(ops[0].seen);
        c.set_seen("m2@x", false).unwrap();
        assert_eq!(c.pending_flags().unwrap().len(), 1);
        assert!(!c.pending_flags().unwrap()[0].seen);
        assert!(!c.set_seen("nope@x", true).unwrap());
    }
}
