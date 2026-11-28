//! Incremental folder sync into the cache, and pushing queued read/unread
//! changes back with UID STORE.

use crate::cache::{Cache, CachedMessage, FlagOp, FolderState, ImapLocation};
use crate::error::Result;
use crate::imap::{imap_date, uid_set, ImapClient};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Sync limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncOptions {
    /// On the first sync (or after UIDVALIDITY changes), only fetch mail from
    /// the last this-many days.
    pub first_sync_days: u32,
    /// Never fetch more than this many messages in one sync.
    pub max_messages: usize,
    /// UIDs per FETCH command.
    pub chunk: usize,
    /// Skip bodies larger than this (bytes).
    pub max_size: u32,
}

impl Default for SyncOptions {
    fn default() -> Self {
        SyncOptions {
            first_sync_days: 30,
            max_messages: 5000,
            chunk: 100,
            max_size: 32 << 20,
        }
    }
}

/// What one folder sync did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncReport {
    /// Folder synced.
    pub folder: String,
    /// New messages stored.
    pub fetched: usize,
    /// Known messages whose read state changed on the server.
    pub flags_updated: usize,
    /// Messages skipped (too big, unparsable).
    pub skipped: usize,
    /// True when UIDVALIDITY changed and the folder was re-read from scratch.
    pub reset: bool,
}

fn has_seen(flags: &[String]) -> bool {
    flags.iter().any(|f| f.eq_ignore_ascii_case("\\Seen"))
}

/// Make sure a message has a Message-ID (a few broken mailers omit it) so it
/// can be stored and threaded.
fn ensure_msgid(raw: Vec<u8>, loc: &ImapLocation) -> (Vec<u8>, String) {
    if let Some(m) = patchdrop_core::thread::parse_message(&raw) {
        if !m.msgid.is_empty() {
            return (raw, m.msgid);
        }
    }
    let id = format!(
        "{}.{}.{}@imap.patchdrop.invalid",
        loc.uidvalidity,
        loc.uid,
        crate::net::hex(
            ring::digest::digest(
                &ring::digest::SHA256,
                format!("{}\0{}", loc.account, loc.folder).as_bytes()
            )
            .as_ref()
        )
        .get(..12)
        .unwrap_or("")
    );
    let mut out = format!("Message-ID: <{id}>\r\n").into_bytes();
    out.extend_from_slice(&raw);
    (out, id)
}

/// Sync one folder into the cache: new mail since the last seen UID (or the
/// last `first_sync_days` days on a first sync), plus read-state changes for
/// mail already cached. Local read/unread changes still queued win over the
/// server until [`push_flags`] sends them.
pub fn sync_folder(
    client: &mut ImapClient,
    cache: &Cache,
    account: &str,
    folder: &str,
    opts: &SyncOptions,
    now: i64,
) -> Result<SyncReport> {
    let sel = client.examine(folder)?;
    let prev = cache.folder_state(account, folder)?;
    let mut report = SyncReport {
        folder: folder.into(),
        ..Default::default()
    };
    let fresh = match &prev {
        Some(p) if p.uidvalidity == sel.uidvalidity => false,
        Some(_) => {
            report.reset = true;
            true
        }
        None => true,
    };
    let last_uid = if fresh {
        0
    } else {
        prev.as_ref().map_or(0, |p| p.last_uid)
    };
    let pending: HashMap<ImapLocation, bool> = cache
        .pending_flags()?
        .into_iter()
        .map(|o| (o.location, o.seen))
        .collect();

    // 1. Which UIDs are new?
    let mut uids: Vec<u32> = if sel.exists == 0 {
        Vec::new()
    } else if fresh {
        let since = now - opts.first_sync_days as i64 * 86400;
        client.uid_search(&format!("SINCE {}", imap_date(since)))?
    } else if sel.uidnext.is_some_and(|n| n <= last_uid + 1) {
        Vec::new()
    } else {
        // `n:*` always matches the highest UID, so filter.
        client.uid_search(&format!("UID {}:*", last_uid + 1))?
    };
    uids.retain(|&u| u > last_uid);
    if uids.len() > opts.max_messages {
        uids = uids.split_off(uids.len() - opts.max_messages);
    }

    // 2. Read-state refresh for what we already have from this folder.
    let mut max_uid = last_uid;
    if !fresh && last_uid > 0 {
        let known: HashMap<u32, String> = cache
            .messages()?
            .into_iter()
            .flat_map(|m| {
                m.locations
                    .iter()
                    .filter(|l| {
                        l.account == account
                            && l.folder == folder
                            && l.uidvalidity == sel.uidvalidity
                    })
                    .map(|l| (l.uid, m.msgid.clone()))
                    .collect::<Vec<_>>()
            })
            .collect();
        if let Some(&min) = known.keys().min() {
            for f in client.uid_fetch(&format!("{min}:{last_uid}"), "UID FLAGS")? {
                let (Some(uid), Some(flags)) = (f.uid, f.flags) else {
                    continue;
                };
                let Some(id) = known.get(&uid) else { continue };
                let loc = ImapLocation {
                    account: account.into(),
                    folder: folder.into(),
                    uidvalidity: sel.uidvalidity,
                    uid,
                };
                if pending.contains_key(&loc) {
                    continue;
                }
                if let Some(mut m) = cache.get_message(id)? {
                    let s = has_seen(&flags);
                    if m.seen != s {
                        m.seen = s;
                        cache.put_message(&m)?;
                        report.flags_updated += 1;
                    }
                }
            }
        }
    }

    // 3. Fetch new mail in chunks.
    for chunk in uids.chunks(opts.chunk.max(1)) {
        let sizes = client.uid_fetch(&uid_set(chunk), "UID RFC822.SIZE")?;
        let wanted: Vec<u32> = sizes
            .iter()
            .filter_map(|f| {
                let ok = f.size.is_none_or(|s| s <= opts.max_size);
                if !ok {
                    report.skipped += 1;
                }
                f.uid.filter(|_| ok)
            })
            .collect();
        if wanted.is_empty() {
            max_uid = max_uid.max(chunk.iter().copied().max().unwrap_or(0));
            continue;
        }
        for f in client.uid_fetch(&uid_set(&wanted), "UID FLAGS RFC822.SIZE BODY.PEEK[]")? {
            let Some(uid) = f.uid else { continue };
            max_uid = max_uid.max(uid);
            let Some(raw) = f.body else {
                report.skipped += 1;
                continue;
            };
            let loc = ImapLocation {
                account: account.into(),
                folder: folder.into(),
                uidvalidity: sel.uidvalidity,
                uid,
            };
            let seen = pending
                .get(&loc)
                .copied()
                .unwrap_or_else(|| has_seen(f.flags.as_deref().unwrap_or(&[])));
            let (raw, msgid) = ensure_msgid(raw, &loc);
            cache.upsert(CachedMessage {
                msgid,
                raw,
                seen,
                locations: vec![loc],
                from_lore: false,
                added: now,
            })?;
            report.fetched += 1;
        }
        max_uid = max_uid.max(chunk.iter().copied().max().unwrap_or(0));
    }

    // Everything below UIDNEXT has now been considered (older mail outside
    // the first-sync window stays out for good).
    if let Some(next) = sel.uidnext {
        max_uid = max_uid.max(next.saturating_sub(1));
    }
    cache.set_folder_state(&FolderState {
        account: account.into(),
        folder: folder.into(),
        uidvalidity: sel.uidvalidity,
        last_uid: max_uid,
        uidnext: sel.uidnext,
        synced_at: now,
    })?;
    Ok(report)
}

/// Send queued read/unread changes for `account` with UID STORE. Changes for
/// a folder whose UIDVALIDITY moved on are dropped (the UIDs are void).
/// Idempotent: re-running after a partial failure is safe. Returns how many
/// changes were applied.
pub fn push_flags(client: &mut ImapClient, cache: &Cache, account: &str) -> Result<usize> {
    let ops = cache.pending_flags()?;
    let (mine, others): (Vec<FlagOp>, Vec<FlagOp>) =
        ops.into_iter().partition(|o| o.location.account == account);
    let mut by_folder: HashMap<String, Vec<FlagOp>> = HashMap::new();
    for o in mine {
        by_folder
            .entry(o.location.folder.clone())
            .or_default()
            .push(o);
    }
    let mut remaining = others;
    let mut done = 0;
    let mut folders: Vec<_> = by_folder.into_iter().collect();
    folders.sort_by(|a, b| a.0.cmp(&b.0));
    for i in 0..folders.len() {
        let (folder, ops) = &folders[i];
        let res = client.select(folder).and_then(|sel| {
            let valid: Vec<&FlagOp> = ops
                .iter()
                .filter(|o| o.location.uidvalidity == sel.uidvalidity)
                .collect();
            let set: Vec<u32> = valid
                .iter()
                .filter(|o| o.seen)
                .map(|o| o.location.uid)
                .collect();
            let clear: Vec<u32> = valid
                .iter()
                .filter(|o| !o.seen)
                .map(|o| o.location.uid)
                .collect();
            client.uid_store_seen(&set, true)?;
            client.uid_store_seen(&clear, false)?;
            Ok(valid.len())
        });
        match res {
            Ok(n) => done += n,
            Err(e) => {
                // Keep this folder's and every later folder's changes queued.
                remaining.extend(folders[i..].iter().flat_map(|(_, o)| o.iter().cloned()));
                cache.set_pending_flags(&remaining)?;
                return Err(e);
            }
        }
    }
    cache.set_pending_flags(&remaining)?;
    Ok(done)
}
