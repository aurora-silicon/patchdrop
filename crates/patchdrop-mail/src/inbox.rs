//! The kernel-traffic inbox: classify each message for the user, thread
//! everything by Message-ID / In-Reply-To / References (JWZ style), and merge
//! IMAP with lore by Message-ID.

use crate::cache::{Cache, CachedMessage};
use crate::error::Result;
use crate::lore::LoreMessage;
use mailparse::MailHeaderMap;
use patchdrop_core::thread::{bot_name, parse_message, Message};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

/// Who "I" am: every address and alias that counts as mine, and the
/// Message-IDs of my submissions (patches and cover letters).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Me {
    /// Primary address, aliases, custom-domain addresses. Mail to any of them
    /// is mine; `user+tag@domain` matches `user@domain`.
    pub addresses: Vec<String>,
    /// Message-IDs of everything I submitted.
    pub submissions: HashSet<String>,
}

/// The bare address of `Name <addr>` (lowercased).
pub fn email_of(s: &str) -> String {
    let s = s.trim();
    let inner = match (s.rfind('<'), s.rfind('>')) {
        (Some(a), Some(b)) if b > a => &s[a + 1..b],
        _ => s,
    };
    inner.trim().trim_matches('"').to_ascii_lowercase()
}

fn strip_plus(addr: &str) -> String {
    match addr.split_once('@') {
        Some((local, dom)) => {
            let local = local.split('+').next().unwrap_or(local);
            format!("{local}@{dom}")
        }
        None => addr.to_string(),
    }
}

impl Me {
    /// True if `addr` (any format) is one of mine.
    pub fn is_me(&self, addr: &str) -> bool {
        let a = strip_plus(&email_of(addr));
        !a.is_empty() && self.addresses.iter().any(|m| strip_plus(&email_of(m)) == a)
    }

    fn submitted(&self, id: &str) -> bool {
        self.submissions.contains(id.trim_matches(['<', '>']))
    }
}

/// Heuristic: is this a mailing list address?
pub fn is_list_address(addr: &str) -> bool {
    let a = email_of(addr);
    let Some((local, dom)) = a.split_once('@') else {
        return false;
    };
    dom == "vger.kernel.org"
        || dom.starts_with("lists.")
        || dom.contains(".lists.")
        || dom == "googlegroups.com"
        || local.ends_with("-devel")
        || local.ends_with("-patches")
        || local.ends_with("-discuss")
        || local == "patches"
}

/// Why a message is in front of the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    /// Not kernel traffic for me (hidden by default). Also my own messages.
    Other,
    /// From a bot: kernel test robot / lkp / 0day, kernelci, syzbot, patchwork.
    Bot,
    /// I'm Cc'd on a mailing-list thread.
    CcThread,
    /// A new patch or RFC sent To/Cc me (I'm a maintainer or reviewer).
    ReviewRequest,
    /// Someone answered one of my submissions.
    ReplyToMySubmission,
}

impl Category {
    /// Hidden unless the user asks for everything.
    pub fn hidden_by_default(self) -> bool {
        self == Category::Other
    }
}

/// Bot detection: the core's list plus kernelci and 0day.
pub fn bot_of(m: &Message) -> Option<String> {
    let e = m.from_email.to_ascii_lowercase();
    if e.contains("kernelci") || e.contains("bot@kernelci") {
        return Some("KernelCI".into());
    }
    if e.contains("0day") || e.contains("oliver.sang@intel.com") {
        return Some("0day".into());
    }
    bot_name(&m.from_email, &m.from_name)
}

fn is_patch_subject(subject: &str) -> bool {
    let s = subject.trim_start();
    if s.to_ascii_lowercase().starts_with("re:") {
        return false;
    }
    let Some(rest) = s.strip_prefix('[') else {
        return false;
    };
    let tag = rest.split(']').next().unwrap_or("").to_ascii_uppercase();
    tag.contains("PATCH") || tag.contains("RFC")
}

/// Classify one message for the user. `list_id` is the List-Id header, if any.
pub fn classify(m: &Message, list_id: Option<&str>, me: &Me) -> Category {
    if me.is_me(&m.from_email) {
        return Category::Other;
    }
    if bot_of(m).is_some() {
        return Category::Bot;
    }
    let replies_to_mine = m.in_reply_to.iter().any(|i| me.submitted(i))
        || m.references.iter().any(|r| me.submitted(r));
    if replies_to_mine {
        return Category::ReplyToMySubmission;
    }
    let to_me = m.to.iter().chain(m.cc.iter()).any(|a| me.is_me(a));
    if to_me && is_patch_subject(&m.subject) {
        return Category::ReviewRequest;
    }
    let listed = list_id.is_some() || m.to.iter().chain(m.cc.iter()).any(|a| is_list_address(a));
    if to_me && listed {
        return Category::CcThread;
    }
    Category::Other
}

/// Where a message came from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sources {
    /// At least one IMAP copy.
    pub imap: bool,
    /// Seen on lore.
    pub lore: bool,
}

/// One message as the inbox shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxMessage {
    /// Parsed message.
    pub message: Message,
    /// `List-Id`, if any.
    pub list_id: Option<String>,
    /// Read state.
    pub seen: bool,
    /// IMAP and/or lore.
    pub sources: Sources,
    /// Classification.
    pub category: Category,
    /// Bot name, if from a bot.
    pub bot: Option<String>,
    /// Sent by me (any of my addresses).
    pub from_me: bool,
}

/// One message's place in a thread.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadNode {
    /// Message-ID.
    pub msgid: String,
    /// Parent Message-ID (may be a message we don't have).
    pub parent: Option<String>,
    /// Nesting depth from the root.
    pub depth: u32,
}

/// One conversation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Thread {
    /// Root Message-ID. May be a message we don't have (`root_missing`).
    pub root: String,
    /// True when the root itself isn't in the cache (lore can fetch it).
    pub root_missing: bool,
    /// Subject of the earliest message we have.
    pub subject: String,
    /// Messages in display order (depth-first, oldest first among siblings).
    pub nodes: Vec<ThreadNode>,
    /// Unread messages not sent by me.
    pub unread: usize,
    /// Newest message time.
    pub latest: i64,
    /// The most important category among the thread's messages.
    pub category: Category,
    /// Hidden by default (only `Other` mail).
    pub hidden: bool,
}

#[derive(Default)]
struct Container {
    has_msg: bool,
    parent: Option<String>,
    children: Vec<String>,
}

/// JWZ threading over (msgid, in-reply-to, references, timestamp). Missing
/// parents become empty containers; loops are refused. Returns, per root,
/// the nodes in depth-first order.
pub fn thread_ids(
    msgs: &[(String, Option<String>, Vec<String>, i64)],
) -> Vec<(String, bool, Vec<ThreadNode>)> {
    let mut c: HashMap<String, Container> = HashMap::new();
    let ts: HashMap<&str, i64> = msgs.iter().map(|m| (m.0.as_str(), m.3)).collect();
    fn ancestor(c: &HashMap<String, Container>, start: &str, target: &str) -> bool {
        let mut cur = Some(start.to_string());
        let mut steps = 0;
        while let Some(x) = cur {
            if x == target {
                return true;
            }
            steps += 1;
            if steps > 10_000 {
                return true;
            }
            cur = c.get(&x).and_then(|k| k.parent.clone());
        }
        false
    }
    fn link(c: &mut HashMap<String, Container>, parent: &str, child: &str) {
        if parent == child || ancestor(c, parent, child) {
            return;
        }
        if let Some(old) = c.get(child).and_then(|k| k.parent.clone()) {
            if let Some(o) = c.get_mut(&old) {
                o.children.retain(|x| x != child);
            }
        }
        c.entry(child.to_string()).or_default().parent = Some(parent.to_string());
        let p = c.entry(parent.to_string()).or_default();
        if !p.children.iter().any(|x| x == child) {
            p.children.push(child.to_string());
        }
    }
    for (id, irt, refs, _) in msgs {
        c.entry(id.clone()).or_default().has_msg = true;
        let mut chain: Vec<String> = refs.clone();
        if let Some(i) = irt {
            if chain.last() != Some(i) {
                chain.retain(|r| r != i);
                chain.push(i.clone());
            }
        }
        chain.retain(|r| r != id);
        for w in chain.windows(2) {
            c.entry(w[0].clone()).or_default();
            // Only fill in unknown links from References; don't override.
            if c.get(&w[1]).and_then(|k| k.parent.as_ref()).is_none() {
                link(&mut c, &w[0], &w[1]);
            }
        }
        if let Some(p) = chain.last() {
            c.entry(p.clone()).or_default();
            // The message's own parent claim is authoritative.
            link(&mut c, p, id);
        }
    }
    // Prune: an empty container hands its children to its parent; an empty
    // root with a single child is replaced by that child.
    let ids: Vec<String> = c.keys().cloned().collect();
    for id in &ids {
        let (empty, parent) = match c.get(id) {
            Some(k) => (!k.has_msg, k.parent.clone()),
            None => continue,
        };
        if !empty {
            continue;
        }
        let kids = c.get(id).map(|k| k.children.clone()).unwrap_or_default();
        match parent {
            Some(p) => {
                for k in &kids {
                    c.get_mut(k).unwrap().parent = Some(p.clone());
                    c.get_mut(&p).unwrap().children.push(k.clone());
                }
                c.get_mut(&p).unwrap().children.retain(|x| x != id);
                c.remove(id);
            }
            None if kids.len() <= 1 => {
                for k in &kids {
                    c.get_mut(k).unwrap().parent = None;
                }
                c.remove(id);
            }
            None => {}
        }
    }
    let t = |id: &str| ts.get(id).copied().unwrap_or(i64::MAX);
    let mut roots: Vec<String> = c
        .iter()
        .filter(|(_, k)| k.parent.is_none())
        .map(|(id, _)| id.clone())
        .collect();
    roots.sort_by_key(|r| (t(r), r.clone()));
    let mut out = Vec::new();
    for r in roots {
        let mut nodes = Vec::new();
        let mut stack = vec![(r.clone(), None::<String>, 0u32)];
        while let Some((id, parent, depth)) = stack.pop() {
            let k = &c[&id];
            if k.has_msg {
                nodes.push(ThreadNode {
                    msgid: id.clone(),
                    parent: parent.clone(),
                    depth,
                });
            }
            let mut kids = k.children.clone();
            kids.sort_by_key(|x| std::cmp::Reverse((t(x), x.clone())));
            for kid in kids {
                stack.push((kid, Some(id.clone()), depth + 1));
            }
        }
        let missing = !c[&r].has_msg;
        out.push((r, missing, nodes));
    }
    out
}

/// The merged, threaded, classified inbox.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inbox {
    /// Every message by Message-ID.
    pub messages: HashMap<String, InboxMessage>,
    /// Threads, newest activity first.
    pub threads: Vec<Thread>,
}

fn list_id(raw: &[u8]) -> Option<String> {
    let (headers, _) = mailparse::parse_headers(raw).ok()?;
    headers.get_first_value("List-Id")
}

impl Inbox {
    /// Build from cached messages (already deduplicated by Message-ID).
    pub fn build(cached: &[CachedMessage], me: &Me) -> Inbox {
        let mut messages = HashMap::new();
        for cm in cached {
            let Some(m) = parse_message(&cm.raw) else {
                continue;
            };
            let lid = list_id(&cm.raw);
            let category = classify(&m, lid.as_deref(), me);
            let item = InboxMessage {
                bot: bot_of(&m),
                from_me: me.is_me(&m.from_email),
                seen: cm.seen,
                sources: Sources {
                    imap: !cm.locations.is_empty(),
                    lore: cm.from_lore,
                },
                category,
                list_id: lid,
                message: m,
            };
            messages.insert(cm.msgid.clone(), item);
        }
        let keys: Vec<(String, Option<String>, Vec<String>, i64)> = messages
            .values()
            .map(|i| {
                (
                    i.message.msgid.clone(),
                    i.message.in_reply_to.clone(),
                    i.message.references.clone(),
                    i.message.timestamp,
                )
            })
            .collect();
        let mut threads: Vec<Thread> = thread_ids(&keys)
            .into_iter()
            .filter(|(_, _, nodes)| !nodes.is_empty())
            .map(|(root, root_missing, nodes)| {
                let items: Vec<&InboxMessage> = nodes.iter().map(|n| &messages[&n.msgid]).collect();
                let category = items
                    .iter()
                    .map(|i| i.category)
                    .max()
                    .unwrap_or(Category::Other);
                // A thread started by me with replies is a reply to my submission,
                // also for a series sent outside PatchDrop (found in my Sent folder or on lore).
                let mine = me.submitted(&root)
                    || messages
                        .get(&root)
                        .is_some_and(|r| r.from_me && is_patch_subject(&r.message.subject));
                let category = if category < Category::ReplyToMySubmission
                    && mine
                    && items.iter().any(|i| !i.from_me && i.bot.is_none())
                {
                    Category::ReplyToMySubmission
                } else {
                    category
                };
                Thread {
                    subject: items
                        .iter()
                        .min_by_key(|i| i.message.timestamp)
                        .map(|i| i.message.subject.clone())
                        .unwrap_or_default(),
                    unread: items.iter().filter(|i| !i.seen && !i.from_me).count(),
                    latest: items.iter().map(|i| i.message.timestamp).max().unwrap_or(0),
                    hidden: category.hidden_by_default(),
                    category,
                    root,
                    root_missing,
                    nodes,
                }
            })
            .collect();
        threads.sort_by_key(|t| std::cmp::Reverse(t.latest));
        Inbox { messages, threads }
    }

    /// Load everything from the cache.
    pub fn from_cache(cache: &Cache, me: &Me) -> Result<Inbox> {
        Ok(Self::build(&cache.messages()?, me))
    }

    /// Threads shown by default (everything but `Other`).
    pub fn visible(&self) -> impl Iterator<Item = &Thread> {
        self.threads.iter().filter(|t| !t.hidden)
    }

    /// The thread containing a message.
    pub fn thread_of(&self, msgid: &str) -> Option<&Thread> {
        let id = msgid.trim_matches(['<', '>']);
        self.threads
            .iter()
            .find(|t| t.root == id || t.nodes.iter().any(|n| n.msgid == id))
    }

    /// Total unread across visible threads.
    pub fn unread(&self) -> usize {
        self.visible().map(|t| t.unread).sum()
    }
}

/// Add lore results to the cache, merging with IMAP copies by Message-ID.
/// Returns how many were new.
pub fn ingest_lore(cache: &Cache, msgs: &[LoreMessage]) -> Result<usize> {
    let mut new = 0;
    for m in msgs {
        let existed = cache.get_message(&m.message.msgid)?.is_some();
        cache.upsert(CachedMessage {
            msgid: m.message.msgid.clone(),
            raw: m.raw.clone(),
            seen: false,
            locations: Vec::new(),
            from_lore: true,
            added: patchdrop_core::util::now(),
        })?;
        if !existed {
            new += 1;
        }
    }
    Ok(new)
}

/// An mbox of every cached message in the thread containing `msgid`
/// (for b4, offline).
pub fn thread_mbox(cache: &Cache, inbox: &Inbox, msgid: &str) -> Result<Option<Vec<u8>>> {
    let Some(t) = inbox.thread_of(msgid) else {
        return Ok(None);
    };
    let mut raws = Vec::new();
    for n in &t.nodes {
        if let Some(m) = cache.get_message(&n.msgid)? {
            raws.push(m.raw);
        }
    }
    Ok(Some(crate::lore::to_mbox(
        raws.iter().map(|r| r.as_slice()),
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(
        id: &str,
        from: &str,
        to: &[&str],
        cc: &[&str],
        subj: &str,
        irt: Option<&str>,
        refs: &[&str],
    ) -> Message {
        Message {
            msgid: id.into(),
            in_reply_to: irt.map(String::from),
            references: refs.iter().map(|s| s.to_string()).collect(),
            from_name: String::new(),
            from_email: from.into(),
            date: String::new(),
            timestamp: 0,
            subject: subj.into(),
            to: to.iter().map(|s| s.to_string()).collect(),
            cc: cc.iter().map(|s| s.to_string()).collect(),
            body: String::new(),
        }
    }

    fn me() -> Me {
        Me {
            addresses: vec!["dev@icloud.com".into(), "Dev <dev@kernel.example>".into()],
            submissions: ["sub-1@kernel.example".to_string()].into_iter().collect(),
        }
    }

    #[test]
    fn classification() {
        let me = me();
        let list = "linux-foo@vger.kernel.org";
        assert_eq!(
            classify(
                &m(
                    "a",
                    "rita@x.org",
                    &["dev+lkml@kernel.example"],
                    &[list],
                    "Re: [PATCH] foo",
                    Some("sub-1@kernel.example"),
                    &[]
                ),
                None,
                &me
            ),
            Category::ReplyToMySubmission
        );
        assert_eq!(
            classify(
                &m(
                    "b",
                    "lkp@intel.com",
                    &["dev@kernel.example"],
                    &[],
                    "Re: [PATCH] foo",
                    Some("sub-1@kernel.example"),
                    &[]
                ),
                None,
                &me
            ),
            Category::Bot
        );
        assert_eq!(
            classify(
                &m(
                    "c",
                    "x@y.org",
                    &["DEV@kernel.example"],
                    &[list],
                    "[PATCH v2 1/3] bar: baz",
                    None,
                    &[]
                ),
                None,
                &me
            ),
            Category::ReviewRequest
        );
        assert_eq!(
            classify(
                &m(
                    "d",
                    "x@y.org",
                    &[list],
                    &["dev@icloud.com"],
                    "Re: [RFC] design",
                    Some("zz"),
                    &[]
                ),
                None,
                &me
            ),
            Category::CcThread
        );
        assert_eq!(
            classify(
                &m(
                    "e",
                    "shop@example.com",
                    &["dev@icloud.com"],
                    &[],
                    "Your order",
                    None,
                    &[]
                ),
                None,
                &me
            ),
            Category::Other
        );
        assert_eq!(
            classify(
                &m(
                    "f",
                    "x@y.org",
                    &["dev@icloud.com"],
                    &[],
                    "question",
                    None,
                    &[]
                ),
                Some("<foo.lists.example>"),
                &me
            ),
            Category::CcThread
        );
        assert!(Category::Other.hidden_by_default());
        assert!(!Category::Bot.hidden_by_default());
    }

    #[test]
    fn replies_to_my_own_series_sent_elsewhere() {
        use crate::cache::CachedMessage;
        let c = |id: &str, raw: Vec<u8>| CachedMessage {
            msgid: id.into(),
            raw,
            seen: false,
            locations: vec![],
            from_lore: true,
            added: 0,
        };
        let me = Me {
            addresses: vec!["dev@kernel.example".into()],
            submissions: Default::default(),
        };
        let cover = crate::testkit::message(
            "cover@kernel.example",
            "Dev <dev@kernel.example>",
            "maint@x.org",
            "linux-foo@vger.kernel.org",
            "[PATCH 0/2] foo: fix bar",
            "Fri, 27 Nov 2026 10:00:00 +0000",
            &[],
            "cover\n",
        );
        let review = crate::testkit::message(
            "rev@x.org",
            "Maint <maint@x.org>",
            "dev@kernel.example",
            "linux-foo@vger.kernel.org",
            "Re: [PATCH 0/2] foo: fix bar",
            "Fri, 27 Nov 2026 11:00:00 +0000",
            &["cover@kernel.example"],
            "Looks fine.\n",
        );
        let inbox = Inbox::build(
            &[c("cover@kernel.example", cover), c("rev@x.org", review)],
            &me,
        );
        assert_eq!(inbox.threads.len(), 1);
        assert_eq!(inbox.threads[0].category, Category::ReplyToMySubmission);
    }

    #[test]
    fn patches_sent_through_the_kernel_org_relay() {
        use crate::cache::CachedMessage;
        use crate::compose::{reply_to, Identity};
        // As the relay mails them to everyone in To and Cc, the sender included.
        let relayed = |id: &str, name: &str, addr: &str, subject: &str, refs: &[&str]| {
            let from = format!(
                "{name} via B4 Relay <devnull+{}@kernel.org>",
                addr.replace('@', ".")
            );
            let mut raw = format!("X-Original-From: {name} <{addr}>\r\n").into_bytes();
            raw.extend(crate::testkit::message(
                id,
                &from,
                "maint@x.org",
                "linux-foo@vger.kernel.org, dev@kernel.example",
                subject,
                "Fri, 27 Nov 2026 10:00:00 +0000",
                refs,
                "Fix bar.\n",
            ));
            CachedMessage {
                msgid: id.into(),
                raw,
                seen: false,
                locations: vec![],
                from_lore: false,
                added: 0,
            }
        };
        let me = me();
        let dev = "dev@kernel.example";
        let cover = "sub-1@kernel.example";
        let inbox = Inbox::build(
            &[
                relayed(cover, "Dev", dev, "[PATCH 0/1] foo: fix bar", &[]),
                relayed("p1@x", "Dev", dev, "[PATCH 1/1] foo: fix bar", &[cover]),
                relayed("pat@y", "Pat", "pat@y.org", "[PATCH] foo: baz", &[]),
            ],
            &me,
        );
        // Nobody answered my series: it isn't a reply, and nothing in it is unread.
        let mine = inbox.thread_of(cover).unwrap();
        assert_eq!((mine.category, mine.unread), (Category::Other, 0));
        // Pat's patch is for me to review, and my answer goes to Pat.
        let pat = &inbox.messages["pat@y"];
        assert_eq!(pat.category, Category::ReviewRequest);
        let from = Identity {
            name: "Dev".into(),
            email: dev.into(),
        };
        let reply = reply_to(&pat.message, &from, &me, 72);
        assert_eq!(reply.to, ["Pat <pat@y.org>", "maint@x.org"]);
    }

    #[test]
    fn jwz_threads_missing_parents_and_loops() {
        let k = |id: &str, irt: Option<&str>, refs: &[&str], ts: i64| {
            (
                id.to_string(),
                irt.map(String::from),
                refs.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
                ts,
            )
        };
        let msgs = vec![
            k("root", None, &[], 1),
            k("r1", Some("root"), &["root"], 2),
            // Parent "gone" was never received: r2 still lands under root.
            k("r2", Some("gone"), &["root", "gone"], 3),
            k("r3", Some("r1"), &["root", "r1"], 4),
            // Two replies to a cover letter we don't have: one thread, root missing.
            k("x1", Some("cover"), &["cover"], 5),
            k("x2", Some("cover"), &["cover"], 6),
            // A loop must not hang or lose messages.
            k("l1", Some("l2"), &["l2"], 7),
            k("l2", Some("l1"), &["l1"], 8),
            // Lonely reply with a single missing parent becomes its own root.
            k("solo", Some("nowhere"), &[], 9),
        ];
        let t = thread_ids(&msgs);
        let find = |id: &str| {
            t.iter()
                .find(|x| x.2.iter().any(|n| n.msgid == id))
                .unwrap()
        };
        let main = find("root");
        assert_eq!(main.0, "root");
        let order: Vec<&str> = main.2.iter().map(|n| n.msgid.as_str()).collect();
        assert_eq!(order, vec!["root", "r1", "r3", "r2"]);
        assert_eq!(main.2[3].parent.as_deref(), Some("root"));
        let cov = find("x1");
        assert_eq!(cov.0, "cover");
        assert!(cov.1);
        assert_eq!(cov.2.len(), 2);
        let total: usize = t.iter().map(|x| x.2.len()).sum();
        assert_eq!(total, msgs.len());
        assert_eq!(find("solo").0, "solo");
    }
}
