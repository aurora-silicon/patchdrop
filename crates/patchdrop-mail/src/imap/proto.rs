//! IMAP4rev1 wire format: reading response units with literals, tokenizing
//! atoms / quoted strings / literals / lists, and the response types the
//! client cares about. Shared with the test kit's mock server.

use std::io::{self, BufRead, Read};

/// Largest literal we accept (a single message body).
pub const MAX_LITERAL: usize = 64 << 20;

/// One response (or command) as read off the wire: the text of all its lines
/// joined (CRLFs removed) with `{n}` markers left in place, and the literal
/// payloads in order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Unit {
    /// Line text with literal markers.
    pub text: Vec<u8>,
    /// Literal payloads, in the order of their markers.
    pub literals: Vec<Vec<u8>>,
}

/// `{123}` or `{123+}` at the end of a line.
pub fn trailing_literal(line: &[u8]) -> Option<(usize, bool)> {
    let l = line.strip_suffix(b"}")?;
    let open = l.iter().rposition(|&b| b == b'{')?;
    let mut inner = &l[open + 1..];
    let plus = inner.ends_with(b"+");
    if plus {
        inner = &inner[..inner.len() - 1];
    }
    if inner.is_empty() || !inner.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(inner)
        .ok()?
        .parse()
        .ok()
        .map(|n| (n, plus))
}

fn strip_crlf(line: &mut Vec<u8>) {
    if line.ends_with(b"\n") {
        line.pop();
    }
    if line.ends_with(b"\r") {
        line.pop();
    }
}

/// Read one line (without CRLF). `Ok(None)` at clean end of stream.
pub fn read_line<R: BufRead>(r: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut line = Vec::new();
    let n = r.by_ref().take(1 << 20).read_until(b'\n', &mut line)?;
    if n == 0 {
        return Ok(None);
    }
    strip_crlf(&mut line);
    Ok(Some(line))
}

/// Read a full response unit, following literals. `before_literal` is called
/// with the literal size before its bytes are read (a server uses it to send
/// the `+` continuation for synchronizing literals).
pub fn read_unit<R: BufRead>(
    r: &mut R,
    mut before_literal: impl FnMut(usize, bool) -> io::Result<()>,
) -> io::Result<Option<Unit>> {
    let mut unit = Unit::default();
    loop {
        let Some(line) = read_line(r)? else {
            if unit.text.is_empty() && unit.literals.is_empty() {
                return Ok(None);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed mid-response",
            ));
        };
        let lit = trailing_literal(&line);
        unit.text.extend_from_slice(&line);
        match lit {
            Some((n, plus)) => {
                if n > MAX_LITERAL {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "literal too large",
                    ));
                }
                before_literal(n, plus)?;
                let mut buf = vec![0u8; n];
                r.read_exact(&mut buf)?;
                unit.literals.push(buf);
            }
            None => return Ok(Some(unit)),
        }
    }
}

/// A parsed IMAP value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// An atom (also numbers and `BODY[...]` section names).
    Atom(String),
    /// A quoted string or a literal.
    Str(Vec<u8>),
    /// A parenthesized list.
    List(Vec<Value>),
    /// `NIL`.
    Nil,
}

impl Value {
    /// Text of an atom or string.
    pub fn text(&self) -> Option<String> {
        match self {
            Value::Atom(a) => Some(a.clone()),
            Value::Str(s) => Some(String::from_utf8_lossy(s).into_owned()),
            _ => None,
        }
    }
    /// Number value of an atom.
    pub fn num(&self) -> Option<u32> {
        match self {
            Value::Atom(a) => a.parse().ok(),
            _ => None,
        }
    }
}

/// Tokenizer over a [`Unit`].
pub struct Parser<'a> {
    text: &'a [u8],
    pos: usize,
    lits: &'a [Vec<u8>],
    li: usize,
}

impl<'a> Parser<'a> {
    /// Parse `unit` starting at byte `pos` of its text.
    pub fn new(unit: &'a Unit, pos: usize) -> Self {
        Parser {
            text: &unit.text,
            pos,
            lits: &unit.literals,
            li: 0,
        }
    }

    /// Current byte offset.
    pub fn pos(&self) -> usize {
        self.pos
    }

    fn skip_sp(&mut self) {
        while self.pos < self.text.len() && self.text[self.pos] == b' ' {
            self.pos += 1;
        }
    }

    /// True when only spaces remain.
    pub fn at_end(&mut self) -> bool {
        self.skip_sp();
        self.pos >= self.text.len()
    }

    /// The rest of the text from the current position.
    pub fn rest(&mut self) -> String {
        self.skip_sp();
        String::from_utf8_lossy(&self.text[self.pos.min(self.text.len())..]).into_owned()
    }

    /// Next value, or `None` at the end (or at a closing parenthesis).
    pub fn value(&mut self) -> Result<Option<Value>, String> {
        self.skip_sp();
        let Some(&b) = self.text.get(self.pos) else {
            return Ok(None);
        };
        match b {
            b')' => Ok(None),
            b'(' => {
                self.pos += 1;
                let mut items = Vec::new();
                loop {
                    self.skip_sp();
                    match self.text.get(self.pos) {
                        None => return Err("unterminated list".into()),
                        Some(b')') => {
                            self.pos += 1;
                            return Ok(Some(Value::List(items)));
                        }
                        _ => match self.value()? {
                            Some(v) => items.push(v),
                            None => return Err("bad list".into()),
                        },
                    }
                }
            }
            b'"' => {
                self.pos += 1;
                let mut s = Vec::new();
                loop {
                    match self.text.get(self.pos) {
                        None => return Err("unterminated quoted string".into()),
                        Some(b'\\') => {
                            if let Some(&c) = self.text.get(self.pos + 1) {
                                s.push(c);
                            }
                            self.pos += 2;
                        }
                        Some(b'"') => {
                            self.pos += 1;
                            return Ok(Some(Value::Str(s)));
                        }
                        Some(&c) => {
                            s.push(c);
                            self.pos += 1;
                        }
                    }
                }
            }
            b'{' => {
                let close = self.text[self.pos..]
                    .iter()
                    .position(|&c| c == b'}')
                    .ok_or("bad literal marker")?;
                self.pos += close + 1;
                let lit = self.lits.get(self.li).ok_or("literal missing")?.clone();
                self.li += 1;
                Ok(Some(Value::Str(lit)))
            }
            _ => {
                let start = self.pos;
                let mut depth = 0u32;
                while let Some(&c) = self.text.get(self.pos) {
                    match c {
                        b'[' => depth += 1,
                        b']' => depth = depth.saturating_sub(1),
                        b' ' | b'(' | b')' if depth == 0 => break,
                        _ => {}
                    }
                    self.pos += 1;
                }
                let a = String::from_utf8_lossy(&self.text[start..self.pos]).into_owned();
                if a.eq_ignore_ascii_case("NIL") {
                    Ok(Some(Value::Nil))
                } else {
                    Ok(Some(Value::Atom(a)))
                }
            }
        }
    }

    /// Next whitespace-delimited word (no literal handling).
    pub fn word(&mut self) -> Option<String> {
        self.skip_sp();
        let start = self.pos;
        while self.pos < self.text.len() && self.text[self.pos] != b' ' {
            self.pos += 1;
        }
        (self.pos > start)
            .then(|| String::from_utf8_lossy(&self.text[start..self.pos]).into_owned())
    }
}

/// Response condition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// OK
    Ok,
    /// NO
    No,
    /// BAD
    Bad,
    /// BYE
    Bye,
    /// PREAUTH
    PreAuth,
}

impl Status {
    fn parse(s: &str) -> Option<Status> {
        Some(match s.to_ascii_uppercase().as_str() {
            "OK" => Status::Ok,
            "NO" => Status::No,
            "BAD" => Status::Bad,
            "BYE" => Status::Bye,
            "PREAUTH" => Status::PreAuth,
            _ => return None,
        })
    }
}

/// One `* LIST` line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListItem {
    /// Attributes such as `\HasNoChildren`, `\Sent`, `\Noselect`.
    pub attrs: Vec<String>,
    /// Hierarchy delimiter.
    pub delimiter: Option<String>,
    /// Decoded (UTF-8) mailbox name.
    pub name: String,
    /// The name exactly as on the wire (modified UTF-7), for commands.
    pub raw_name: String,
}

/// Data items of one `* n FETCH` response.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FetchItem {
    /// Message sequence number.
    pub seq: u32,
    /// `UID`.
    pub uid: Option<u32>,
    /// `FLAGS`.
    pub flags: Option<Vec<String>>,
    /// `RFC822.SIZE`.
    pub size: Option<u32>,
    /// `BODY[]` (whole message).
    pub body: Option<Vec<u8>>,
}

/// Untagged responses the client understands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Untagged {
    /// `* OK/NO/BAD/BYE/PREAUTH [code] text`
    Status {
        /// Condition.
        status: Status,
        /// Response code inside `[...]`, if any.
        code: Option<String>,
        /// Human-readable text.
        text: String,
    },
    /// `* CAPABILITY ...`
    Capability(Vec<String>),
    /// `* LIST ...`
    List(ListItem),
    /// `* SEARCH ...`
    Search(Vec<u32>),
    /// `* n EXISTS`
    Exists(u32),
    /// `* n EXPUNGE`
    Expunge(u32),
    /// `* n FETCH (...)`
    Fetch(FetchItem),
    /// `* FLAGS (...)`
    Flags(Vec<String>),
    /// Anything else.
    Other(String),
}

/// One server response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response {
    /// `tag OK/NO/BAD [code] text`
    Tagged {
        /// Command tag.
        tag: String,
        /// Condition.
        status: Status,
        /// Response code.
        code: Option<String>,
        /// Text.
        text: String,
    },
    /// `* ...`
    Untagged(Untagged),
    /// `+ text`
    Continue(String),
}

fn resp_text(s: &str) -> (Option<String>, String) {
    let s = s.trim_start();
    if let Some(rest) = s.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return (
                Some(rest[..end].to_string()),
                rest[end + 1..].trim().to_string(),
            );
        }
    }
    (None, s.trim().to_string())
}

fn flag_list(v: Option<Value>) -> Vec<String> {
    match v {
        Some(Value::List(items)) => items.iter().filter_map(Value::text).collect(),
        _ => Vec::new(),
    }
}

/// Parse a response unit.
pub fn parse_response(unit: &Unit) -> Result<Response, String> {
    let text = &unit.text;
    if text.starts_with(b"+") {
        let t = String::from_utf8_lossy(&text[1..]).trim().to_string();
        return Ok(Response::Continue(t));
    }
    let mut p = Parser::new(unit, 0);
    let first = p.word().ok_or("empty response")?;
    if first != "*" {
        let st = p.word().unwrap_or_default();
        let status = Status::parse(&st).ok_or_else(|| format!("bad tagged response: {st}"))?;
        let (code, text) = resp_text(&p.rest());
        return Ok(Response::Tagged {
            tag: first,
            status,
            code,
            text,
        });
    }
    let kw = p.word().unwrap_or_default();
    if let Ok(n) = kw.parse::<u32>() {
        let what = p.word().unwrap_or_default().to_ascii_uppercase();
        return Ok(Response::Untagged(match what.as_str() {
            "EXISTS" => Untagged::Exists(n),
            "EXPUNGE" => Untagged::Expunge(n),
            "FETCH" => {
                let v = p.value()?.ok_or("empty FETCH")?;
                Untagged::Fetch(fetch_item(n, v))
            }
            _ => Untagged::Other(format!("{n} {what}")),
        }));
    }
    let up = kw.to_ascii_uppercase();
    if let Some(status) = Status::parse(&up) {
        let (code, text) = resp_text(&p.rest());
        return Ok(Response::Untagged(Untagged::Status { status, code, text }));
    }
    Ok(Response::Untagged(match up.as_str() {
        "CAPABILITY" => Untagged::Capability(
            p.rest()
                .split_whitespace()
                .map(|s| s.to_ascii_uppercase())
                .collect(),
        ),
        "LIST" | "LSUB" => {
            let attrs = flag_list(p.value()?);
            let delimiter = p.value()?.and_then(|v| v.text());
            let raw = p
                .value()?
                .and_then(|v| v.text())
                .ok_or("LIST without name")?;
            Untagged::List(ListItem {
                attrs,
                delimiter,
                name: decode_mutf7(&raw),
                raw_name: raw,
            })
        }
        "SEARCH" | "ESEARCH" => Untagged::Search(
            p.rest()
                .split_whitespace()
                .filter_map(|w| w.parse().ok())
                .collect(),
        ),
        "FLAGS" => Untagged::Flags(flag_list(p.value()?)),
        _ => Untagged::Other(format!("{kw} {}", p.rest())),
    }))
}

fn fetch_item(seq: u32, v: Value) -> FetchItem {
    let mut it = FetchItem {
        seq,
        ..Default::default()
    };
    let Value::List(items) = v else {
        return it;
    };
    let mut i = 0;
    while i + 1 < items.len() {
        let key = items[i].text().unwrap_or_default().to_ascii_uppercase();
        let val = &items[i + 1];
        match key.as_str() {
            "UID" => it.uid = val.num(),
            "RFC822.SIZE" => it.size = val.num(),
            "FLAGS" => it.flags = Some(flag_list(Some(val.clone()))),
            k if k == "BODY[]" || k == "RFC822" || k.starts_with("BODY[]<") => {
                if let Value::Str(b) = val {
                    it.body = Some(b.clone());
                }
            }
            _ => {}
        }
        i += 2;
    }
    it
}

/// A piece of an outgoing command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Segment {
    /// Plain command text.
    Text(String),
    /// A synchronizing literal.
    Literal(Vec<u8>),
}

/// Quote a string argument, falling back to a literal for anything a quoted
/// string can't carry (CR, LF, NUL, 8-bit, very long).
pub fn astring(s: &str) -> Segment {
    let safe = s.len() < 1000 && s.bytes().all(|b| (0x20..0x7f).contains(&b));
    if safe {
        let mut q = String::with_capacity(s.len() + 2);
        q.push('"');
        for c in s.chars() {
            if c == '"' || c == '\\' {
                q.push('\\');
            }
            q.push(c);
        }
        q.push('"');
        Segment::Text(q)
    } else {
        Segment::Literal(s.as_bytes().to_vec())
    }
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+,";

/// Decode an IMAP modified UTF-7 mailbox name (RFC 3501 5.1.3).
pub fn decode_mutf7(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        let Some(end) = after.find('-') else {
            out.push_str(&rest[i..]);
            return out;
        };
        let enc = &after[..end];
        if enc.is_empty() {
            out.push('&');
        } else {
            let mut bits = 0u32;
            let mut nbits = 0;
            let mut units = Vec::new();
            for c in enc.bytes() {
                let Some(v) = B64.iter().position(|&b| b == c) else {
                    continue;
                };
                bits = (bits << 6) | v as u32;
                nbits += 6;
                if nbits >= 16 {
                    nbits -= 16;
                    units.push(((bits >> nbits) & 0xffff) as u16);
                }
            }
            out.push_str(&String::from_utf16_lossy(&units));
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

/// Encode a mailbox name as IMAP modified UTF-7.
pub fn encode_mutf7(s: &str) -> String {
    let mut out = String::new();
    let mut pending: Vec<u16> = Vec::new();
    let flush = |pending: &mut Vec<u16>, out: &mut String| {
        if pending.is_empty() {
            return;
        }
        out.push('&');
        let mut bits = 0u32;
        let mut nbits = 0;
        for u in pending.drain(..) {
            bits = (bits << 16) | u as u32;
            nbits += 16;
            while nbits >= 6 {
                nbits -= 6;
                out.push(B64[((bits >> nbits) & 63) as usize] as char);
            }
        }
        if nbits > 0 {
            out.push(B64[((bits << (6 - nbits)) & 63) as usize] as char);
        }
        out.push('-');
    };
    for c in s.chars() {
        if (' '..='~').contains(&c) {
            flush(&mut pending, &mut out);
            if c == '&' {
                out.push_str("&-");
            } else {
                out.push(c);
            }
        } else {
            let mut buf = [0u16; 2];
            pending.extend_from_slice(c.encode_utf16(&mut buf));
        }
    }
    flush(&mut pending, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unit(wire: &[u8]) -> Unit {
        read_unit(&mut io::Cursor::new(wire.to_vec()), |_, _| Ok(()))
            .unwrap()
            .unwrap()
    }

    #[test]
    fn fetch_with_literal() {
        let u = unit(b"* 3 FETCH (UID 17 FLAGS (\\Seen $Junk) RFC822.SIZE 12 BODY[] {12}\r\nhello\r\n)x(\r\n)\r\n");
        let Response::Untagged(Untagged::Fetch(f)) = parse_response(&u).unwrap() else {
            panic!()
        };
        assert_eq!(f.seq, 3);
        assert_eq!(f.uid, Some(17));
        assert_eq!(f.size, Some(12));
        assert_eq!(f.flags.unwrap(), vec!["\\Seen", "$Junk"]);
        assert_eq!(f.body.unwrap(), b"hello\r\n)x(\r\n");
    }

    #[test]
    fn list_quoted_and_literal_names() {
        let u = unit(b"* LIST (\\HasNoChildren \\Sent) \"/\" \"Sent Messages\"\r\n");
        let Response::Untagged(Untagged::List(l)) = parse_response(&u).unwrap() else {
            panic!()
        };
        assert_eq!(l.name, "Sent Messages");
        assert_eq!(l.attrs, vec!["\\HasNoChildren", "\\Sent"]);
        assert_eq!(l.delimiter.as_deref(), Some("/"));
        let u = unit(b"* LIST () NIL {9}\r\nOdd \"Box\"\r\n");
        let Response::Untagged(Untagged::List(l)) = parse_response(&u).unwrap() else {
            panic!()
        };
        assert_eq!(l.name, "Odd \"Box\"");
        assert_eq!(l.delimiter, None);
        let u = unit(b"* LIST (\\Drafts) \".\" Entw&APw-rfe\r\n");
        let Response::Untagged(Untagged::List(l)) = parse_response(&u).unwrap() else {
            panic!()
        };
        assert_eq!(l.name, "Entwürfe");
    }

    #[test]
    fn status_codes_and_tagged() {
        let u = unit(b"* OK [UIDVALIDITY 1700000000] UIDs valid\r\n");
        assert_eq!(
            parse_response(&u).unwrap(),
            Response::Untagged(Untagged::Status {
                status: Status::Ok,
                code: Some("UIDVALIDITY 1700000000".into()),
                text: "UIDs valid".into()
            })
        );
        let u = unit(b"a7 NO [AUTHENTICATIONFAILED] Invalid credentials\r\n");
        assert!(matches!(
            parse_response(&u).unwrap(),
            Response::Tagged { status: Status::No, code: Some(c), .. } if c == "AUTHENTICATIONFAILED"
        ));
        let u = unit(b"+ \r\n");
        assert_eq!(
            parse_response(&u).unwrap(),
            Response::Continue(String::new())
        );
        let u = unit(b"* SEARCH 2 4 9\r\n");
        assert_eq!(
            parse_response(&u).unwrap(),
            Response::Untagged(Untagged::Search(vec![2, 4, 9]))
        );
    }

    #[test]
    fn quoting() {
        assert_eq!(astring("a\"b\\c"), Segment::Text("\"a\\\"b\\\\c\"".into()));
        assert!(matches!(astring("pässword"), Segment::Literal(_)));
        assert_eq!(trailing_literal(b"A1 LOGIN {5+}"), Some((5, true)));
        assert_eq!(trailing_literal(b"text {x}"), None);
    }

    #[test]
    fn mutf7_roundtrip() {
        for s in [
            "INBOX",
            "Entwürfe",
            "Sent & Co",
            "日本語",
            "[Gmail]/Sent Mail",
        ] {
            assert_eq!(decode_mutf7(&encode_mutf7(s)), s);
        }
        assert_eq!(encode_mutf7("Entwürfe"), "Entw&APw-rfe");
        assert_eq!(encode_mutf7("a&b"), "a&-b");
    }
}
