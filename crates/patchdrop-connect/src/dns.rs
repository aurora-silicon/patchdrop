//! DNS lookups behind a trait so every caller can be tested offline.

use serde::Serialize;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Duration;

/// An MX record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MxRecord {
    /// Lower value = preferred.
    pub preference: u16,
    /// Mail exchanger host, lower-case, no trailing dot.
    pub exchange: String,
}

/// An SRV record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SrvRecord {
    /// Lower value = tried first.
    pub priority: u16,
    /// Load-balancing weight.
    pub weight: u16,
    /// Port.
    pub port: u16,
    /// Target host, lower-case, no trailing dot. `""` (the root, `.`) means
    /// "this service is deliberately not offered" (RFC 2782 / RFC 6186).
    pub target: String,
}

/// Why a lookup returned nothing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DnsError {
    /// The name or the record type does not exist.
    #[error("no such record")]
    NotFound,
    /// The lookup itself failed (no network, server failure, timeout).
    #[error("DNS lookup failed: {0}")]
    Failed(String),
}

/// The DNS lookups PatchDrop needs.
pub trait Resolver: Send + Sync {
    /// MX records, sorted by preference.
    fn mx(&self, name: &str) -> Result<Vec<MxRecord>, DnsError>;
    /// TXT records; the character-strings of each record are concatenated.
    fn txt(&self, name: &str) -> Result<Vec<String>, DnsError>;
    /// SRV records, sorted by priority then weight (descending).
    fn srv(&self, name: &str) -> Result<Vec<SrvRecord>, DnsError>;
    /// A and AAAA addresses. IP literals resolve to themselves.
    fn ip(&self, name: &str) -> Result<Vec<IpAddr>, DnsError>;
}

/// Lower-case and strip the trailing dot.
pub fn normalize(name: &str) -> String {
    name.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn literal(name: &str) -> Option<IpAddr> {
    normalize(name).parse().ok()
}

/// The real resolver: hickory-resolver with the operating system's DNS
/// configuration (`/etc/resolv.conf`, the Windows registry, ...).
pub struct SystemResolver {
    rt: Mutex<tokio::runtime::Runtime>,
    inner: hickory_resolver::TokioResolver,
}

impl SystemResolver {
    /// Build from the system configuration, with a 5 s timeout per query.
    pub fn new() -> Result<Self, DnsError> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| DnsError::Failed(e.to_string()))?;
        let mut b = hickory_resolver::TokioResolver::builder_tokio()
            .map_err(|e| DnsError::Failed(format!("cannot read the system DNS settings: {e}")))?;
        b.options_mut().timeout = Duration::from_secs(5);
        b.options_mut().attempts = 2;
        // DKIM keys are large TXT answers: ask for big UDP replies and retry
        // over TCP when a home router truncates or drops them.
        b.options_mut().edns0 = true;
        b.options_mut().try_tcp_on_error = true;
        let inner = {
            let _g = rt.enter();
            b.build().map_err(|e| DnsError::Failed(e.to_string()))?
        };
        Ok(Self {
            rt: Mutex::new(rt),
            inner,
        })
    }

    fn run<T>(
        &self,
        f: impl std::future::Future<Output = Result<T, hickory_resolver::net::NetError>>,
    ) -> Result<T, DnsError> {
        let rt = self.rt.lock().unwrap_or_else(|p| p.into_inner());
        rt.block_on(f).map_err(|e| {
            if e.is_no_records_found() || e.is_nx_domain() {
                DnsError::NotFound
            } else {
                DnsError::Failed(e.to_string())
            }
        })
    }

    fn fqdn(name: &str) -> String {
        format!("{}.", normalize(name))
    }
}

impl Resolver for SystemResolver {
    fn mx(&self, name: &str) -> Result<Vec<MxRecord>, DnsError> {
        use hickory_resolver::proto::rr::RData;
        let l = self.run(self.inner.mx_lookup(Self::fqdn(name)))?;
        let mut v: Vec<_> = l
            .answers()
            .iter()
            .filter_map(|r| match &r.data {
                RData::MX(mx) => Some(MxRecord {
                    preference: mx.preference,
                    exchange: normalize(&mx.exchange.to_ascii()),
                }),
                _ => None,
            })
            .collect();
        v.sort_by_key(|m| m.preference);
        Ok(v)
    }

    fn txt(&self, name: &str) -> Result<Vec<String>, DnsError> {
        use hickory_resolver::proto::rr::RData;
        let l = self.run(self.inner.txt_lookup(Self::fqdn(name)))?;
        Ok(l.answers()
            .iter()
            .filter_map(|r| match &r.data {
                RData::TXT(t) => Some(
                    t.txt_data
                        .iter()
                        .map(|c| String::from_utf8_lossy(c).into_owned())
                        .collect::<String>(),
                ),
                _ => None,
            })
            .collect())
    }

    fn srv(&self, name: &str) -> Result<Vec<SrvRecord>, DnsError> {
        use hickory_resolver::proto::rr::RData;
        let l = self.run(self.inner.srv_lookup(Self::fqdn(name)))?;
        let mut v: Vec<_> = l
            .answers()
            .iter()
            .filter_map(|r| match &r.data {
                RData::SRV(s) => Some(SrvRecord {
                    priority: s.priority,
                    weight: s.weight,
                    port: s.port,
                    target: normalize(&s.target.to_ascii()),
                }),
                _ => None,
            })
            .collect();
        sort_srv(&mut v);
        Ok(v)
    }

    fn ip(&self, name: &str) -> Result<Vec<IpAddr>, DnsError> {
        if let Some(ip) = literal(name) {
            return Ok(vec![ip]);
        }
        if normalize(name) == "localhost" {
            return Ok(vec![IpAddr::from([127, 0, 0, 1])]);
        }
        let l = self.run(self.inner.lookup_ip(Self::fqdn(name)))?;
        let v: Vec<_> = l.iter().collect();
        if v.is_empty() {
            Err(DnsError::NotFound)
        } else {
            Ok(v)
        }
    }
}

fn sort_srv(v: &mut [SrvRecord]) {
    v.sort_by(|a, b| a.priority.cmp(&b.priority).then(b.weight.cmp(&a.weight)));
}

/// An in-memory resolver: for tests, previews and offline use.
/// Unknown names return [`DnsError::NotFound`].
#[derive(Debug, Default, Clone)]
pub struct StaticResolver {
    mx: BTreeMap<String, Vec<MxRecord>>,
    txt: BTreeMap<String, Vec<String>>,
    srv: BTreeMap<String, Vec<SrvRecord>>,
    ip: BTreeMap<String, Vec<IpAddr>>,
    fail: BTreeMap<String, String>,
}

impl StaticResolver {
    /// Empty resolver.
    pub fn new() -> Self {
        Self::default()
    }
    /// Add an MX record.
    pub fn with_mx(mut self, name: &str, preference: u16, exchange: &str) -> Self {
        let e = self.mx.entry(normalize(name)).or_default();
        e.push(MxRecord {
            preference,
            exchange: normalize(exchange),
        });
        e.sort_by_key(|m| m.preference);
        self
    }
    /// Add a TXT record.
    pub fn with_txt(mut self, name: &str, value: &str) -> Self {
        self.txt
            .entry(normalize(name))
            .or_default()
            .push(value.to_string());
        self
    }
    /// Add an SRV record.
    pub fn with_srv(
        mut self,
        name: &str,
        priority: u16,
        weight: u16,
        port: u16,
        target: &str,
    ) -> Self {
        let e = self.srv.entry(normalize(name)).or_default();
        e.push(SrvRecord {
            priority,
            weight,
            port,
            target: normalize(target),
        });
        sort_srv(e);
        self
    }
    /// Add an address.
    pub fn with_ip(mut self, name: &str, ip: IpAddr) -> Self {
        self.ip.entry(normalize(name)).or_default().push(ip);
        self
    }
    /// Make every lookup of `name` fail as if the network were down.
    pub fn with_failure(mut self, name: &str, why: &str) -> Self {
        self.fail.insert(normalize(name), why.to_string());
        self
    }

    fn get<T: Clone>(
        &self,
        map: &BTreeMap<String, Vec<T>>,
        name: &str,
    ) -> Result<Vec<T>, DnsError> {
        let n = normalize(name);
        if let Some(why) = self.fail.get(&n) {
            return Err(DnsError::Failed(why.clone()));
        }
        match map.get(&n) {
            Some(v) if !v.is_empty() => Ok(v.clone()),
            _ => Err(DnsError::NotFound),
        }
    }
}

impl Resolver for StaticResolver {
    fn mx(&self, name: &str) -> Result<Vec<MxRecord>, DnsError> {
        self.get(&self.mx, name)
    }
    fn txt(&self, name: &str) -> Result<Vec<String>, DnsError> {
        self.get(&self.txt, name)
    }
    fn srv(&self, name: &str) -> Result<Vec<SrvRecord>, DnsError> {
        self.get(&self.srv, name)
    }
    fn ip(&self, name: &str) -> Result<Vec<IpAddr>, DnsError> {
        if let Some(ip) = literal(name) {
            return Ok(vec![ip]);
        }
        self.get(&self.ip, name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_resolver() {
        let r = StaticResolver::new()
            .with_mx("Example.org.", 20, "MX2.example.org.")
            .with_mx("example.org", 10, "mx1.example.org")
            .with_srv("_imaps._tcp.example.org", 10, 0, 993, "imap.example.org.")
            .with_srv("_imaps._tcp.example.org", 0, 5, 993, "imap0.example.org")
            .with_txt("example.org", "v=spf1 -all")
            .with_failure("down.example", "timeout");
        let mx = r.mx("example.org").unwrap();
        assert_eq!(mx[0].exchange, "mx1.example.org");
        assert_eq!(mx[1].exchange, "mx2.example.org");
        assert_eq!(
            r.srv("_imaps._tcp.example.org").unwrap()[0].target,
            "imap0.example.org"
        );
        assert_eq!(r.txt("nope.example"), Err(DnsError::NotFound));
        assert!(matches!(r.mx("down.example"), Err(DnsError::Failed(_))));
        assert_eq!(
            r.ip("127.0.0.1").unwrap(),
            vec![IpAddr::from([127, 0, 0, 1])]
        );
        assert_eq!(
            r.ip("[::1]").unwrap(),
            vec!["::1".parse::<IpAddr>().unwrap()]
        );
    }
}
