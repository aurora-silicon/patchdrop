//! Just enough X.509 DER reading to show a certificate in a trust prompt.

use serde::Serialize;
use sha2::{Digest, Sha256};

/// What the user sees in a certificate trust prompt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CertInfo {
    /// SHA-256 of the DER certificate, lower-case hex without separators.
    /// Store this in [`crate::Endpoint::trusted_cert_sha256`] to trust it.
    pub sha256: String,
    /// The same fingerprint as `AB:CD:...` for display.
    pub sha256_display: String,
    /// Subject, e.g. `CN=127.0.0.1, O=Proton AG`.
    pub subject: String,
    /// Issuer, same format.
    pub issuer: String,
    /// Names the certificate is valid for (subjectAltName DNS and IP entries).
    pub names: Vec<String>,
    /// Expiry, `YYYY-MM-DD HH:MM:SS UTC`.
    pub not_after: String,
    /// True when subject == issuer (a certificate the server made itself).
    pub self_signed: bool,
}

/// Lower-case hex SHA-256 of `der`.
pub fn sha256_hex(der: &[u8]) -> String {
    Sha256::digest(der)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Normalise a user- or config-supplied fingerprint for comparison.
pub fn normalize_fingerprint(fp: &str) -> String {
    fp.chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

struct Der<'a> {
    data: &'a [u8],
}

impl<'a> Der<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data }
    }
    /// Next TLV: (tag, contents).
    fn next(&mut self) -> Option<(u8, &'a [u8])> {
        let d = self.data;
        if d.len() < 2 {
            return None;
        }
        let tag = d[0];
        let (len, hdr) = if d[1] & 0x80 == 0 {
            (d[1] as usize, 2)
        } else {
            let n = (d[1] & 0x7f) as usize;
            if n == 0 || n > 4 || d.len() < 2 + n {
                return None;
            }
            let mut l = 0usize;
            for b in &d[2..2 + n] {
                l = (l << 8) | *b as usize;
            }
            (l, 2 + n)
        };
        if d.len() < hdr + len {
            return None;
        }
        self.data = &d[hdr + len..];
        Some((tag, &d[hdr..hdr + len]))
    }
}

fn oid_name(oid: &[u8]) -> Option<&'static str> {
    Some(match oid {
        [0x55, 0x04, 0x03] => "CN",
        [0x55, 0x04, 0x0a] => "O",
        [0x55, 0x04, 0x0b] => "OU",
        [0x55, 0x04, 0x06] => "C",
        [0x55, 0x04, 0x07] => "L",
        [0x55, 0x04, 0x08] => "ST",
        _ => return None,
    })
}

fn name_to_string(name: &[u8]) -> String {
    let mut parts = Vec::new();
    let mut rdns = Der::new(name);
    while let Some((0x31, set)) = rdns.next() {
        let mut atvs = Der::new(set);
        while let Some((0x30, atv)) = atvs.next() {
            let mut f = Der::new(atv);
            let (Some((0x06, oid)), Some((_, val))) = (f.next(), f.next()) else {
                continue;
            };
            if let Some(k) = oid_name(oid) {
                parts.push(format!("{k}={}", String::from_utf8_lossy(val)));
            }
        }
    }
    parts.join(", ")
}

fn time_to_string(tag: u8, v: &[u8]) -> String {
    let s = String::from_utf8_lossy(v);
    let (y, rest) = match tag {
        0x17 if s.len() >= 12 => {
            let yy: u32 = s[0..2].parse().unwrap_or(0);
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &s[2..])
        }
        0x18 if s.len() >= 14 => (s[0..4].parse().unwrap_or(0), &s[4..]),
        _ => return s.into_owned(),
    };
    format!(
        "{y:04}-{}-{} {}:{}:{} UTC",
        &rest[0..2],
        &rest[2..4],
        &rest[4..6],
        &rest[6..8],
        &rest[8..10]
    )
}

/// Describe a DER certificate. Fields that cannot be read are left empty;
/// the fingerprint is always present.
pub fn describe(der: &[u8]) -> CertInfo {
    let sha = sha256_hex(der);
    let display = sha
        .as_bytes()
        .chunks(2)
        .map(|c| String::from_utf8_lossy(c).to_ascii_uppercase())
        .collect::<Vec<_>>()
        .join(":");
    let mut info = CertInfo {
        sha256: sha,
        sha256_display: display,
        subject: String::new(),
        issuer: String::new(),
        names: Vec::new(),
        not_after: String::new(),
        self_signed: false,
    };
    let mut outer = Der::new(der);
    let Some((0x30, cert)) = outer.next() else {
        return info;
    };
    let Some((0x30, tbs)) = Der::new(cert).next() else {
        return info;
    };
    let mut t = Der::new(tbs);
    let mut item = t.next();
    if let Some((0xa0, _)) = item {
        item = t.next(); // version
    }
    // item = serial
    let _ = item;
    let _sig_alg = t.next();
    let issuer = t.next();
    let validity = t.next();
    let subject = t.next();
    let issuer_raw = issuer.map(|(_, v)| v);
    let subject_raw = subject.map(|(_, v)| v);
    if let Some(i) = issuer_raw {
        info.issuer = name_to_string(i);
    }
    if let Some(s) = subject_raw {
        info.subject = name_to_string(s);
    }
    info.self_signed = issuer_raw.is_some() && issuer_raw == subject_raw;
    if let Some((0x30, v)) = validity {
        let mut vv = Der::new(v);
        let _nb = vv.next();
        if let Some((tag, na)) = vv.next() {
            info.not_after = time_to_string(tag, na);
        }
    }
    let _spki = t.next();
    while let Some((tag, v)) = t.next() {
        if tag != 0xa3 {
            continue;
        }
        let Some((0x30, exts)) = Der::new(v).next() else {
            continue;
        };
        let mut e = Der::new(exts);
        while let Some((0x30, ext)) = e.next() {
            let mut f = Der::new(ext);
            let Some((0x06, oid)) = f.next() else {
                continue;
            };
            if oid != [0x55, 0x1d, 0x11] {
                continue;
            }
            let mut val = f.next();
            if let Some((0x01, _)) = val {
                val = f.next();
            }
            let Some((0x04, octets)) = val else { continue };
            let Some((0x30, names)) = Der::new(octets).next() else {
                continue;
            };
            let mut n = Der::new(names);
            while let Some((tag, v)) = n.next() {
                match tag {
                    0x82 => info.names.push(String::from_utf8_lossy(v).into_owned()),
                    0x87 if v.len() == 4 => info
                        .names
                        .push(format!("{}.{}.{}.{}", v[0], v[1], v[2], v[3])),
                    0x87 if v.len() == 16 => {
                        let mut a = [0u8; 16];
                        a.copy_from_slice(v);
                        info.names.push(std::net::Ipv6Addr::from(a).to_string())
                    }
                    _ => {}
                }
            }
        }
    }
    info
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn describes_rcgen_cert() {
        let mut params =
            rcgen::CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Bridge Test");
        params
            .distinguished_name
            .push(rcgen::DnType::OrganizationName, "PatchDrop");
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let info = describe(cert.der());
        assert_eq!(info.sha256, sha256_hex(cert.der()));
        assert_eq!(info.sha256.len(), 64);
        assert_eq!(info.sha256_display.len(), 64 + 31);
        assert!(info.subject.contains("CN=Bridge Test"), "{}", info.subject);
        assert!(info.subject.contains("O=PatchDrop"));
        assert!(info.self_signed);
        assert_eq!(info.names, vec!["localhost", "127.0.0.1"]);
        assert!(info.not_after.ends_with("UTC"), "{}", info.not_after);
    }

    #[test]
    fn garbage_is_safe() {
        let i = describe(&[0x30, 0x82, 0xff]);
        assert!(i.subject.is_empty());
        assert_eq!(normalize_fingerprint("AB:cd ef"), "abcdef");
    }
}
