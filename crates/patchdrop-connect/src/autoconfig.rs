//! Parsers for Mozilla autoconfig (clientConfig v1.1) and Microsoft
//! Autodiscover POX responses.

use crate::model::{Endpoint, Security};

/// One server from a config document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ServerEntry {
    pub endpoint: Endpoint,
    /// User name with placeholders filled in.
    pub username: Option<String>,
    /// Authentication values as listed (`password-cleartext`, `OAuth2`, ...).
    pub auth: Vec<String>,
}

/// A parsed config document.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ParsedConfig {
    pub display_name: Option<String>,
    pub imap: Vec<ServerEntry>,
    pub smtp: Vec<ServerEntry>,
    /// Autodiscover only: Exchange (EXCH/EXPR/MAPI) is offered.
    pub exchange: bool,
    /// Autodiscover only: redirect to another address.
    pub redirect_addr: Option<String>,
}

/// Fill `%EMAILADDRESS%`, `%EMAILLOCALPART%` and `%EMAILDOMAIN%`.
pub(crate) fn fill(template: &str, email: &str) -> String {
    let local = crate::local_part_of(email).unwrap_or_default();
    let domain = crate::domain_of(email).unwrap_or_default();
    template
        .replace("%EMAILADDRESS%", email)
        .replace("%EMAILLOCALPART%", &local)
        .replace("%EMAILDOMAIN%", &domain)
}

fn child_text<'a>(n: roxmltree::Node<'a, 'a>, name: &str) -> Option<&'a str> {
    n.children()
        .find(|c| c.is_element() && c.tag_name().name().eq_ignore_ascii_case(name))
        .and_then(|c| c.text())
        .map(|t| t.trim())
        .filter(|t| !t.is_empty())
}

fn security_from(socket: &str) -> Option<Security> {
    match socket.trim().to_ascii_uppercase().as_str() {
        "SSL" | "TLS" => Some(Security::ImplicitTls),
        "STARTTLS" => Some(Security::StartTls),
        "PLAIN" => Some(Security::Plain),
        _ => None,
    }
}

/// Parse a Mozilla `clientConfig` document. Only IMAP and SMTP servers are
/// kept; POP3/JMAP/EWS entries are ignored. Entries with an unknown socket
/// type or a bad port are skipped.
pub(crate) fn parse_mozilla(xml: &str, email: &str) -> Result<ParsedConfig, String> {
    let doc = roxmltree::Document::parse_with_options(
        xml,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            ..Default::default()
        },
    )
    .map_err(|e| format!("not valid XML: {e}"))?;
    let root = doc.root_element();
    if !root.tag_name().name().eq_ignore_ascii_case("clientConfig") {
        return Err(format!(
            "unexpected root element <{}>",
            root.tag_name().name()
        ));
    }
    let mut out = ParsedConfig::default();
    let Some(provider) = root
        .children()
        .find(|c| c.is_element() && c.tag_name().name() == "emailProvider")
    else {
        return Err("no <emailProvider>".into());
    };
    out.display_name = child_text(provider, "displayName").map(|s| s.to_string());
    for srv in provider.children().filter(|c| c.is_element()) {
        let tag = srv.tag_name().name();
        let ty = srv.attribute("type").unwrap_or("").to_ascii_lowercase();
        let list = match (tag, ty.as_str()) {
            ("incomingServer", "imap") => &mut out.imap,
            ("outgoingServer", "smtp") => &mut out.smtp,
            _ => continue,
        };
        let (Some(host), Some(port), Some(sec)) = (
            child_text(srv, "hostname"),
            child_text(srv, "port").and_then(|p| p.parse::<u16>().ok()),
            child_text(srv, "socketType").and_then(security_from),
        ) else {
            continue;
        };
        if port == 0 {
            continue;
        }
        let auth = srv
            .children()
            .filter(|c| c.is_element() && c.tag_name().name() == "authentication")
            .filter_map(|c| c.text().map(|t| t.trim().to_string()))
            .collect();
        list.push(ServerEntry {
            endpoint: Endpoint::new(fill(host, email).to_ascii_lowercase(), port, sec),
            username: child_text(srv, "username").map(|u| fill(u, email)),
            auth,
        });
    }
    if out.imap.is_empty() && out.smtp.is_empty() {
        return Err("no usable IMAP or SMTP server in the config".into());
    }
    Ok(out)
}

/// The POX request body for Exchange Autodiscover.
pub(crate) fn pox_request(email: &str) -> String {
    let esc = email
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<Autodiscover xmlns=\"http://schemas.microsoft.com/exchange/autodiscover/outlook/requestschema/2006\">\n  <Request>\n    <EMailAddress>{esc}</EMailAddress>\n    <AcceptableResponseSchema>http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a</AcceptableResponseSchema>\n  </Request>\n</Autodiscover>\n"
    )
}

/// Parse an Autodiscover POX response (outlook responseschema 2006a).
pub(crate) fn parse_pox(xml: &str, email: &str) -> Result<ParsedConfig, String> {
    let doc = roxmltree::Document::parse_with_options(
        xml,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            ..Default::default()
        },
    )
    .map_err(|e| format!("not valid XML: {e}"))?;
    let root = doc.root_element();
    if root.tag_name().name() != "Autodiscover" {
        return Err(format!(
            "unexpected root element <{}>",
            root.tag_name().name()
        ));
    }
    let mut out = ParsedConfig::default();
    let Some(account) = root
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "Account")
    else {
        if root.descendants().any(|n| n.tag_name().name() == "Error") {
            return Err("Autodiscover returned an error".into());
        }
        return Err("no <Account> in the Autodiscover response".into());
    };
    if child_text(account, "Action") == Some("redirectAddr") {
        out.redirect_addr = child_text(account, "RedirectAddr").map(|s| s.to_string());
        return Ok(out);
    }
    for p in account
        .children()
        .filter(|c| c.is_element() && c.tag_name().name() == "Protocol")
    {
        let ty = child_text(p, "Type").unwrap_or("").to_ascii_uppercase();
        if matches!(ty.as_str(), "EXCH" | "EXPR" | "EXHTTP" | "MAPI" | "WEB") {
            out.exchange = true;
            continue;
        }
        let list = match ty.as_str() {
            "IMAP" => &mut out.imap,
            "SMTP" => &mut out.smtp,
            _ => continue,
        };
        let (Some(host), Some(port)) = (
            child_text(p, "Server"),
            child_text(p, "Port").and_then(|x| x.parse::<u16>().ok()),
        ) else {
            continue;
        };
        let ssl_on = child_text(p, "SSL")
            .map(|s| !s.eq_ignore_ascii_case("off"))
            .unwrap_or(true);
        let sec = match child_text(p, "Encryption").map(|e| e.to_ascii_uppercase()) {
            Some(e) if e == "SSL" => Security::ImplicitTls,
            Some(e) if e == "TLS" => Security::StartTls,
            Some(e) if e == "NONE" => Security::Plain,
            _ if !ssl_on => Security::Plain,
            // "SSL on" without Encryption: implicit TLS on the well-known
            // implicit ports, STARTTLS elsewhere.
            _ if matches!(port, 993 | 465) => Security::ImplicitTls,
            _ => Security::StartTls,
        };
        list.push(ServerEntry {
            endpoint: Endpoint::new(host.to_ascii_lowercase(), port, sec),
            username: child_text(p, "LoginName")
                .map(|s| s.to_string())
                .or_else(|| Some(email.to_string())),
            auth: vec!["password-cleartext".into()],
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ICLOUD: &str = r#"<?xml version="1.0"?>
<clientConfig version="1.1">
  <emailProvider id="icloud.com">
    <domain>icloud.com</domain>
    <displayName>iCloud</displayName>
    <incomingServer type="pop3"><hostname>pop.example</hostname><port>995</port><socketType>SSL</socketType></incomingServer>
    <incomingServer type="imap">
      <hostname>imap.mail.me.com</hostname><port>993</port><socketType>SSL</socketType>
      <username>%EMAILLOCALPART%</username><authentication>password-cleartext</authentication>
    </incomingServer>
    <outgoingServer type="smtp">
      <hostname>smtp.%EMAILDOMAIN%</hostname><port>587</port><socketType>STARTTLS</socketType>
      <username>%EMAILADDRESS%</username><authentication>password-cleartext</authentication>
      <authentication>OAuth2</authentication>
    </outgoingServer>
    <outgoingServer type="smtp"><hostname>bad.example</hostname><port>x</port><socketType>SSL</socketType></outgoingServer>
  </emailProvider>
</clientConfig>"#;

    #[test]
    fn mozilla_placeholders_and_socket_types() {
        let c = parse_mozilla(ICLOUD, "jane@icloud.com").unwrap();
        assert_eq!(c.display_name.as_deref(), Some("iCloud"));
        assert_eq!(c.imap.len(), 1);
        assert_eq!(
            c.imap[0].endpoint,
            Endpoint::new("imap.mail.me.com", 993, Security::ImplicitTls)
        );
        assert_eq!(c.imap[0].username.as_deref(), Some("jane"));
        assert_eq!(c.smtp.len(), 1, "bad port entry skipped");
        assert_eq!(c.smtp[0].endpoint.host, "smtp.icloud.com");
        assert_eq!(c.smtp[0].endpoint.security, Security::StartTls);
        assert_eq!(c.smtp[0].username.as_deref(), Some("jane@icloud.com"));
        assert_eq!(c.smtp[0].auth, vec!["password-cleartext", "OAuth2"]);
    }

    #[test]
    fn mozilla_rejects_garbage_and_dtd() {
        assert!(parse_mozilla("<html>nope</html>", "a@b.c").is_err());
        assert!(parse_mozilla("not xml", "a@b.c").is_err());
        let dtd = "<?xml version=\"1.0\"?><!DOCTYPE x [<!ENTITY a \"b\">]><clientConfig/>";
        assert!(parse_mozilla(dtd, "a@b.c").is_err());
    }

    #[test]
    fn pox_parsing() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006">
 <Response xmlns="http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a">
  <Account><AccountType>email</AccountType><Action>settings</Action>
   <Protocol><Type>EXCH</Type><Server>ex.example.org</Server></Protocol>
   <Protocol><Type>IMAP</Type><Server>Mail.Example.org</Server><Port>993</Port><SSL>on</SSL></Protocol>
   <Protocol><Type>SMTP</Type><Server>mail.example.org</Server><Port>587</Port><Encryption>TLS</Encryption><LoginName>jdoe</LoginName></Protocol>
  </Account>
 </Response>
</Autodiscover>"#;
        let c = parse_pox(xml, "jane@example.org").unwrap();
        assert!(c.exchange);
        assert_eq!(
            c.imap[0].endpoint,
            Endpoint::new("mail.example.org", 993, Security::ImplicitTls)
        );
        assert_eq!(c.smtp[0].endpoint.security, Security::StartTls);
        assert_eq!(c.smtp[0].username.as_deref(), Some("jdoe"));
        assert!(pox_request("a<b@c").contains("a&lt;b@c"));
    }
}
