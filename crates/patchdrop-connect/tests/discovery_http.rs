//! The discovery chain over real HTTP (ureq) against a tiny in-process server
//! standing in for the ISPDB, autoconfig and Autodiscover endpoints, plus a
//! fake resolver. Nothing touches the network.

use patchdrop_connect::discover::{DiscoveryUrls, Source};
use patchdrop_connect::dns::StaticResolver;
use patchdrop_connect::{discover, DiscoveryOptions, Security, UreqFetcher};
use std::sync::{Arc, Mutex};

struct Server {
    base: String,
    hits: Arc<Mutex<Vec<(String, String, String)>>>,
}

/// Serve `routes` (method, path+query) -> (status, body) on 127.0.0.1.
fn serve(routes: Vec<(&'static str, String, u16, String)>) -> Server {
    let srv = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let base = format!("http://{}", srv.server_addr().to_ip().unwrap());
    let hits = Arc::new(Mutex::new(Vec::new()));
    let h = hits.clone();
    std::thread::spawn(move || {
        for mut req in srv.incoming_requests() {
            let mut body = String::new();
            let _ = req.as_reader().read_to_string(&mut body);
            let method = req.method().to_string();
            let url = req.url().to_string();
            h.lock().unwrap().push((method.clone(), url.clone(), body));
            let found = routes.iter().find(|(m, u, _, _)| *m == method && *u == url);
            let resp = match found {
                Some((_, _, s, b)) => {
                    tiny_http::Response::from_string(b.clone()).with_status_code(*s)
                }
                None => tiny_http::Response::from_string("not found").with_status_code(404),
            };
            let _ = req.respond(resp);
        }
    });
    Server { base, hits }
}

fn urls(base: &str) -> DiscoveryUrls {
    DiscoveryUrls {
        ispdb: format!("{base}/ispdb/v1.1/"),
        autodiscover_v1: format!("{base}/adv1/"),
        site_override: Some(format!("{base}/site")),
    }
}

const CONFIG: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<clientConfig version="1.1">
  <emailProvider id="selfhost.example">
    <domain>selfhost.example</domain>
    <displayName>Selfhost Mail</displayName>
    <incomingServer type="imap">
      <hostname>mail.%EMAILDOMAIN%</hostname>
      <port>993</port>
      <socketType>SSL</socketType>
      <username>%EMAILLOCALPART%</username>
      <authentication>password-cleartext</authentication>
    </incomingServer>
    <outgoingServer type="smtp">
      <hostname>mail.%EMAILDOMAIN%</hostname>
      <port>587</port>
      <socketType>STARTTLS</socketType>
      <username>%EMAILLOCALPART%</username>
      <authentication>password-cleartext</authentication>
    </outgoingServer>
  </emailProvider>
</clientConfig>"#;

#[test]
fn ispdb_over_http() {
    let s = serve(vec![(
        "GET",
        "/ispdb/v1.1/selfhost.example".into(),
        200,
        CONFIG.into(),
    )]);
    let r = StaticResolver::new().with_mx("selfhost.example", 10, "mail.selfhost.example");
    let http = UreqFetcher::new();
    let mut o = DiscoveryOptions::new(&r, &http);
    o.urls = urls(&s.base);
    let d = discover("kees@selfhost.example", &o);
    let c = &d.candidates[0];
    assert_eq!(c.source, Source::Ispdb);
    assert_eq!(c.provider_name, "Selfhost Mail");
    assert_eq!(c.imap.as_ref().unwrap().host, "mail.selfhost.example");
    assert_eq!(c.smtp.as_ref().unwrap().security, Security::StartTls);
    assert_eq!(c.login.as_deref(), Some("kees"));
    // Only the domain went to the ISPDB; no further requests were needed.
    let hits = s.hits.lock().unwrap().clone();
    assert_eq!(hits.len(), 1);
    assert!(!hits[0].1.contains("kees"));
}

#[test]
fn domain_autoconfig_and_well_known_over_http() {
    let s = serve(vec![
        (
            "GET",
            "/site/autoconfig.own.example/mail/config-v1.1.xml?emailaddress=a%40own.example".into(),
            200,
            CONFIG.replace("selfhost", "own"),
        ),
        (
            "GET",
            "/site/wk.example/.well-known/autoconfig/mail/config-v1.1.xml".into(),
            200,
            CONFIG.replace("selfhost", "wk"),
        ),
    ]);
    let r = StaticResolver::new();
    let http = UreqFetcher::new();
    let mut o = DiscoveryOptions::new(&r, &http);
    o.urls = urls(&s.base);
    let d = discover("a@own.example", &o);
    assert_eq!(d.candidates[0].source, Source::Autoconfig);
    assert_eq!(
        d.candidates[0].imap.as_ref().unwrap().host,
        "mail.own.example"
    );
    let d = discover("a@wk.example", &o);
    assert_eq!(d.candidates[0].source, Source::WellKnownAutoconfig);
    assert_eq!(
        d.candidates[0].smtp.as_ref().unwrap().host,
        "mail.wk.example"
    );
}

#[test]
fn exchange_pox_over_http() {
    let pox_imap = r#"<?xml version="1.0" encoding="utf-8"?>
<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006">
  <Response xmlns="http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a">
    <Account>
      <AccountType>email</AccountType><Action>settings</Action>
      <Protocol><Type>EXCH</Type><Server>ex01.corp.example</Server></Protocol>
      <Protocol><Type>IMAP</Type><Server>imap.corp.example</Server><Port>993</Port><SSL>on</SSL></Protocol>
      <Protocol><Type>SMTP</Type><Server>smtp.corp.example</Server><Port>587</Port><Encryption>TLS</Encryption></Protocol>
    </Account>
  </Response>
</Autodiscover>"#;
    let pox_exch_only = r#"<?xml version="1.0" encoding="utf-8"?>
<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006">
  <Response xmlns="http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a">
    <Account><Action>settings</Action><Protocol><Type>EXCH</Type><Server>ex01</Server></Protocol></Account>
  </Response>
</Autodiscover>"#;
    let s = serve(vec![
        (
            "POST",
            "/site/autodiscover.corp.example/autodiscover/autodiscover.xml".into(),
            200,
            pox_imap.into(),
        ),
        (
            "POST",
            "/site/autodiscover.locked.example/autodiscover/autodiscover.xml".into(),
            200,
            pox_exch_only.into(),
        ),
    ]);
    let r = StaticResolver::new();
    let http = UreqFetcher::new();
    let mut o = DiscoveryOptions::new(&r, &http);
    o.urls = urls(&s.base);

    let d = discover("p@corp.example", &o);
    let c = &d.candidates[0];
    assert_eq!(c.source, Source::AutodiscoverPox);
    assert_eq!(c.imap.as_ref().unwrap().security, Security::ImplicitTls);
    assert_eq!(c.smtp.as_ref().unwrap().security, Security::StartTls);
    let posted = s
        .hits
        .lock()
        .unwrap()
        .iter()
        .find(|h| h.0 == "POST")
        .unwrap()
        .2
        .clone();
    assert!(posted.contains("<EMailAddress>p@corp.example</EMailAddress>"));

    let d = discover("p@locked.example", &o);
    assert!(d.needs_graph);
    assert!(d.candidates[0].needs_graph);
    assert!(d.candidates[0].notes[0].contains("doesn't offer IMAP or SMTP"));
}

#[test]
fn nothing_published_falls_back_to_guess_with_hints() {
    let s = serve(vec![]);
    let r = StaticResolver::new().with_mx("quiet.example", 10, "mx.quiet.example");
    let http = UreqFetcher::new();
    let mut o = DiscoveryOptions::new(&r, &http);
    o.urls = urls(&s.base);
    let d = discover("x@quiet.example", &o);
    assert_eq!(d.candidates.len(), 1);
    assert_eq!(d.candidates[0].source, Source::Guess);
    assert!(d.log.iter().any(|l| l.outcome.contains("HTTP 404")));
    assert!(d.manual_hints.iter().any(|(k, _)| k == "smtp_security"));
}
