import * as React from "react";
import { CheckCircle2, ExternalLink, KeyRound, Mail, Plus, Search, ShieldAlert, ShieldCheck, Trash2, XCircle } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input, Label } from "@/components/ui/input";
import { Spinner, useToast } from "@/components/common";
import { errorText } from "@/lib/api";
import { mailApi } from "@/lib/mailApi";
import type { AccountSetup, AuthKind, Deliverability, Discovery, Endpoint, MailAccount, ProbeReport, Security, SendAs } from "@/lib/mailTypes";
import { cn } from "@/lib/utils";

const SECURITY_LABEL: Record<Security, string> = {
  implicit_tls: "TLS (SSL)",
  start_tls: "STARTTLS",
  plain: "None (this computer only)",
};

const AUTH_LABEL: Record<AuthKind, string> = {
  app_password: "App password",
  password: "Password",
  oauth2: "Sign in with the provider",
  bridge: "Bridge password",
  jmap: "API token",
};

function aliasKind(email: string, login: string): SendAs["kind"] {
  if (email.toLowerCase() === login.toLowerCase()) return "primary";
  if (email.split("@")[0].includes("+")) return "plus_address";
  if (email.split("@")[1] !== login.split("@")[1]) return "custom_domain";
  return "alias";
}

function EndpointFields({ id, label, value, onChange }: { id: string; label: string; value: Endpoint; onChange: (e: Endpoint) => void }) {
  return (
    <fieldset className="grid gap-2 sm:grid-cols-[1fr_6rem_10rem]">
      <legend className="mb-1 text-sm font-medium">{label}</legend>
      <div className="flex flex-col gap-1">
        <Label htmlFor={`${id}-host`}>Server</Label>
        <Input id={`${id}-host`} value={value.host} onChange={(e) => onChange({ ...value, host: e.target.value.trim() })} placeholder={id === "imap" ? "imap.example.org" : "smtp.example.org"} />
      </div>
      <div className="flex flex-col gap-1">
        <Label htmlFor={`${id}-port`}>Port</Label>
        <Input id={`${id}-port`} inputMode="numeric" value={String(value.port || "")} onChange={(e) => onChange({ ...value, port: Number(e.target.value.replace(/\D/g, "")) || 0 })} />
      </div>
      <div className="flex flex-col gap-1">
        <Label htmlFor={`${id}-sec`}>Encryption</Label>
        <select id={`${id}-sec`} className="h-9 rounded-md border bg-background px-2 text-sm" value={value.security} onChange={(e) => onChange({ ...value, security: e.target.value as Security })}>
          {(Object.keys(SECURITY_LABEL) as Security[]).map((s) => <option key={s} value={s}>{SECURITY_LABEL[s]}</option>)}
        </select>
      </div>
    </fieldset>
  );
}

function ProbeView({ reports }: { reports: ProbeReport[] }) {
  return (
    <div className="grid gap-3 sm:grid-cols-2" data-testid="probe-report">
      {reports.map((r) => (
        <div key={r.service} className="rounded-lg border p-3">
          <div className="mb-2 flex items-center gap-2 text-sm font-medium">
            {r.ok ? <CheckCircle2 className="size-4 text-success" aria-hidden /> : <XCircle className="size-4 text-destructive" aria-hidden />}
            {r.service === "imap" ? "Reading mail (IMAP)" : "Sending mail (SMTP)"}
          </div>
          <ol className="flex flex-col gap-1 text-sm">
            {r.steps.map((s, i) => (
              <li key={i} className={cn("flex items-start gap-1.5", !s.ok && "text-destructive")}>
                <span aria-hidden>{s.ok ? "✓" : "✗"}</span>
                <span>
                  {s.message}
                  {s.detail && (
                    <details className="text-xs text-muted-foreground">
                      <summary className="cursor-pointer">Details</summary>
                      <code>{s.detail}</code>
                    </details>
                  )}
                </span>
              </li>
            ))}
          </ol>
        </div>
      ))}
    </div>
  );
}

function DeliverabilityView({ d }: { d: Deliverability }) {
  return (
    <div className="flex flex-col gap-2 rounded-lg border p-3 text-sm" data-testid="deliverability">
      <div className="flex items-center gap-2 font-medium">
        {d.verdict === "good" ? <ShieldCheck className="size-4 text-success" aria-hidden /> : <ShieldAlert className="size-4 text-warning" aria-hidden />}
        How kernel lists will see mail from {d.domain}
      </div>
      <ul className="flex flex-col gap-1">
        {d.checks.map((c) => (
          <li key={c.name} className="flex items-start gap-2">
            <Badge className="mt-0.5 shrink-0" variant={c.verdict === "good" ? "success" : c.verdict === "warn" ? "warning" : "destructive"}>{c.name}</Badge>
            <span>{c.message}</span>
          </li>
        ))}
      </ul>
      {d.lists.map((l) => <p key={l} className="text-muted-foreground">{l}</p>)}
    </div>
  );
}

/** Link any mail account: autodiscovery, every auth method, send-as identities, human diagnostics. */
export function LinkAccount({ defaultName, defaultEmail, onLinked, onUseRelay }: { defaultName: string; defaultEmail: string; onLinked: (a: MailAccount) => void; onUseRelay?: () => void }) {
  const toast = useToast();
  const [name, setName] = React.useState(defaultName);
  const [email, setEmail] = React.useState(defaultEmail);
  const [disc, setDisc] = React.useState<Discovery | null>(null);
  const [deliv, setDeliv] = React.useState<Deliverability | null>(null);
  const [setup, setSetup] = React.useState<AccountSetup | null>(null);
  const [secret, setSecret] = React.useState("");
  const [reports, setReports] = React.useState<ProbeReport[] | null>(null);
  const [trustTick, setTrustTick] = React.useState(false);
  const [extra, setExtra] = React.useState("");
  const [busy, setBusy] = React.useState<string | null>(null);

  const validEmail = /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email);

  const find = async () => {
    setBusy("Looking up your mail settings…");
    setReports(null);
    try {
      const [d, dl] = await Promise.all([mailApi.discover(email), mailApi.deliverability(email).catch(() => null)]);
      setDisc(d);
      setDeliv(dl);
      const c = d.candidates[0];
      const blank: Endpoint = { host: "", port: 0, security: "implicit_tls" };
      setSetup({
        email,
        name,
        login: c?.login ?? (d.provider?.login_differs ? "" : email),
        imap: c?.imap ?? { ...blank, port: 993 },
        smtp: c?.smtp ?? { ...blank, port: 587, security: "start_tls" },
        auth: c?.auth.find((a) => a !== "oauth2" || d.provider?.oauth_available) ?? "password",
        provider: d.provider?.id ?? "custom",
        identities: [{ name, email, kind: "primary" }],
      });
    } catch (e) {
      toast(errorText(e), "error");
    } finally {
      setBusy(null);
    }
  };

  const withIdentities = (s: AccountSetup): AccountSetup => ({
    ...s,
    name,
    identities: s.identities.map((i) => ({ ...i, name, kind: aliasKind(i.email, s.login || email) })),
  });

  const applyReports = (reps: ProbeReport[], base: AccountSetup) => {
    setReports(reps);
    if (reps.every((r) => r.ok)) {
      const accepted = reps.find((r) => r.accepted_login)?.accepted_login;
      if (accepted && accepted !== base.login) {
        setSetup((cur) => (cur ? { ...cur, login: accepted } : cur));
      }
    }
  };

  const test = async () => {
    if (!setup) return;
    setBusy("Testing the connection (nothing is sent)…");
    try {
      applyReports(await mailApi.probe(withIdentities(setup), secret), setup);
    } catch (e) {
      toast(errorText(e), "error");
    } finally {
      setBusy(null);
    }
  };

  const untrusted = reports?.find((r) => r.untrusted_cert);
  const allOk = !!reports && reports.every((r) => r.ok);
  const p = disc?.provider;

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2"><Mail className="size-5" aria-hidden /> Link a mail account</CardTitle>
        <CardDescription>
          Works with any provider: Gmail, Outlook, iCloud (including custom domains and aliases), Fastmail, Proton (through Bridge), your company's server or your own. Passwords stay in your computer's keychain.
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-5">
        <div className="grid gap-3 sm:grid-cols-2">
          <div className="flex flex-col gap-1">
            <Label htmlFor="la-name">Your name</Label>
            <Input id="la-name" value={name} onChange={(e) => setName(e.target.value)} autoComplete="name" />
          </div>
          <div className="flex flex-col gap-1">
            <Label htmlFor="la-email">Address you send from</Label>
            <Input id="la-email" type="email" value={email} onChange={(e) => setEmail(e.target.value.trim())} autoComplete="email" placeholder="you@example.org" />
            <span className="text-xs text-muted-foreground">Your patches and sign-off use this address. It can be an alias or a custom domain.</span>
          </div>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button disabled={!validEmail || name.trim().length < 2 || !!busy} onClick={find} data-testid="la-find"><Search aria-hidden /> Find my settings</Button>
          {onUseRelay && (
            <Button variant="ghost" onClick={onUseRelay}>No working email? Use the kernel.org web relay</Button>
          )}
        </div>

        {busy && <Spinner label={busy} />}

        {disc && setup && (
          <div className="flex flex-col gap-4" data-testid="la-setup">
            <div className="rounded-lg border bg-muted/30 p-3 text-sm">
              <div className="font-medium">{p ? p.name : "Your own mail server"}</div>
              {p && <p data-testid="la-hint">{p.hint}</p>}
              <ul className="mt-1 list-disc pl-5 text-muted-foreground">
                {disc.steps.map((s) => <li key={s}>{s}</li>)}
              </ul>
              {disc.needs_graph && <p className="mt-1 text-warning">Your organisation has switched off IMAP/SMTP. Ask your admin to allow it for your account, or use the kernel.org web relay for patches.</p>}
            </div>

            {(p?.login_differs || !p) && (
              <div className="flex flex-col gap-1">
                <Label htmlFor="la-login">{p?.id === "icloud" ? "Your primary iCloud address (the one you sign in with)" : "Sign-in name"}</Label>
                <Input id="la-login" value={setup.login} onChange={(e) => setSetup({ ...setup, login: e.target.value.trim() })} placeholder={p?.id === "icloud" ? "name@icloud.com" : email} autoComplete="username" />
                {p?.id === "icloud" && <span className="text-xs text-muted-foreground">iCloud signs in with this address but sends as {email}.</span>}
                {p?.id === "icloud" &&
                  setup.login.includes("@") &&
                  !["icloud.com", "me.com", "mac.com"].includes(setup.login.split("@").pop()?.toLowerCase() ?? "") && (
                    <p
                      role="alert"
                      data-testid="icloud-login-warning"
                      className="mt-1 rounded-md border border-warning/40 bg-warning/10 px-2.5 py-2 text-xs text-foreground"
                    >
                      iCloud Mail signs in with your @icloud.com address (Settings &gt; Apple Account &gt; iCloud &gt; iCloud Mail on a Mac/iPhone shows it), not your Apple ID email.
                    </p>
                  )}
              </div>
            )}

            {p && p.auth.length > 1 && (
              <div role="radiogroup" aria-label="How to sign in" className="flex flex-wrap gap-2">
                {p.auth.map((a) => {
                  const off = a === "oauth2" && !p.oauth_available;
                  return (
                    <Button key={a} variant={setup.auth === a ? "default" : "outline"} size="sm" role="radio" aria-checked={setup.auth === a} disabled={off} title={off ? (p.oauth_unavailable_reason ?? "") : undefined} onClick={() => setSetup({ ...setup, auth: a })}>
                      {AUTH_LABEL[a]}
                    </Button>
                  );
                })}
              </div>
            )}
            {p && p.auth.includes("oauth2") && !p.oauth_available && p.oauth_unavailable_reason && <p className="text-xs text-muted-foreground">{p.oauth_unavailable_reason}</p>}

            {setup.auth !== "oauth2" && (
              <div className="flex flex-col gap-1">
                <Label htmlFor="la-secret">{AUTH_LABEL[setup.auth]}</Label>
                <Input id="la-secret" type="password" value={secret} onChange={(e) => setSecret(e.target.value)} autoComplete="off" />
                {p?.app_password_url && (
                  <a className="inline-flex items-center gap-1 text-xs text-primary hover:underline" href={p.app_password_url} target="_blank" rel="noreferrer">
                    <KeyRound className="size-3" aria-hidden /> Create an app password <ExternalLink className="size-3" aria-hidden />
                  </a>
                )}
              </div>
            )}

            <details open={!disc.candidates.length} className="rounded-lg border p-3">
              <summary className="cursor-pointer text-sm font-medium">{disc.candidates.length ? "Server settings (found for you)" : "Server settings"}</summary>
              <div className="mt-3 flex flex-col gap-3">
                {!disc.candidates.length && <p className="text-sm text-muted-foreground">Your provider's help pages list these as "IMAP" and "SMTP" (or "outgoing mail") settings. Port 993 with TLS and 587 with STARTTLS are the usual ones.</p>}
                <EndpointFields id="imap" label="Incoming mail (IMAP)" value={setup.imap} onChange={(imap) => setSetup({ ...setup, imap })} />
                <EndpointFields id="smtp" label="Outgoing mail (SMTP)" value={setup.smtp} onChange={(smtp) => setSetup({ ...setup, smtp })} />
              </div>
            </details>

            <div className="flex flex-col gap-2">
              <span className="text-sm font-medium">Addresses you send from</span>
              <ul className="flex flex-wrap gap-2" aria-label="Send-as addresses">
                {setup.identities.map((i) => (
                  <li key={i.email}>
                    <Badge variant="outline">
                      {i.email}
                      {setup.identities.length > 1 && (
                        <button type="button" aria-label={`Remove ${i.email}`} className="cursor-pointer" onClick={() => setSetup({ ...setup, identities: setup.identities.filter((x) => x.email !== i.email) })}>
                          <Trash2 aria-hidden />
                        </button>
                      )}
                    </Badge>
                  </li>
                ))}
              </ul>
              <div className="flex gap-2">
                <label htmlFor="la-extra" className="sr-only">Another address you send from</label>
                <Input id="la-extra" type="email" value={extra} onChange={(e) => setExtra(e.target.value.trim())} placeholder="another alias, custom-domain or plus address" />
                <Button
                  variant="outline"
                  disabled={!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(extra)}
                  onClick={() => {
                    setSetup({ ...setup, identities: [...setup.identities.filter((x) => x.email !== extra), { name, email: extra, kind: "alias" }] });
                    setExtra("");
                  }}
                >
                  <Plus aria-hidden /> Add
                </Button>
              </div>
            </div>

            <div className="flex flex-wrap gap-2">
              <Button
                data-testid="la-test"
                disabled={!!busy || !setup.login || (!secret && setup.auth !== "oauth2") || !setup.imap.host || !setup.smtp.host}
                onClick={test}
              >
                Test connection
              </Button>
              {setup.auth === "oauth2" && (
                <Button
                  variant="outline"
                  onClick={async () => {
                    try {
                      setSetup(await mailApi.oauthStart(email, setup.provider));
                    } catch (e) {
                      toast(errorText(e), "error");
                    }
                  }}
                >
                  Sign in in your browser
                </Button>
              )}
            </div>

            {reports && <ProbeView reports={reports} />}

            {untrusted?.untrusted_cert && (
              <div className="flex flex-col gap-2 rounded-lg border border-warning/50 bg-warning/5 p-3 text-sm" data-testid="trust-prompt">
                <div className="font-medium">This server's certificate isn't from a known authority.</div>
                <p>That's normal for your own server or Proton Mail Bridge, and a warning sign anywhere else. Compare the fingerprint with the one your server shows before trusting it.</p>
                <code className="break-all text-xs">{untrusted.untrusted_cert.display || untrusted.untrusted_cert.sha256}</code>
                <span className="text-xs text-muted-foreground">Issued to {untrusted.untrusted_cert.subject} by {untrusted.untrusted_cert.issuer}</span>
                <label className="flex items-center gap-2">
                  <input type="checkbox" className="size-4 accent-primary" checked={trustTick} onChange={(e) => setTrustTick(e.target.checked)} />
                  This is my server and the fingerprint matches
                </label>
                <Button
                  size="sm"
                  variant="outline"
                  disabled={!trustTick}
                  onClick={async () => {
                    const s = await mailApi.trustCert(setup, untrusted.service, untrusted.untrusted_cert!.sha256);
                    setSetup(s);
                    setTrustTick(false);
                    applyReports(await mailApi.probe(withIdentities(s), secret), s);
                  }}
                >
                  Trust this certificate and test again
                </Button>
              </div>
            )}

            {deliv && <DeliverabilityView d={deliv} />}

            <div className="flex justify-end">
              <Button
                data-testid="la-save"
                disabled={!allOk || !!busy}
                onClick={async () => {
                  try {
                    const a = await mailApi.saveAccount(withIdentities(setup), secret);
                    setSecret("");
                    toast(`Linked ${a.login}. Sending as ${a.default_from}.`);
                    onLinked(a);
                  } catch (e) {
                    toast(errorText(e), "error");
                  }
                }}
              >
                <CheckCircle2 aria-hidden /> Link account
              </Button>
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
