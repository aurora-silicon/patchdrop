import * as React from "react";
import { CheckCircle2, CircleAlert, PenLine, ScrollText, UserRound } from "lucide-react";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Spinner, useToast } from "@/components/common";
import { api, errorText } from "@/lib/api";
import { DCO_SUMMARY, DCO_TEXT, DCO_VERSION } from "@/lib/dco";
import type { DcoStatus, PatchDco, Submission } from "@/lib/types";

const emailOf = (a: string) => (a.match(/<([^>]+)>/)?.[1] ?? a).trim().toLowerCase();

/** The core computes this in preflight; this fallback only covers data from older versions. */
export function dcoStatusOf(sub: Submission, signer: { name: string; email: string }): DcoStatus {
  if (sub.preflight?.dco) return sub.preflight.dco;
  const me = signer.email.trim().toLowerCase();
  const patches: PatchDco[] = sub.patches.map((p) => {
    const sobs = p.signed_off_by.map(emailOf);
    const author = emailOf(p.author);
    const sender_signed = !!me && sobs.includes(me);
    const author_differs = !!author && author !== me;
    const author_signed = !author || sobs.includes(author);
    return {
      index: p.index,
      title: p.title,
      author: p.author,
      signoffs: p.signed_off_by,
      sender_signed,
      author_signed,
      author_differs,
      sender_last: !sobs.length || sobs[sobs.length - 1] === me,
      state: author_differs && !author_signed ? "author_unsigned" : sender_signed ? "signed" : "missing",
    };
  });
  return {
    dco_version: DCO_VERSION,
    signer: `${signer.name} <${signer.email}>`,
    signoff_line: `Signed-off-by: ${signer.name} <${signer.email}>`,
    version: sub.version,
    certified: false,
    certification: null,
    patches,
  };
}

function PatchPills({ p }: { p: PatchDco }) {
  return (
    <span className="flex flex-wrap items-center gap-1.5">
      {p.state === "signed" && <Badge variant="success">Signed</Badge>}
      {p.state === "missing" && (
        <Badge variant="outline" className="border-warning">
          <CircleAlert className="text-warning" aria-hidden /> Sign-off missing
        </Badge>
      )}
      {p.state === "author_unsigned" && <Badge variant="destructive">Author hasn't signed off</Badge>}
      {p.author_differs && (
        <Badge variant="outline" title="You are sending someone else's patch; they stay the author.">
          <UserRound aria-hidden /> From: {p.author} will be kept
        </Badge>
      )}
    </span>
  );
}

/**
 * The Sign-off (DCO) step. A human reads the Developer Certificate of Origin,
 * ticks the box and clicks Certify; only then does PatchDrop add their
 * Signed-off-by. Every new version (v2, v3, ...) starts unticked again.
 */
export function DcoStep({ sub, signer, onChange }: { sub: Submission; signer: { name: string; email: string }; onChange: (s: Submission) => void }) {
  const toast = useToast();
  const [ticked, setTicked] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  React.useEffect(() => setTicked(false), [sub.id, sub.version]);
  const st = dcoStatusOf(sub, signer);
  const missing = st.patches.filter((p) => p.state === "missing").length;
  const blocked = st.patches.some((p) => p.state === "author_unsigned");
  const noIdentity = !signer.name.trim() || !signer.email.trim();
  const multi = sub.patches.length > 1;
  const id = `dco-${sub.id}`;

  const certify = async () => {
    setBusy(true);
    try {
      onChange(await api.certifyDco(sub.id, { version: sub.version, dco_version: DCO_VERSION, certified: true }));
      toast(missing ? `Signed off on ${missing} patch${missing === 1 ? "" : "es"}.` : "DCO certified.");
    } catch (e) {
      toast(errorText(e), "error");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card data-testid="dco-step">
      <CardHeader className="pb-3">
        <CardTitle className="flex items-center gap-2 text-sm [&_svg]:size-4 [&_svg]:text-muted-foreground">
          <ScrollText aria-hidden /> <span id={`${id}-title`}>Sign-off (DCO)</span>
        </CardTitle>
        <CardDescription>
          Your Signed-off-by line says you have the right to send {multi ? "these patches" : "this patch"}. Read the Developer Certificate of Origin and confirm it yourself{sub.version > 1 ? `; each new version needs a fresh sign-off (this is v${sub.version})` : ""}.
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <div className="grid gap-4 md:grid-cols-2">
          <div
            role="region"
            aria-label={`Developer Certificate of Origin ${DCO_VERSION} (full text)`}
            tabIndex={0}
            className="max-h-56 overflow-y-auto rounded-lg border bg-muted/30 p-3 focus-visible:outline-2 focus-visible:outline-ring"
            data-testid="dco-text"
          >
            <pre className="font-mono text-[12px] whitespace-pre-wrap">{DCO_TEXT}</pre>
          </div>
          <div className="flex flex-col gap-2 text-sm">
            <div className="font-medium">In plain English, you confirm one of (a), (b) or (c), and (d):</div>
            <ul className="flex flex-col gap-1.5 text-muted-foreground" aria-label="Plain-English summary">
              {DCO_SUMMARY.map((l) => (
                <li key={l}>{l}</li>
              ))}
            </ul>
          </div>
        </div>

        <div className="flex flex-col gap-1 text-sm">
          <span className="text-muted-foreground">PatchDrop adds this line, from your email identity, to every patch that doesn't have it yet (at the end, after any other sign-offs):</span>
          <code className="w-fit rounded bg-muted px-2 py-1 font-mono text-xs" data-testid="dco-signoff-line">{st.signoff_line}</code>
        </div>

        <ul className="flex flex-col divide-y rounded-lg border text-sm" aria-label="Sign-off status per patch">
          {st.patches.map((p) => (
            <li key={p.index} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2" data-testid="dco-patch">
              <span className="min-w-0 flex-1 truncate">
                {multi && <span className="mr-2 text-xs text-muted-foreground">{p.index}/{sub.patches.length}</span>}
                {p.title}
              </span>
              <PatchPills p={p} />
            </li>
          ))}
        </ul>

        {st.certified && st.certification ? (
          <div className="flex items-center gap-2 text-sm font-medium text-success" role="status" data-testid="dco-certified">
            <CheckCircle2 className="size-5" aria-hidden />
            Certified for v{st.certification.version} by {st.certification.name} &lt;{st.certification.email}&gt;
            {st.certification.certified_at ? ` on ${new Date(st.certification.certified_at * 1000).toLocaleString()}` : ""}.
          </div>
        ) : (
          <div className="flex flex-col gap-3 rounded-lg border border-primary/30 bg-primary/5 p-3">
            <div className="flex items-start gap-2.5">
              <input
                id={`${id}-tick`}
                type="checkbox"
                className="mt-0.5 size-4 shrink-0 accent-[var(--primary)]"
                checked={ticked}
                disabled={busy || blocked || noIdentity}
                onChange={(e) => setTicked(e.target.checked)}
                aria-describedby={`${id}-hint`}
                data-testid="dco-tick"
              />
              <label htmlFor={`${id}-tick`} className="text-sm font-medium">
                I certify the Developer Certificate of Origin {DCO_VERSION} for these patches
              </label>
            </div>
            <p id={`${id}-hint`} className="text-xs text-muted-foreground">
              {noIdentity
                ? "Add your name and email first (Settings → Email); they go in your sign-off."
                : blocked
                  ? "A patch's author hasn't signed off. Their Signed-off-by has to come first; ask them for it."
                  : `Signing as ${st.signer}. Only you can do this: AI assistants can't sign off for you.`}
            </p>
            <div className="flex items-center gap-2">
              <Button onClick={certify} disabled={!ticked || busy || blocked || noIdentity} data-testid="dco-certify">
                <PenLine /> {missing ? `Certify and sign off ${multi ? `${missing} patch${missing === 1 ? "" : "es"}` : ""}`.trim() : "Certify"}
              </Button>
              {busy && <Spinner label="Signing off…" />}
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
