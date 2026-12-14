import * as React from "react";
import {
  FileDown,
  AlertCircle,
  Bot,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  FileDiff,
  FlaskConical,
  FolderOpen,
  GitBranch,
  Lightbulb,
  PenLine,
  RefreshCw,
  Send,
  Trash2,
  Upload,
  Wand2,
} from "lucide-react";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input, Label, Textarea } from "@/components/ui/input";
import { Segmented } from "@/components/ui/segmented";
import { Tooltip } from "@/components/ui/tooltip";
import { Dialog, DialogContent, DialogDescription, DialogTitle } from "@/components/ui/dialog";
import { DiffView, Spinner, useToast } from "@/components/common";
import { RecipientPills } from "@/components/RecipientPills";
import { DcoStep, dcoStatusOf } from "@/components/DcoStep";
import { api, errorText, onFileDrop, pickPaths } from "@/lib/api";
import type { Mode, SendKind, SendPreview, Submission } from "@/lib/types";
import { cn } from "@/lib/utils";

export function Dropzone({ onStaged, defaultMode = "patch" }: { onStaged: (s: Submission) => void; defaultMode?: Mode }) {
  const toast = useToast();
  const [mode, setMode] = React.useState<Mode>(defaultMode);
  const [hover, setHover] = React.useState(false);
  const [busy, setBusy] = React.useState<string | null>(null);
  const [branches, setBranches] = React.useState<string[] | null>(null);

  const stage = React.useCallback(
    async (req: { paths?: string[]; branch?: string }) => {
      setBusy(req.branch ? `Reading ${req.branch}…` : "Checking your patches…");
      try {
        onStaged(await api.stage({ ...req, mode }));
      } catch (e) {
        toast(errorText(e), "error");
      } finally {
        setBusy(null);
      }
    },
    [mode, onStaged, toast],
  );

  React.useEffect(() => {
    let off: (() => void) | undefined;
    onFileDrop((paths) => stage({ paths }), setHover).then((f) => (off = f));
    return () => off?.();
  }, [stage]);

  return (
    <div className="mx-auto flex max-w-3xl flex-col gap-6 py-8">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Drop, Check, Send</h1>
          <p className="text-muted-foreground">Start with the patch files you made, or a branch in your kernel tree.</p>
        </div>
        <Segmented
          label="Submission type"
          value={mode}
          onChange={setMode}
          options={[
            { value: "patch", label: "Fix / Patch", hint: "A change you'd like merged: [PATCH]" },
            { value: "rfc", label: "Design Proposal / RFC", hint: "Asking for feedback on an approach: [RFC PATCH]" },
          ]}
        />
      </header>

      <div
        data-testid="dropzone"
        onDragOver={(e) => {
          e.preventDefault();
          setHover(true);
        }}
        onDragLeave={() => setHover(false)}
        onDrop={(e) => {
          e.preventDefault();
          setHover(false);
          // In the desktop app Tauri delivers real paths via onFileDrop; this handles the browser build.
          if (!("__TAURI_INTERNALS__" in window) && e.dataTransfer.files.length) stage({ paths: [...e.dataTransfer.files].map((f) => f.name) });
        }}
        className={cn(
          "flex flex-col items-center justify-center gap-4 rounded-2xl border-2 border-dashed p-14 text-center transition-colors",
          hover ? "border-primary bg-primary/5" : "border-border bg-card",
        )}
      >
        {busy ? (
          <Spinner label={busy} />
        ) : (
          <>
            <div className="rounded-full bg-primary/10 p-4 text-primary">
              <Upload className="size-7" aria-hidden />
            </div>
            <div>
              <div className="text-lg font-medium">Drop .patch files or a folder here</div>
              <div className="text-sm text-muted-foreground">Made with “git format-patch”. PatchDrop finds the maintainers and checks the style for you.</div>
            </div>
            <div className="flex flex-wrap justify-center gap-2">
              <Button variant="outline" onClick={async () => { const p = await pickPaths({ multiple: true, title: "Choose patch files" }); if (p.length) stage({ paths: p }); }}>
                <FileDiff /> Choose files
              </Button>
              <Button variant="outline" onClick={async () => { const p = await pickPaths({ directory: true, title: "Choose a folder of patches" }); if (p.length) stage({ paths: p }); }}>
                <FolderOpen /> Choose folder
              </Button>
              <Button
                variant="outline"
                onClick={async () => {
                  try {
                    setBranches(await api.listBranches());
                  } catch (e) {
                    toast(errorText(e), "error");
                  }
                }}
              >
                <GitBranch /> Pick a branch
              </Button>
            </div>
          </>
        )}
      </div>

      {branches && (
        <Card>
          <CardHeader>
            <CardTitle>Choose a branch</CardTitle>
            <CardDescription>PatchDrop sends the commits on this branch that aren't upstream yet. Your branch itself is left untouched.</CardDescription>
          </CardHeader>
          <CardContent className="flex flex-wrap gap-2">
            {branches.map((b) => (
              <Button key={b} variant="secondary" size="sm" onClick={() => { setBranches(null); stage({ branch: b }); }}>
                <GitBranch /> {b}
              </Button>
            ))}
          </CardContent>
        </Card>
      )}
    </div>
  );
}

function Section({ title, icon, children, right }: { title: string; icon: React.ReactNode; children: React.ReactNode; right?: React.ReactNode }) {
  return (
    <Card>
      <CardHeader className="flex-row items-center justify-between gap-2 pb-3">
        <CardTitle className="flex items-center gap-2 text-sm [&_svg]:size-4 [&_svg]:text-muted-foreground">
          {icon} {title}
        </CardTitle>
        {right}
      </CardHeader>
      <CardContent>{children}</CardContent>
    </Card>
  );
}

export function Composer({
  sub,
  signer,
  onChange,
  onSend,
  onDiscard,
}: {
  sub: Submission;
  /** The From identity; the DCO sign-off uses it. */
  signer: { name: string; email: string };
  onChange: (s: Submission) => void;
  onSend: (p: SendPreview) => void;
  onDiscard: () => void;
}) {
  const toast = useToast();
  const [open, setOpen] = React.useState<number | null>(sub.patches.length === 1 ? 1 : null);
  const [subject, setSubject] = React.useState(sub.cover.subject);
  const [body, setBody] = React.useState(sub.cover.body);
  const [testing, setTesting] = React.useState(sub.testing);
  const [busy, setBusy] = React.useState<string | null>(null);
  const [aiHint, setAiHint] = React.useState(false);
  React.useEffect(() => {
    setSubject(sub.cover.subject);
    setBody(sub.cover.body);
    setTesting(sub.testing);
  }, [sub.id, sub.cover.subject, sub.cover.body, sub.testing]);

  const act = async (label: string, f: () => Promise<Submission>) => {
    setBusy(label);
    try {
      onChange(await f());
    } catch (e) {
      toast(errorText(e), "error");
    } finally {
      setBusy(null);
    }
  };
  const saveMeta = () => {
    if (subject !== sub.cover.subject || body !== sub.cover.body || testing !== sub.testing)
      act("Saving…", () => api.setMetadata(sub.id, { cover_subject: subject, cover_body: body, testing }));
  };
  const send = async (kind: SendKind) => {
    saveMeta();
    setBusy(kind === "test_to_myself" ? "Preparing your test email…" : "Preparing the emails…");
    try {
      onSend(await api.prepareSend(sub.id, kind));
    } catch (e) {
      toast(errorText(e), "error");
    } finally {
      setBusy(null);
    }
  };

  const pf = sub.preflight;
  const multi = sub.patches.length > 1;
  const reflected = sub.versions.find((v) => v.version === sub.version)?.reflected_at;
  const errors = pf?.issues.filter((i) => i.severity === "error" && !i.autofixable) ?? [];
  const tips = pf?.issues.filter((i) => !(i.severity === "error" && !i.autofixable)) ?? [];
  const dcoCertified = dcoStatusOf(sub, signer).certified;
  const canSubmit = !!pf?.ok && dcoCertified;
  const [exported, setExported] = React.useState<{ dir: string; mbox: string; files: number; command: string } | null>(null);

  return (
    <div className="mx-auto flex max-w-4xl flex-col gap-5 py-6">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div className="flex flex-col gap-1.5">
          <div className="flex items-center gap-2 text-sm text-muted-foreground">
            <Badge variant="secondary">{sub.mode === "rfc" ? "RFC PATCH" : "PATCH"}{sub.version > 1 ? ` v${sub.version}` : ""}</Badge>
            {sub.patches.length} patch{sub.patches.length === 1 ? "" : "es"}
            {sub.last_actor === "mcp" && (
              <Badge variant="outline"><Bot aria-hidden /> Updated by your AI assistant</Badge>
            )}
          </div>
          <h1 className="text-xl font-semibold tracking-tight">{sub.title}</h1>
        </div>
        <div className="flex items-center gap-2">
          <Segmented
            label="Submission type"
            value={sub.mode}
            onChange={(m) => act("Switching…", () => api.setMetadata(sub.id, { mode: m }))}
            options={[
              { value: "patch", label: "Fix / Patch" },
              { value: "rfc", label: "RFC" },
            ]}
          />
          <Tooltip content="Discard this draft">
            <Button variant="ghost" size="icon" aria-label="Discard draft" onClick={onDiscard}>
              <Trash2 />
            </Button>
          </Tooltip>
        </div>
      </header>

      {sub.range_diff && sub.version > 1 && (
        <Section title={`What changed since v${sub.version - 1}`} icon={<RefreshCw />}>
          <pre className="mb-3 whitespace-pre-wrap text-sm">{sub.changelog}</pre>
          <details>
            <summary className="cursor-pointer text-sm text-muted-foreground">Show range-diff</summary>
            <DiffView diff={sub.range_diff} className="mt-2" />
          </details>
        </Section>
      )}

      <Section
        title="Checks"
        icon={<CheckCircle2 />}
        right={
          <Button size="sm" variant="ghost" onClick={() => act("Re-running checks…", () => api.rerunChecks(sub.id))} disabled={!!busy}>
            <RefreshCw /> Re-run
          </Button>
        }
      >
        {!pf ? (
          <Spinner label="Running checks…" />
        ) : (
          <div className="flex flex-col gap-3" data-testid="checks">
            <div className={cn("flex items-center gap-2 font-medium", pf.ok ? "text-success" : "text-destructive")}>
              {pf.ok ? <CheckCircle2 className="size-5" aria-hidden /> : <AlertCircle className="size-5" aria-hidden />}
              {pf.summary}
            </div>
            {pf.blockers.map((b, i) => (
              <div key={i} className="flex items-start justify-between gap-3 rounded-lg border border-destructive/30 bg-destructive/5 p-3 text-sm">
                <span>{b}</span>
              </div>
            ))}
            {errors.map((i, n) => (
              <div key={`e${n}`} className="rounded-lg border border-warning/40 bg-warning/8 p-3 text-sm">
                <div className="font-medium">{i.title}{i.file ? <span className="ml-2 font-mono text-xs text-muted-foreground">{i.file}:{i.line}</span> : null}</div>
                <div className="text-muted-foreground">{i.tip}</div>
              </div>
            ))}
            {tips.map((i, n) => (
              <div key={`t${n}`} className="flex items-start gap-2 text-sm">
                <Lightbulb className="mt-0.5 size-4 shrink-0 text-warning" aria-hidden />
                <div>
                  <span className="font-medium">{i.title}.</span> <span className="text-muted-foreground">{i.tip}</span>
                  {i.file && <span className="ml-1 font-mono text-xs text-muted-foreground">({i.file}:{i.line})</span>}
                </div>
              </div>
            ))}
            {pf.autofixes.map((f, n) => (
              <div key={`f${n}`} className="flex items-center gap-2 text-sm text-muted-foreground">
                <Wand2 className="size-4 text-success" aria-hidden /> Fixed for you: {f}
              </div>
            ))}
          </div>
        )}
      </Section>

      <Section title="Recipients" icon={<Send />}>
        <RecipientPills
          recipients={sub.recipients}
          onToggle={(email, removed) => act("Updating…", () => api.setRecipient(sub.id, email, { removed }))}
          onAdd={async (address, field) => act("Adding…", () => api.addRecipient(sub.id, address, field))}
        />
      </Section>

      <Section title={multi ? "Patches" : "Patch"} icon={<FileDiff />}>
        <ul className="flex flex-col divide-y rounded-lg border">
          {sub.patches.map((p) => (
            <li key={p.index}>
              <button
                type="button"
                className="flex w-full items-center gap-3 px-3 py-2.5 text-left hover:bg-muted/40 cursor-pointer"
                onClick={() => setOpen(open === p.index ? null : p.index)}
                aria-expanded={open === p.index}
              >
                {open === p.index ? <ChevronDown className="size-4" aria-hidden /> : <ChevronRight className="size-4" aria-hidden />}
                {multi && <span className="w-8 text-xs text-muted-foreground">{p.index}/{sub.patches.length}</span>}
                <span className="flex-1 truncate font-medium">{p.title}</span>
                <span className="font-mono text-xs"><span className="text-success">+{p.insertions}</span> <span className="text-destructive">−{p.deletions}</span></span>
              </button>
              {open === p.index && (
                <div className="flex flex-col gap-3 px-3 pb-3">
                  <pre className="whitespace-pre-wrap rounded-lg bg-muted/40 p-3 text-sm">{p.message}</pre>
                  <DiffView diff={p.diff} />
                </div>
              )}
            </li>
          ))}
        </ul>
      </Section>

      <Section
        title={multi || sub.mode === "rfc" ? "Cover letter" : "Notes for reviewers (optional)"}
        icon={<PenLine />}
        right={
          <Button size="sm" variant="outline" onClick={() => setAiHint(!aiHint)}>
            <Bot /> Draft Plain-English Cover Letter
          </Button>
        }
      >
        <div className="flex flex-col gap-3">
          {aiHint && (
            <div className="rounded-lg border border-primary/30 bg-primary/5 p-3 text-sm">
              Ask your AI assistant (connected under Settings → AI assistants):
              <code className="mt-1.5 block rounded bg-muted px-2 py-1 font-mono text-xs">
                Use PatchDrop to draft a plain-English cover letter for submission {sub.id}: the problem, the approach{sub.mode === "rfc" ? ", the design trade-offs," : ""} and how it was tested.
              </code>
              It fills in the fields below for you to review. It can't send anything.
            </div>
          )}
          {(multi || sub.mode === "rfc") && (
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="cv-subj">Title</Label>
              <Input id="cv-subj" value={subject} onChange={(e) => setSubject(e.target.value)} onBlur={saveMeta} placeholder="subsystem: what this series does" />
            </div>
          )}
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="cv-body">{multi || sub.mode === "rfc" ? "Explanation" : "Notes"}</Label>
            <Textarea id="cv-body" rows={6} value={body} onChange={(e) => setBody(e.target.value)} onBlur={saveMeta} placeholder="What problem does this solve, and why this way?" className="font-mono text-[13px]" />
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="cv-test">How you tested it</Label>
            <Textarea id="cv-test" rows={3} value={testing} onChange={(e) => setTesting(e.target.value)} onBlur={saveMeta} placeholder="e.g. Booted on a ThinkPad X13s, ran the GPU test suite, no regressions." />
          </div>
        </div>
      </Section>

      <DcoStep sub={sub} signer={signer} onChange={onChange} />

      <Dialog open={!!exported} onOpenChange={(o) => !o && setExported(null)}>
        {exported && (
          <DialogContent aria-describedby="export-desc">
            <DialogTitle>Series written for git send-email</DialogTitle>
            <DialogDescription id="export-desc">
              {exported.files} messages in {exported.dir} (also as one mbox: {exported.mbox}). PatchDrop sent nothing. To send them yourself:
            </DialogDescription>
            <pre className="overflow-x-auto rounded-lg border bg-muted/40 p-3 font-mono text-xs" data-testid="export-command">{exported.command}</pre>
            <div className="flex justify-end gap-2">
              <Button variant="outline" onClick={() => navigator.clipboard?.writeText(exported.command).then(() => toast("Command copied."))}>Copy command</Button>
              <Button onClick={() => setExported(null)}>Done</Button>
            </div>
          </DialogContent>
        )}
      </Dialog>

      <div className="sticky bottom-0 -mx-2 flex flex-wrap items-center justify-between gap-3 rounded-xl border bg-card/95 p-3 shadow-lg backdrop-blur">
        <div className="text-sm text-muted-foreground">
          {busy ? <Spinner label={busy} /> : reflected ? <span className="flex items-center gap-1.5"><CheckCircle2 className="size-4 text-success" aria-hidden /> Test delivered only to you. The To/Cc you see are what maintainers will get; nobody else received it.</span> : "Tip: send a test to yourself first."}
        </div>
        <div className="flex gap-2">
          <Button
            variant="ghost"
            disabled={!!busy || !canSubmit}
            title="No working mail? Write the series to files and get the git send-email command."
            data-testid="export-series"
            onClick={async () => {
              try {
                setExported(await api.exportSeries(sub.id));
              } catch (e) {
                toast(errorText(e), "error");
              }
            }}
          >
            <FileDown /> Export
          </Button>
          <Button variant="secondary" onClick={() => send("test_to_myself")} disabled={!!busy} data-testid="send-test">
            <FlaskConical /> Send Test to Myself
          </Button>
          <Tooltip content={!dcoCertified ? "Certify the Developer Certificate of Origin in the Sign-off step first." : !pf?.ok ? "Sort out the items in Checks first." : undefined}>
            <span>
              <Button onClick={() => send("submit_to_maintainers")} disabled={!!busy || !canSubmit} data-testid="send-real">
                <Send /> Submit to Maintainers
              </Button>
            </span>
          </Tooltip>
        </div>
      </div>
    </div>
  );
}
