import * as React from "react";
import {
  ArrowLeft,
  Bot,
  CheckCircle2,
  ExternalLink,
  FileCode2,
  GitPullRequestArrow,
  HelpCircle,
  Lightbulb,
  MessageSquareReply,
  RefreshCw,
  Send,
  ShieldAlert,
  Tag,
  Upload,
} from "lucide-react";
import { Card, CardContent } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Label, Textarea } from "@/components/ui/input";
import { Dialog, DialogContent, DialogDescription, DialogTitle } from "@/components/ui/dialog";
import { CiBadges, DiffView, EmptyState, Spinner, StatusTrack, useToast } from "@/components/common";
import { api, errorText, pickPaths } from "@/lib/api";
import type { Block, Discussion, Entry, SendPreview, SignalKind, Submission } from "@/lib/types";
import { cn, initials, relTime, wrap75 } from "@/lib/utils";

const SIGNAL: Record<SignalKind, { label: string; icon: React.ElementType; cls: string }> = {
  question: { label: "Question", icon: HelpCircle, cls: "bg-primary/10 text-primary" },
  alternative: { label: "Suggests another approach", icon: Lightbulb, cls: "bg-warning/15" },
  change_request: { label: "Change requested", icon: GitPullRequestArrow, cls: "bg-warning/15" },
  objection: { label: "Objection", icon: ShieldAlert, cls: "bg-destructive/12 text-destructive" },
  approval: { label: "Approval", icon: CheckCircle2, cls: "bg-success/15 text-success" },
  applied: { label: "Applied", icon: CheckCircle2, cls: "bg-success/15 text-success" },
};

function BlockView({ b }: { b: Block }) {
  const [open, setOpen] = React.useState(false);
  if (b.type === "text")
    return (
      <p className="whitespace-pre-wrap text-[14.5px] leading-relaxed">
        {b.text.split("\n").map((l, i) => (
          <React.Fragment key={i}>
            {/^(Reviewed|Acked|Tested)-by:/.test(l) ? <mark className="rounded bg-success/15 px-1 font-medium text-success">{l}</mark> : /^Nacked-by:/.test(l) ? <mark className="rounded bg-destructive/12 px-1 text-destructive">{l}</mark> : l}
            {"\n"}
          </React.Fragment>
        ))}
      </p>
    );
  if (b.type === "quote")
    return b.depth >= 2 && !open ? (
      <button type="button" onClick={() => setOpen(true)} className="self-start text-xs text-muted-foreground underline cursor-pointer">Show earlier quoted text</button>
    ) : (
      <blockquote className="border-l-2 pl-3 text-sm text-muted-foreground whitespace-pre-wrap">{b.text}</blockquote>
    );
  return (
    <div className="overflow-hidden rounded-lg border" data-testid="inline-comment">
      <div className="flex items-center gap-2 border-b bg-muted/40 px-3 py-1.5 font-mono text-xs text-muted-foreground">
        <FileCode2 className="size-3.5" aria-hidden /> {b.file ?? "patch"}
      </div>
      {b.hunk && <div className="diff-hunk px-3 py-1 font-mono text-xs">{b.hunk}</div>}
      <DiffView diff={b.context} className="rounded-none border-0 border-b" />
      <div className="bg-card px-3 py-2.5 text-[14.5px] whitespace-pre-wrap">{b.comment}</div>
    </div>
  );
}

function Message({ e, onReply }: { e: Entry; onReply: (e: Entry) => void }) {
  const isPatch = e.patch_index != null;
  return (
    <li className={cn("flex gap-3", e.is_author && "flex-row-reverse")} data-testid="thread-message">
      <div
        aria-hidden
        className={cn(
          "flex size-9 shrink-0 items-center justify-center rounded-full text-xs font-semibold",
          e.is_bot ? "bg-muted text-muted-foreground" : e.is_author ? "bg-primary text-primary-foreground" : "bg-accent text-accent-foreground",
        )}
      >
        {e.is_bot ? <Bot className="size-4" /> : initials(e.author)}
      </div>
      <Card className={cn("flex max-w-[44rem] flex-1 flex-col", e.is_author && "bg-primary/4", e.is_bot && "bg-muted/30")}>
        <div className="flex items-center justify-between gap-2 px-4 pt-3">
          <div className="flex items-center gap-2 text-sm">
            <span className="font-medium">{e.is_author ? "You" : e.author}</span>
            {isPatch && <Badge variant="secondary">{e.patch_index === 0 ? "Cover letter" : `Patch ${e.patch_index}`}{e.version > 1 ? ` · v${e.version}` : ""}</Badge>}
            {e.is_bot && <Badge variant="outline">Test bot</Badge>}
            <span className="text-xs text-muted-foreground" title={e.date}>{relTime(e.timestamp)}</span>
          </div>
          {!e.is_author && !e.is_bot && (
            <Button size="sm" variant="ghost" onClick={() => onReply(e)} aria-label={`Reply to ${e.author}`}>
              <MessageSquareReply /> Reply
            </Button>
          )}
        </div>
        <CardContent className="flex flex-col gap-3 pt-2">
          {e.signals.length > 0 && (
            <div className="flex flex-wrap gap-1.5">
              {e.signals.map((s, i) => {
                const S = SIGNAL[s.kind];
                return (
                  <span key={i} className={cn("inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-xs font-medium", S.cls)} title={s.text}>
                    <S.icon className="size-3" aria-hidden /> {S.label}
                  </span>
                );
              })}
            </div>
          )}
          {e.blocks.map((b, i) => (
            <BlockView key={i} b={b} />
          ))}
        </CardContent>
      </Card>
    </li>
  );
}

export function RerollDialog({ sub, open, onClose, onDone }: { sub: Submission; open: boolean; onClose: () => void; onDone: (s: Submission) => void }) {
  const toast = useToast();
  const [paths, setPaths] = React.useState<string[]>([]);
  const [branch, setBranch] = React.useState<string | null>(null);
  const [branches, setBranches] = React.useState<string[]>([]);
  const [log, setLog] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const next = sub.version + 1;
  return (
    <Dialog open={open} onOpenChange={(o) => !o && onClose()}>
      <DialogContent data-testid="reroll-dialog">
        <DialogTitle>Post Updated Version (v{next})</DialogTitle>
        <DialogDescription>
          PatchDrop marks it [{sub.mode === "rfc" ? "RFC PATCH" : "PATCH"} v{next}], adds the {sub.pending_trailers.length} approval tag{sub.pending_trailers.length === 1 ? "" : "s"} you collected, writes the “what changed” notes with a range-diff, and threads it under v{sub.version}.
        </DialogDescription>
        {sub.pending_trailers.length > 0 && (
          <ul className="flex flex-col gap-1 rounded-lg bg-success/8 p-3 text-sm">
            {sub.pending_trailers.map((t, i) => (
              <li key={i} className="flex items-center gap-2">
                <Tag className="size-3.5 text-success" aria-hidden />
                <span className="font-mono text-xs">{t.trailer.key}: {t.trailer.value}</span>
                <span className="text-xs text-muted-foreground">{t.patch_index ? `on patch ${t.patch_index}` : "whole series"}</span>
              </li>
            ))}
          </ul>
        )}
        <div className="flex flex-col gap-2">
          <Label>Updated code</Label>
          <div className="flex flex-wrap gap-2">
            <Button variant={paths.length ? "default" : "outline"} onClick={async () => { const p = await pickPaths({ multiple: true, title: "Choose the revised patch files" }); if (p.length) { setPaths(p); setBranch(null); } }}>
              <Upload /> {paths.length ? `${paths.length} file${paths.length === 1 ? "" : "s"} chosen` : "Drop in revised .patch files"}
            </Button>
            <Button variant={branch ? "default" : "outline"} onClick={async () => setBranches(await api.listBranches())}>
              {branch ? `Branch: ${branch}` : "Use an updated branch"}
            </Button>
            <Button variant={!paths.length && !branch ? "secondary" : "ghost"} onClick={() => { setPaths([]); setBranch(null); }}>
              No code changes (tags only)
            </Button>
          </div>
          {branches.length > 0 && !branch && (
            <div className="flex flex-wrap gap-1.5">
              {branches.map((b) => (
                <Button key={b} size="sm" variant="secondary" onClick={() => { setBranch(b); setPaths([]); setBranches([]); }}>{b}</Button>
              ))}
            </div>
          )}
        </div>
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="rr-log">What changed (one item per line)</Label>
          <Textarea id="rr-log" rows={4} value={log} onChange={(e) => setLog(e.target.value)} placeholder={"Use a helper instead of memset_io (Rita)\nFix the sparse warning"} />
        </div>
        <div className="flex justify-end gap-2">
          <Button variant="outline" onClick={onClose}>Cancel</Button>
          <Button
            disabled={busy}
            data-testid="reroll-confirm"
            onClick={async () => {
              setBusy(true);
              try {
                const s = await api.reroll(sub.id, { paths, branch: branch ?? undefined, changelog: log });
                onDone(s);
                toast(`v${s.version} is ready. Review it and send a test to yourself.`);
              } catch (e) {
                toast(errorText(e), "error");
              } finally {
                setBusy(false);
              }
            }}
          >
            {busy ? "Preparing…" : `Create v${next}`}
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  );
}

export function Thread({
  sub,
  onBack,
  onChange,
  onSend,
  onRerolled,
}: {
  sub: Submission;
  onBack: () => void;
  onChange: (s: Submission) => void;
  onSend: (p: SendPreview) => void;
  onRerolled: (s: Submission) => void;
}) {
  const toast = useToast();
  const [disc, setDisc] = React.useState<Discussion | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [replyTo, setReplyTo] = React.useState<Entry | null>(null);
  const [draft, setDraft] = React.useState(sub.reply_draft?.body ?? "");
  const [reroll, setReroll] = React.useState(false);
  const replyRef = React.useRef<HTMLTextAreaElement>(null);

  const load = React.useCallback(
    async (refresh: boolean) => {
      setLoading(true);
      try {
        setDisc(await api.discussion(sub.id, refresh));
        if (refresh) onChange(await api.get(sub.id));
        api.markRead(sub.id).catch(() => {});
      } catch (e) {
        toast(errorText(e), "error");
      } finally {
        setLoading(false);
      }
    },
    [sub.id, onChange, toast],
  );
  React.useEffect(() => {
    load(false);
  }, [load]);
  React.useEffect(() => {
    if (sub.reply_draft?.body) setDraft(sub.reply_draft.body);
  }, [sub.reply_draft?.body]);

  const startReply = async (e: Entry) => {
    setReplyTo(e);
    try {
      const d = await api.draftReply(sub.id, e.msgid, "");
      setDraft(d.body);
      setTimeout(() => replyRef.current?.focus(), 50);
    } catch (err) {
      toast(errorText(err), "error");
    }
  };
  const lore = sub.versions.filter((v) => v.msgid).pop()?.msgid;
  const tags = sub.pending_trailers.length;
  const lines = draft.split("\n");
  const long = lines.filter((l) => !l.startsWith(">") && l.length > 75).length;

  return (
    <div className="mx-auto flex max-w-4xl flex-col gap-5 py-6">
      <Button variant="ghost" size="sm" className="self-start" onClick={onBack}>
        <ArrowLeft /> All submissions
      </Button>
      <header className="flex flex-col gap-3">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex flex-col gap-1">
            <div className="flex items-center gap-2 text-sm text-muted-foreground">
              <Badge variant="secondary">{sub.mode === "rfc" ? "RFC PATCH" : "PATCH"} v{sub.version}</Badge>
              {lore && (
                <a className="inline-flex items-center gap-1 hover:underline" href={`https://lore.kernel.org/r/${lore}`} target="_blank" rel="noreferrer">
                  lore.kernel.org <ExternalLink className="size-3" aria-hidden />
                </a>
              )}
              {sub.patchwork?.web_url && (
                <a className="inline-flex items-center gap-1 hover:underline" href={sub.patchwork.web_url} target="_blank" rel="noreferrer">
                  Patchwork: {sub.patchwork.state} <ExternalLink className="size-3" aria-hidden />
                </a>
              )}
            </div>
            <h1 className="text-xl font-semibold tracking-tight">{sub.title}</h1>
          </div>
          <Button variant="outline" size="sm" onClick={() => load(true)} disabled={loading}>
            <RefreshCw className={loading ? "animate-spin" : ""} /> Check for replies
          </Button>
        </div>
        <StatusTrack status={sub.status} />
        <CiBadges ci={sub.ci} />
      </header>

      {tags > 0 && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-success/40 bg-success/8 p-4" data-testid="trailer-banner">
          <div className="flex items-center gap-2 font-medium">
            <Tag className="size-4 text-success" aria-hidden />
            {tags} new approval tag{tags === 1 ? "" : "s"} collected — ready for v{sub.version + 1}.
          </div>
          <Button onClick={() => setReroll(true)} data-testid="post-v2">
            Post Updated Version (v{sub.version + 1})
          </Button>
        </div>
      )}

      {loading && !disc ? (
        <Spinner label="Loading the discussion…" />
      ) : !disc?.thread ? (
        <EmptyState icon={<MessageSquareReply />} title="No discussion yet">
          {disc?.note ?? "Replies from maintainers will appear here."}
        </EmptyState>
      ) : (
        <ol className="flex flex-col gap-4" aria-label="Discussion">
          {disc.thread.entries.map((e) => (
            <Message key={e.msgid} e={e} onReply={startReply} />
          ))}
        </ol>
      )}

      {(replyTo || draft) && (
        <Card className="sticky bottom-0 shadow-lg">
          <CardContent className="flex flex-col gap-2 pt-4">
            <div className="flex items-center justify-between text-sm">
              <Label htmlFor="reply">
                Reply{replyTo ? ` to ${replyTo.author}` : ""}
                {sub.last_actor === "mcp" && sub.reply_draft && <Badge variant="outline" className="ml-2"><Bot aria-hidden /> Drafted by your AI assistant</Badge>}
              </Label>
              <span className={cn("text-xs", long ? "text-warning" : "text-muted-foreground")}>
                {long ? `${long} line${long === 1 ? "" : "s"} over 75 characters; wrapped when sent` : "Plain text · write your answers below each quoted part"}
              </span>
            </div>
            <Textarea
              id="reply"
              ref={replyRef}
              rows={10}
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
              className="font-mono text-[13px]"
              placeholder="Write your reply…"
            />
            <div className="flex justify-between gap-2">
              <Button variant="ghost" size="sm" onClick={() => { setDraft(""); setReplyTo(null); }}>Discard</Button>
              <div className="flex gap-2">
                <Button variant="outline" size="sm" onClick={() => setDraft(wrap75(draft))}>Wrap at 75</Button>
                <Button
                  size="sm"
                  disabled={!draft.trim()}
                  onClick={async () => {
                    try {
                      const base = sub.reply_draft ?? (await api.draftReply(sub.id, replyTo?.msgid ?? null, ""));
                      await api.saveReply(sub.id, { ...base, body: draft });
                      onSend(await api.prepareSend(sub.id, "thread_reply"));
                    } catch (e) {
                      toast(errorText(e), "error");
                    }
                  }}
                >
                  <Send /> Send reply…
                </Button>
              </div>
            </div>
          </CardContent>
        </Card>
      )}

      <RerollDialog sub={sub} open={reroll} onClose={() => setReroll(false)} onDone={(s) => { setReroll(false); onRerolled(s); }} />
    </div>
  );
}
