import * as React from "react";
import { ArrowLeft, Bot, ExternalLink, GitBranchPlus, Globe, Mail, MailOpen, RefreshCw, Reply, Send } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Textarea } from "@/components/ui/input";
import { Segmented } from "@/components/ui/segmented";
import { EmptyState, Spinner, useToast } from "@/components/common";
import { errorText } from "@/lib/api";
import { mailApi } from "@/lib/mailApi";
import type { InboxFilter, InboxState, MailCategory, MailDraft, MailSendPreview, MailThread } from "@/lib/mailTypes";
import { checkReply } from "@/lib/mailText";
import { cn, initials, relTime } from "@/lib/utils";
import { Findings } from "./Findings";
import { MailSendModal } from "./MailSendModal";

const CATEGORY: Record<MailCategory, { label: string; dot: string }> = {
  reply_to_me: { label: "Reply to your patch", dot: "bg-success" },
  review_request: { label: "Review request", dot: "bg-warning" },
  cc_thread: { label: "You're Cc'd", dot: "bg-primary" },
  bot: { label: "CI / bot", dot: "bg-muted-foreground" },
  other: { label: "Other", dot: "bg-muted-foreground" },
};

type Tab = "all" | MailCategory;

export function InboxPage({ onConnect, hasAccount }: { onConnect: () => void; hasAccount: boolean }) {
  const toast = useToast();
  const [tab, setTab] = React.useState<Tab>("all");
  const [unreadOnly, setUnreadOnly] = React.useState(false);
  const [state, setState] = React.useState<InboxState | null>(null);
  const [open, setOpen] = React.useState<string | null>(null);
  const [busy, setBusy] = React.useState(false);

  const filter: InboxFilter = React.useMemo(() => ({ category: tab, unread_only: unreadOnly, include_lore: true }), [tab, unreadOnly]);
  const load = React.useCallback(async () => {
    try {
      setState(await mailApi.inbox(filter));
    } catch (e) {
      toast(errorText(e), "error");
    }
  }, [filter, toast]);
  React.useEffect(() => {
    load();
  }, [load]);

  if (open) return <ThreadPane id={open} onBack={() => { setOpen(null); load(); }} />;

  return (
    <div className="mx-auto flex max-w-4xl flex-col gap-5 py-8">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Inbox</h1>
          <p className="text-sm text-muted-foreground">
            Kernel mail only: replies to your patches, review requests, threads you're Cc'd on and CI bots. Threads from lore.kernel.org show up here even without a mail account.
          </p>
        </div>
        <Button
          variant="outline"
          disabled={busy}
          onClick={async () => {
            setBusy(true);
            try {
              await mailApi.sync();
              await load();
            } catch (e) {
              toast(errorText(e), "error");
            } finally {
              setBusy(false);
            }
          }}
        >
          <RefreshCw className={cn(busy && "animate-spin")} aria-hidden /> Check mail
        </Button>
      </header>

      {!hasAccount && (
        <Card>
          <CardContent className="flex flex-wrap items-center justify-between gap-3 pt-5 text-sm">
            <span>
              <Globe className="mr-1.5 inline size-4" aria-hidden />
              You're seeing lore.kernel.org only. Connect a mail account to see private replies, mark mail read and answer from here.
            </span>
            <Button size="sm" onClick={onConnect}><Mail aria-hidden /> Connect mail</Button>
          </CardContent>
        </Card>
      )}

      <div className="flex flex-wrap items-center gap-3">
        <Segmented<Tab>
          value={tab}
          onChange={setTab}
          options={[
            { value: "all", label: "All" },
            { value: "reply_to_me", label: "Replies" },
            { value: "review_request", label: "Review requests" },
            { value: "cc_thread", label: "Cc'd" },
            { value: "bot", label: "CI / bots" },
          ]}
          label="Show"
        />
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={unreadOnly} onChange={(e) => setUnreadOnly(e.target.checked)} className="size-4 accent-primary" />
          Unread only
        </label>
      </div>

      {state?.problems.map((p) => (
        <p key={p} className="rounded-md border border-warning/40 bg-warning/5 p-2 text-sm">{p}</p>
      ))}

      {!state ? (
        <Spinner label="Loading your inbox…" />
      ) : state.threads.length === 0 ? (
        <EmptyState icon={<MailOpen />} title="Nothing here">Kernel mail for you shows up here as it arrives.</EmptyState>
      ) : (
        <ul className="flex flex-col divide-y rounded-xl border bg-card" aria-label="Threads" data-testid="inbox-list">
          {state.threads.map((t) => (
            <li key={t.id}>
              <button type="button" onClick={() => setOpen(t.id)} className="flex w-full items-start gap-3 p-4 text-left hover:bg-muted/40 cursor-pointer" data-testid="inbox-thread">
                <span className={cn("mt-1.5 size-2 shrink-0 rounded-full", t.unread ? "bg-primary" : "bg-transparent")} aria-hidden />
                <span className="flex min-w-0 flex-1 flex-col gap-1">
                  <span className="flex flex-wrap items-center gap-2">
                    <span className={cn("truncate", t.unread ? "font-semibold" : "font-medium")}>{t.subject}</span>
                    <Badge variant="outline">
                      {t.category === "bot" ? <Bot aria-hidden /> : <span className={cn("size-1.5 rounded-full", CATEGORY[t.category].dot)} aria-hidden />}
                      {CATEGORY[t.category].label}
                    </Badge>
                    {t.sources.includes("lore") && !t.sources.includes("imap") && <Badge variant="secondary"><Globe aria-hidden /> lore</Badge>}
                  </span>
                  <span className="truncate text-sm text-muted-foreground">
                    {t.participants.join(", ")} · {t.snippet}
                  </span>
                </span>
                <span className="flex shrink-0 flex-col items-end gap-1 text-xs text-muted-foreground">
                  <span>{relTime(t.last_date)}</span>
                  {t.unread > 0 && <span className="sr-only">{t.unread} unread</span>}
                  <span>{t.count} msg</span>
                </span>
              </button>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function ThreadPane({ id, onBack }: { id: string; onBack: () => void }) {
  const toast = useToast();
  const [t, setT] = React.useState<MailThread | null>(null);
  const [draft, setDraft] = React.useState<MailDraft | null>(null);
  const [preview, setPreview] = React.useState<MailSendPreview | null>(null);
  const [fallback, setFallback] = React.useState<string | null>(null);

  React.useEffect(() => {
    (async () => {
      try {
        const th = await mailApi.thread(id);
        setT(th);
        // A reply already drafted here (by you earlier, or by an AI assistant) opens ready to review.
        const ids = new Set(th.messages.map((m) => m.msgid));
        const existing = (await mailApi.drafts()).find((d) => d.in_reply_to && ids.has(d.in_reply_to));
        if (existing) setDraft(existing);
        const unread = th.messages.filter((m) => m.unread).map((m) => m.msgid);
        if (unread.length) await mailApi.setRead(unread, true);
      } catch (e) {
        toast(errorText(e), "error");
      }
    })();
  }, [id, toast]);

  if (!t) return <div className="py-10"><Spinner label="Opening thread…" /></div>;
  // Lists on the message being answered (a series thread can span lists, e.g. a CI bot's own list).
  const parent = draft ? t.messages.find((m) => m.msgid === draft.in_reply_to) : undefined;
  const lists = [...new Set((parent ? [...parent.to, ...parent.cc] : []).filter((a) => /@(vger\.kernel\.org|lists\.|.*\.lists\.)/.test(a) || a.startsWith("patches@")))];
  const findings = draft ? checkReply({ ...draft, listsInThread: lists }) : [];

  return (
    <div className="mx-auto flex max-w-4xl flex-col gap-4 py-8">
      <div className="flex flex-wrap items-center gap-2">
        <Button variant="ghost" size="sm" onClick={onBack}><ArrowLeft aria-hidden /> Inbox</Button>
        {t.lore_url && (
          <a className="inline-flex items-center gap-1 text-sm text-primary underline-offset-2 hover:underline" href={t.lore_url} target="_blank" rel="noreferrer">
            <ExternalLink className="size-3.5" aria-hidden /> On lore.kernel.org
          </a>
        )}
      </div>
      <h1 className="text-xl font-semibold tracking-tight">{t.subject}</h1>

      <ol className="flex flex-col gap-3" aria-label="Messages">
        {t.messages.map((m) => (
          <li key={m.msgid}>
            <Card>
              <CardContent className="flex flex-col gap-2 pt-4">
                <div className="flex flex-wrap items-center gap-2 text-sm">
                  <span className="flex size-7 items-center justify-center rounded-full bg-muted text-xs font-semibold" aria-hidden>{initials(m.from_name)}</span>
                  <span className="font-medium">{m.from_name}</span>
                  <span className="text-muted-foreground">{relTime(m.date)}</span>
                  {m.sources.map((s) => <Badge key={s} variant="secondary">{s === "lore" ? "lore" : "mail"}</Badge>)}
                  <span className="ml-auto flex gap-1">
                    {m.is_patch && (
                      <Button
                        size="sm"
                        variant="outline"
                        data-testid="apply-to-tree"
                        onClick={async () => {
                          try {
                            toast((await mailApi.applyToTree(m.msgid)).message);
                          } catch (e) {
                            toast(errorText(e), "error");
                          }
                        }}
                      >
                        <GitBranchPlus aria-hidden /> Apply to my tree
                      </Button>
                    )}
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={async () => {
                        try {
                          setDraft(await mailApi.draftReply(m.msgid));
                        } catch (e) {
                          toast(errorText(e), "error");
                        }
                      }}
                    >
                      <Reply aria-hidden /> Reply
                    </Button>
                  </span>
                </div>
                <pre className="whitespace-pre-wrap break-words font-mono text-[13px] leading-relaxed">{m.body}</pre>
              </CardContent>
            </Card>
          </li>
        ))}
      </ol>

      {draft && (
        <Card>
          <CardContent className="flex flex-col gap-3 pt-4" data-testid="mail-reply">
            <div className="text-sm">
              <div><span className="text-muted-foreground">From</span> {draft.from}</div>
              <div><span className="text-muted-foreground">To</span> {draft.to.join(", ")}</div>
              {draft.cc.length > 0 && <div><span className="text-muted-foreground">Cc</span> {draft.cc.join(", ")}</div>}
              {draft.origin === "mcp" && <Badge variant="secondary"><Bot aria-hidden /> Drafted by an AI assistant</Badge>}
            </div>
            <label htmlFor="mail-reply-body" className="sr-only">Your reply</label>
            <Textarea
              id="mail-reply-body"
              className="min-h-64 font-mono text-[13px]"
              value={draft.body}
              onChange={(e) => setDraft({ ...draft, body: e.target.value })}
              spellCheck
            />
            <Findings findings={findings} />
            {fallback && (
              <div className="flex flex-col gap-1 text-sm" data-testid="reply-fallback">
                <span>Saved. PatchDrop sent nothing; send it yourself with:</span>
                <pre className="overflow-x-auto rounded-md border bg-muted/40 p-2 font-mono text-xs">{fallback}</pre>
              </div>
            )}
            <div className="flex justify-end gap-2">
              <Button
                variant="ghost"
                title="No working mail? Save this reply as a file and get the git send-email command."
                onClick={async () => {
                  try {
                    await mailApi.saveDraft(draft);
                    setFallback((await mailApi.fallbackCommand(draft.id)).command);
                  } catch (e) {
                    toast(errorText(e), "error");
                  }
                }}
              >
                No working mail?
              </Button>
              <Button variant="ghost" onClick={async () => { await mailApi.discardDraft(draft.id); setDraft(null); }}>Discard</Button>
              <Button
                variant="outline"
                onClick={async () => {
                  await mailApi.saveDraft(draft);
                  toast("Draft saved.");
                }}
              >
                Save draft
              </Button>
              <Button
                data-testid="mail-review-send"
                onClick={async () => {
                  try {
                    await mailApi.saveDraft(draft);
                    setPreview(await mailApi.requestSend(draft));
                  } catch (e) {
                    toast(errorText(e), "error");
                  }
                }}
              >
                <Send aria-hidden /> Review and send…
              </Button>
            </div>
          </CardContent>
        </Card>
      )}

      <MailSendModal
        preview={preview}
        onClose={() => setPreview(null)}
        onSent={() => {
          setPreview(null);
          setDraft(null);
        }}
      />
    </div>
  );
}
