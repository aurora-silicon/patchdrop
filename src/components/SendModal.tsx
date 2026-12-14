import * as React from "react";
import { Bot, Eye, FlaskConical, Send, ShieldCheck, AlertTriangle } from "lucide-react";
import { Dialog, DialogContent, DialogDescription, DialogTitle } from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { api, errorText } from "@/lib/api";
import type { SendOutcome, SendPreview } from "@/lib/types";
import { useToast } from "./common";

const COPY = {
  test_to_myself: {
    title: "Send a test to yourself",
    action: "Send Test to Myself",
    icon: FlaskConical,
    explain: "Delivers these emails only to your own inbox, so you can see exactly how they will look. The To and Cc lines are filled in for the preview, but nobody on them receives anything.",
  },
  submit_to_maintainers: {
    title: "Submit to maintainers",
    action: "Submit to Maintainers",
    icon: Send,
    explain: "Sends these emails to the people and mailing lists below. Mailing list posts are public and archived permanently on lore.kernel.org.",
  },
  thread_reply: {
    title: "Send your reply",
    action: "Send Reply",
    icon: Send,
    explain: "Sends your reply to the thread. List replies are public and archived.",
  },
} as const;

/**
 * The confirmation modal. This is the ONLY place that calls confirmSend: every
 * email PatchDrop sends, including AI-requested ones, needs this click.
 */
export function SendModal({ preview, onClose, onSent }: { preview: SendPreview | null; onClose: () => void; onSent: (o: SendOutcome) => void }) {
  const [busy, setBusy] = React.useState(false);
  const [showRaw, setShowRaw] = React.useState<number | null>(null);
  const toast = useToast();
  if (!preview) return null;
  const c = COPY[preview.request.kind];
  const Icon = c.icon;
  const s = preview.submission;
  const first = preview.rendered[0];
  const people = new Set([...(first?.to ?? []), ...(first?.cc ?? [])]);
  const real = preview.request.kind === "submit_to_maintainers";

  const confirm = async () => {
    setBusy(true);
    try {
      const out = await api.confirmSend(preview.request.id);
      onSent(out);
      toast(
        out.kind === "test_to_myself"
          ? "Test delivered only to you. The To/Cc you see are what maintainers will get; nobody else received it."
          : out.kind === "thread_reply"
            ? "Reply sent."
            : `Submitted to ${out.recipients_delivered.length} recipients. PatchDrop will track replies.`,
      );
      onClose();
    } catch (e) {
      toast(errorText(e), "error");
    } finally {
      setBusy(false);
    }
  };
  const cancel = async () => {
    await api.cancelApproval(preview.request.id).catch(() => {});
    onClose();
  };

  return (
    <Dialog open onOpenChange={(o) => !o && cancel()}>
      <DialogContent data-testid="send-modal" className="w-[min(780px,94vw)]">
        <div className="flex items-start gap-3">
          <div className="rounded-lg bg-primary/12 p-2 text-primary">
            <Icon className="size-5" aria-hidden />
          </div>
          <div className="flex flex-col gap-1">
            <DialogTitle>{c.title}</DialogTitle>
            <DialogDescription>{c.explain}</DialogDescription>
          </div>
        </div>

        {preview.request.origin === "mcp" && (
          <div className="flex items-start gap-2 rounded-lg border border-primary/30 bg-primary/6 p-3 text-sm" data-testid="ai-request-banner">
            <Bot className="mt-0.5 size-4 shrink-0 text-primary" aria-hidden />
            <div>
              <strong>Your AI assistant asked to send this.</strong> It can't send anything itself. Nothing leaves your computer unless you click {c.action}.
              {preview.request.note && <div className="mt-1 text-muted-foreground">“{preview.request.note}”</div>}
            </div>
          </div>
        )}

        <div className="rounded-lg border">
          <div className="border-b px-4 py-2.5 text-sm">
            <span className="font-medium">{s.title}</span>{" "}
            <Badge variant="secondary">{s.mode === "rfc" ? "RFC" : "PATCH"} v{s.version}</Badge>
          </div>
          {preview.request.kind === "thread_reply" && preview.reply ? (
            <div className="p-4 text-sm">
              <div className="mb-2 text-muted-foreground">
                <div><b>To:</b> {preview.reply.to.join(", ")}</div>
                {preview.reply.cc.length > 0 && <div><b>Cc:</b> {preview.reply.cc.join(", ")}</div>}
                <div><b>Subject:</b> {preview.reply.subject}</div>
              </div>
              <pre className="max-h-72 overflow-auto rounded-md bg-muted/50 p-3 font-mono text-[12.5px] whitespace-pre-wrap">{preview.reply.body}</pre>
            </div>
          ) : (
            <ul className="divide-y">
              {preview.rendered.map((m, i) => (
                <li key={i} className="px-4 py-2.5">
                  <div className="flex items-center justify-between gap-3">
                    <span className="truncate font-mono text-[13px]">{m.subject}</span>
                    <Button size="sm" variant="ghost" onClick={() => setShowRaw(showRaw === i ? null : i)} aria-expanded={showRaw === i}>
                      <Eye /> {showRaw === i ? "Hide" : "View email"}
                    </Button>
                  </div>
                  {showRaw === i && <pre className="mt-2 max-h-64 overflow-auto rounded-md bg-muted/50 p-3 font-mono text-[12px] whitespace-pre-wrap">{m.raw}</pre>}
                </li>
              ))}
            </ul>
          )}
        </div>

        {preview.request.kind !== "thread_reply" && first && (
          <div className="text-sm">
            <div className="mb-1 font-medium">{real ? "Will be delivered to" : "Shown in the headers (not delivered)"}</div>
            <div className="flex flex-wrap gap-1.5">
              {[...people].map((p) => (
                <Badge key={p} variant="outline">{p}</Badge>
              ))}
            </div>
          </div>
        )}

        {(preview.blockers?.length ?? 0) > 0 && (
          <div className="rounded-lg border border-destructive/40 bg-destructive/6 p-3 text-sm" data-testid="send-blockers">
            <div className="mb-1 font-medium text-destructive">Sort these out before submitting:</div>
            <ul className="list-disc pl-5">
              {preview.blockers!.map((b) => <li key={b}>{b}</li>)}
            </ul>
          </div>
        )}

        {preview.warnings.length > 0 && (
          <div className="flex items-start gap-2 rounded-lg bg-warning/12 p-3 text-sm">
            <AlertTriangle className="mt-0.5 size-4 shrink-0" aria-hidden />
            <div>
              Checks still report: {preview.warnings.join("; ")}. You can send anyway, but maintainers may ask you to fix them.
            </div>
          </div>
        )}

        <div className="flex items-center justify-between gap-3 pt-1">
          <span className="flex items-center gap-1.5 text-xs text-muted-foreground">
            <ShieldCheck className="size-3.5" aria-hidden /> Nothing is sent until you click. Plain text only.
          </span>
          <div className="flex gap-2">
            <Button variant="outline" onClick={cancel} disabled={busy}>Cancel</Button>
            <Button onClick={confirm} disabled={busy || (real && (preview.blockers?.length ?? 0) > 0)} variant={real ? "default" : "secondary"} data-testid="confirm-send">
              <Icon /> {busy ? "Sending…" : c.action}
            </Button>
          </div>
        </div>
      </DialogContent>
    </Dialog>
  );
}
