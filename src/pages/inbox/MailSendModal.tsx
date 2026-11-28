import * as React from "react";
import { Bot, Send, ShieldAlert } from "lucide-react";
import { Dialog, DialogContent, DialogDescription, DialogTitle } from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { useToast } from "@/components/common";
import { errorText } from "@/lib/api";
import { mailApi } from "@/lib/mailApi";
import type { MailSendPreview } from "@/lib/mailTypes";
import { Findings } from "./Findings";

/** The only way a mail reply leaves PatchDrop: a human reads this and clicks Send. */
export function MailSendModal({ preview, onClose, onSent }: { preview: MailSendPreview | null; onClose: () => void; onSent: () => void }) {
  const toast = useToast();
  const [busy, setBusy] = React.useState(false);
  if (!preview) return null;
  const blocked = preview.findings.some((f) => f.severity === "block");
  const close = async () => {
    await mailApi.cancelSend(preview.request_id).catch(() => {});
    onClose();
  };
  return (
    <Dialog open onOpenChange={(o) => !o && close()}>
      <DialogContent aria-describedby="mail-send-desc">
        <DialogTitle>Send this reply?</DialogTitle>
        <DialogDescription id="mail-send-desc">
          This is exactly what will be sent, as plain text, from {preview.draft.from}.
        </DialogDescription>
        {preview.draft.origin === "mcp" && (
          <div className="flex items-start gap-2 rounded-lg border border-primary/40 bg-primary/5 p-3 text-sm" data-testid="mail-ai-banner">
            <Bot className="mt-0.5 size-4 shrink-0" aria-hidden />
            <span>An AI assistant drafted this reply. It can't send anything itself: read it, then decide.</span>
          </div>
        )}
        <Findings findings={preview.findings} />
        <pre className="max-h-80 overflow-auto rounded-lg border bg-muted/40 p-3 font-mono text-xs leading-relaxed" data-testid="mail-raw">
          {preview.raw}
        </pre>
        <div className="flex justify-end gap-2">
          <Button variant="outline" onClick={close}>Cancel</Button>
          <Button
            data-testid="mail-confirm-send"
            disabled={blocked || busy}
            onClick={async () => {
              setBusy(true);
              try {
                const r = await mailApi.confirmSend(preview.request_id);
                toast(`Sent to ${r.delivered.length} recipient${r.delivered.length === 1 ? "" : "s"}.`);
                onSent();
              } catch (e) {
                toast(errorText(e), "error");
              } finally {
                setBusy(false);
              }
            }}
          >
            {blocked ? <ShieldAlert aria-hidden /> : <Send aria-hidden />} {blocked ? "Fix the problems first" : "Send"}
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  );
}
