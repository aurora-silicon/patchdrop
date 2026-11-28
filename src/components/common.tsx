import * as React from "react";
import { AlertTriangle, CheckCircle2, CircleDot, Loader2, XCircle } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";
import type { CiResult, Status } from "@/lib/types";

export const STAGES: { status: Status; label: string }[] = [
  { status: "sent", label: "Sent" },
  { status: "under_review", label: "Under Review" },
  { status: "changes_requested", label: "Changes Requested" },
  { status: "acked", label: "Acked / Reviewed" },
  { status: "applied", label: "Applied / Merged" },
];

const STATUS_LABEL: Record<Status, string> = {
  draft: "Draft",
  sent: "Sent",
  under_review: "Under Review",
  changes_requested: "Changes Requested",
  acked: "Acked / Reviewed",
  applied: "Applied / Merged",
  superseded: "Superseded",
  rejected: "Not accepted",
};

export function StatusPill({ status }: { status: Status }) {
  const variant =
    status === "applied" || status === "acked"
      ? "success"
      : status === "changes_requested"
        ? "warning"
        : status === "rejected"
          ? "destructive"
          : status === "draft" || status === "superseded"
            ? "secondary"
            : "default";
  return (
    <Badge variant={variant} data-testid="status-pill">
      <CircleDot aria-hidden />
      {STATUS_LABEL[status]}
    </Badge>
  );
}

/** Sent → Under Review → Changes Requested → Acked → Applied, with the current stage highlighted. */
export function StatusTrack({ status }: { status: Status }) {
  const idx = STAGES.findIndex((s) => s.status === status);
  return (
    <ol className="flex flex-wrap items-center gap-1 text-xs" aria-label="Review progress">
      {STAGES.map((s, i) => {
        const done = idx >= 0 && i <= idx && !(s.status === "changes_requested" && status !== "changes_requested");
        const current = s.status === status;
        return (
          <li key={s.status} className="flex items-center gap-1">
            <span
              aria-current={current ? "step" : undefined}
              className={cn(
                "rounded-full px-2 py-0.5 font-medium",
                current ? "bg-primary text-primary-foreground" : done ? "bg-primary/12 text-primary" : "bg-muted text-muted-foreground",
              )}
            >
              {s.label}
            </span>
            {i < STAGES.length - 1 && <span className="text-muted-foreground" aria-hidden>›</span>}
          </li>
        );
      })}
    </ol>
  );
}

export function CiBadges({ ci }: { ci: CiResult[] }) {
  if (!ci.length) return null;
  return (
    <div className="flex flex-wrap gap-1.5">
      {ci.map((c, i) => (
        <Badge key={i} variant={c.state === "pass" ? "success" : c.state === "warn" ? "warning" : "destructive"} title={c.bot}>
          {c.state === "pass" ? <CheckCircle2 aria-hidden /> : c.state === "warn" ? <AlertTriangle aria-hidden /> : <XCircle aria-hidden />}
          {c.summary}
        </Badge>
      ))}
    </div>
  );
}

export function DiffView({ diff, className }: { diff: string; className?: string }) {
  const lines = diff.replace(/\n$/, "").split("\n");
  return (
    <pre className={cn("overflow-x-auto rounded-lg border bg-muted/40 py-2 font-mono text-[12.5px] leading-[1.55]", className)}>
      {lines.map((l, i) => {
        const cls = l.startsWith("@@")
          ? "diff-hunk"
          : l.startsWith("+") && !l.startsWith("+++")
            ? "diff-add"
            : l.startsWith("-") && !l.startsWith("---")
              ? "diff-del"
              : l.startsWith("diff --git") || l.startsWith("index ") || l.startsWith("+++") || l.startsWith("---")
                ? "text-muted-foreground"
                : "";
        return (
          <div key={i} className={cn("px-3 whitespace-pre", cls)}>
            {l || " "}
          </div>
        );
      })}
    </pre>
  );
}

export function Spinner({ label }: { label?: string }) {
  return (
    <span className="inline-flex items-center gap-2 text-sm text-muted-foreground" role="status">
      <Loader2 className="size-4 animate-spin" aria-hidden />
      {label}
    </span>
  );
}

type Toast = { id: number; text: string; tone: "ok" | "error" | "info" };
const ToastCtx = React.createContext<(text: string, tone?: Toast["tone"]) => void>(() => {});
export const useToast = () => React.useContext(ToastCtx);

export function ToastProvider({ children }: { children: React.ReactNode }) {
  const [toasts, setToasts] = React.useState<Toast[]>([]);
  const push = React.useCallback((text: string, tone: Toast["tone"] = "ok") => {
    const id = Date.now() + Math.random();
    setToasts((t) => [...t, { id, text, tone }]);
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), tone === "error" ? 9000 : 4500);
  }, []);
  return (
    <ToastCtx.Provider value={push}>
      {children}
      <div className="fixed bottom-4 right-4 z-[60] flex w-96 flex-col gap-2" aria-live="polite">
        {toasts.map((t) => (
          <div
            key={t.id}
            role={t.tone === "error" ? "alert" : "status"}
            className={cn(
              "rounded-lg border bg-card px-4 py-3 text-sm shadow-lg whitespace-pre-wrap",
              t.tone === "error" && "border-destructive/40",
              t.tone === "ok" && "border-success/40",
            )}
          >
            {t.text}
          </div>
        ))}
      </div>
    </ToastCtx.Provider>
  );
}

export function EmptyState({ icon, title, children }: { icon: React.ReactNode; title: string; children?: React.ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-3 rounded-xl border border-dashed p-12 text-center">
      <div className="text-muted-foreground [&_svg]:size-8">{icon}</div>
      <h3 className="font-semibold">{title}</h3>
      <div className="max-w-md text-sm text-muted-foreground">{children}</div>
    </div>
  );
}
