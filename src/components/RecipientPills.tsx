import * as React from "react";
import { Mail, Plus, RotateCcw, User, Users, X } from "lucide-react";
import { Tooltip } from "@/components/ui/tooltip";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";
import type { Recipient } from "@/lib/types";

function Pill({ r, onRemove, onRestore }: { r: Recipient; onRemove: () => void; onRestore: () => void }) {
  const label = r.name || r.email;
  return (
    <Tooltip content={<span>{r.email}<br />{r.reason}</span>}>
      <span
        data-testid="recipient-pill"
        data-email={r.email}
        className={cn(
          "group inline-flex items-center gap-1.5 rounded-full border py-1 pl-2 pr-1 text-sm",
          r.kind === "list" ? "bg-accent text-accent-foreground border-transparent" : "bg-card",
          r.removed && "opacity-45 line-through",
        )}
      >
        {r.kind === "list" ? <Users className="size-3.5" aria-hidden /> : <User className="size-3.5" aria-hidden />}
        <span className="max-w-56 truncate">{label}</span>
        {r.removed ? (
          <button type="button" onClick={onRestore} className="rounded-full p-0.5 hover:bg-muted cursor-pointer" aria-label={`Add ${label} back`}>
            <RotateCcw className="size-3.5" />
          </button>
        ) : (
          <button type="button" onClick={onRemove} className="rounded-full p-0.5 hover:bg-muted cursor-pointer" aria-label={`Remove ${label}`}>
            <X className="size-3.5" />
          </button>
        )}
      </span>
    </Tooltip>
  );
}

export function RecipientPills({
  recipients,
  onToggle,
  onAdd,
}: {
  recipients: Recipient[];
  onToggle: (email: string, removed: boolean) => void;
  onAdd: (address: string, field: "to" | "cc") => Promise<void>;
}) {
  const [adding, setAdding] = React.useState<"to" | "cc" | null>(null);
  const [addr, setAddr] = React.useState("");
  const row = (field: "to" | "cc", title: string, hint: string) => {
    const list = recipients.filter((r) => r.field === field);
    return (
      <div className="flex items-start gap-3">
        <div className="w-10 shrink-0 pt-1.5 text-sm font-medium text-muted-foreground" title={hint}>
          {title}
        </div>
        <div className="flex flex-1 flex-wrap items-center gap-1.5">
          {list.map((r) => (
            <Pill key={r.email} r={r} onRemove={() => onToggle(r.email, true)} onRestore={() => onToggle(r.email, false)} />
          ))}
          {adding === field ? (
            <form
              className="flex items-center gap-1"
              onSubmit={async (e) => {
                e.preventDefault();
                await onAdd(addr, field);
                setAddr("");
                setAdding(null);
              }}
            >
              <Input autoFocus value={addr} onChange={(e) => setAddr(e.target.value)} placeholder="name@example.org" className="h-8 w-56" aria-label={`Add ${title} recipient`} />
              <Button size="sm" type="submit">Add</Button>
              <Button size="sm" variant="ghost" onClick={() => setAdding(null)}>Cancel</Button>
            </form>
          ) : (
            <button
              type="button"
              onClick={() => setAdding(field)}
              className="inline-flex items-center gap-1 rounded-full border border-dashed px-2 py-1 text-sm text-muted-foreground hover:text-foreground cursor-pointer"
            >
              <Plus className="size-3.5" aria-hidden /> Add
            </button>
          )}
        </div>
      </div>
    );
  };
  return (
    <div className="flex flex-col gap-3">
      {row("to", "To", "Maintainers who decide on the patch")}
      {row("cc", "Cc", "Reviewers and mailing lists that should see it")}
      {recipients.length === 0 && (
        <p className="flex items-center gap-2 text-sm text-muted-foreground">
          <Mail className="size-4" aria-hidden /> Recipients appear here once the checks have run.
        </p>
      )}
    </div>
  );
}
