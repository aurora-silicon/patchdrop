import { AlertTriangle, Info, XCircle } from "lucide-react";
import type { NetiquetteFinding } from "@/lib/mailTypes";
import { cn } from "@/lib/utils";

export function Findings({ findings }: { findings: NetiquetteFinding[] }) {
  if (!findings.length)
    return (
      <p className="text-sm text-success" data-testid="netiquette-ok">
        Plain text, bottom-posted, list kept in Cc: ready for the list.
      </p>
    );
  return (
    <ul className="flex flex-col gap-1.5" aria-label="Netiquette check" data-testid="netiquette">
      {findings.map((f, i) => {
        const Icon = f.severity === "block" ? XCircle : f.severity === "warn" ? AlertTriangle : Info;
        return (
          <li
            key={i}
            className={cn(
              "flex items-start gap-2 rounded-md border p-2 text-sm",
              f.severity === "block" ? "border-destructive/40 bg-destructive/5" : f.severity === "warn" ? "border-warning/40 bg-warning/5" : "bg-muted/40",
            )}
          >
            <Icon className="mt-0.5 size-4 shrink-0" aria-hidden />
            <span>
              <span className="font-medium">{f.title}.</span> {f.detail}
            </span>
          </li>
        );
      })}
    </ul>
  );
}
