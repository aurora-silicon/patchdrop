import * as React from "react";
import { Inbox, Link2, MessageSquare, RefreshCw, Tag } from "lucide-react";
import { Card } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { CiBadges, EmptyState, StatusPill, useToast } from "@/components/common";
import { api, errorText } from "@/lib/api";
import type { Submission } from "@/lib/types";
import { relTime } from "@/lib/utils";

export function Submissions({ subs, onOpen, onRefresh }: { subs: Submission[]; onOpen: (s: Submission) => void; onRefresh: (s: Submission[]) => void }) {
  const toast = useToast();
  const [syncing, setSyncing] = React.useState(false);
  const [track, setTrack] = React.useState("");
  const [filter, setFilter] = React.useState<"active" | "all">("active");
  const shown = subs.filter((s) => filter === "all" || !["applied", "rejected", "superseded"].includes(s.status));

  return (
    <div className="mx-auto flex max-w-4xl flex-col gap-5 py-8">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">My RFCs &amp; Patches</h1>
          <p className="text-muted-foreground">Everything you've sent, with review status, test bots and new replies.</p>
        </div>
        <div className="flex gap-2">
          <Button variant="outline" onClick={() => setFilter(filter === "all" ? "active" : "all")} aria-pressed={filter === "all"}>
            {filter === "all" ? "Show active" : "Show all"}
          </Button>
          <Button
            variant="outline"
            disabled={syncing}
            onClick={async () => {
              setSyncing(true);
              try {
                onRefresh(await api.syncAll());
              } catch (e) {
                toast(errorText(e), "error");
              } finally {
                setSyncing(false);
              }
            }}
          >
            <RefreshCw className={syncing ? "animate-spin" : ""} /> {syncing ? "Checking lore…" : "Check for replies"}
          </Button>
        </div>
      </header>

      {shown.length === 0 ? (
        <EmptyState icon={<Inbox />} title="Nothing here yet">
          Submissions show up here after you stage them. Drop a patch on “Drop, Check, Send” to start.
        </EmptyState>
      ) : (
        <ul className="flex flex-col gap-3" aria-label="Submissions">
          {shown.map((s) => {
            const sent = s.versions.filter((v) => v.sent_at).map((v) => v.sent_at!).sort((a, b) => a - b).pop();
            const reflected = s.versions.filter((v) => v.reflected_at).map((v) => v.reflected_at!).sort((a, b) => a - b).pop();
            return (
              <li key={s.id}>
                <Card className="transition-colors hover:border-primary/40">
                  <button type="button" onClick={() => onOpen(s)} className="flex w-full flex-col gap-2.5 p-4 text-left cursor-pointer" data-testid="submission-card">
                    <div className="flex items-start justify-between gap-3">
                      <div className="flex min-w-0 flex-col gap-1">
                        <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                          <Badge variant="secondary">{s.mode === "rfc" ? "RFC" : "PATCH"} v{s.version}</Badge>
                          {s.patches.length > 1 && <span>{s.patches.length} patches</span>}
                          <span>
                            {sent
                              ? `sent ${relTime(sent)}`
                              : reflected
                                ? `Test sent (only to you) ${relTime(reflected)}`
                                : `updated ${relTime(s.updated)}`}
                          </span>
                          {sent && reflected && reflected > sent && (
                            <span>· Test sent (only to you) {relTime(reflected)}</span>
                          )}
                        </div>
                        <span className="truncate font-medium">{s.title}</span>
                      </div>
                      <StatusPill status={s.status} />
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <CiBadges ci={s.ci} />
                      {s.human_replies > 0 && (
                        <Badge variant="outline"><MessageSquare aria-hidden /> {s.human_replies} repl{s.human_replies === 1 ? "y" : "ies"}</Badge>
                      )}
                      {s.unread > 0 && <Badge>{s.unread} new</Badge>}
                      {s.pending_trailers.length > 0 && (
                        <Badge variant="success"><Tag aria-hidden /> {s.pending_trailers.length} approval tag{s.pending_trailers.length === 1 ? "" : "s"} ready for v{s.version + 1}</Badge>
                      )}
                    </div>
                  </button>
                </Card>
              </li>
            );
          })}
        </ul>
      )}

      <form
        className="flex items-center gap-2 rounded-xl border border-dashed p-3"
        onSubmit={async (e) => {
          e.preventDefault();
          try {
            const s = await api.track(track);
            setTrack("");
            onRefresh(await api.list());
            onOpen(s);
          } catch (err) {
            toast(errorText(err), "error");
          }
        }}
      >
        <Link2 className="size-4 text-muted-foreground" aria-hidden />
        <Input value={track} onChange={(e) => setTrack(e.target.value)} placeholder="Track something you already sent: paste its lore.kernel.org link" aria-label="lore.kernel.org link" className="border-0 shadow-none" />
        <Button type="submit" size="sm" variant="secondary" disabled={!track.trim()}>Track</Button>
      </form>
    </div>
  );
}
