import * as React from "react";
import { ListChecks, Mail, Settings as SettingsIcon, Upload, CircleCheck, CircleAlert, AtSign } from "lucide-react";
import { TooltipProvider } from "@/components/ui/tooltip";
import { Spinner, ToastProvider, useToast } from "@/components/common";
import { SendModal } from "@/components/SendModal";
import { api, errorText, onUiEvent } from "@/lib/api";
import type { AppState, SendPreview, Submission } from "@/lib/types";
import { cn } from "@/lib/utils";
import { Onboarding } from "@/pages/Onboarding";
import { Composer, Dropzone } from "@/pages/Compose";
import { Submissions } from "@/pages/Submissions";
import { Thread } from "@/pages/Thread";
import { Settings } from "@/pages/Settings";
import { InboxPage } from "@/pages/inbox/Inbox";
import { Accounts } from "@/pages/accounts/Accounts";
import { mailApi } from "@/lib/mailApi";
import type { MailAccount } from "@/lib/mailTypes";

type View = { name: "compose"; id?: string } | { name: "submissions" } | { name: "thread"; id: string } | { name: "settings" } | { name: "onboarding" } | { name: "inbox" } | { name: "accounts" };

function Logo() {
  return (
    <div className="flex items-center gap-2 px-2">
      <svg viewBox="0 0 32 32" className="size-7" aria-hidden>
        <rect width="32" height="32" rx="8" className="fill-primary" />
        <path d="M16 7v12m0 0-4.5-4.5M16 19l4.5-4.5M9 23h14" stroke="white" strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round" fill="none" />
      </svg>
      <span className="text-[15px] font-semibold tracking-tight">PatchDrop</span>
    </div>
  );
}

function Shell() {
  const toast = useToast();
  const [state, setState] = React.useState<AppState | null>(null);
  const [subs, setSubs] = React.useState<Submission[]>([]);
  const [view, setView] = React.useState<View>({ name: "compose" });
  const [modal, setModal] = React.useState<SendPreview | null>(null);
  // Bumped to bring the inbox back to its list (nav click, AI draft).
  const [inboxKey, setInboxKey] = React.useState(0);
  const [mailAccounts, setMailAccounts] = React.useState<MailAccount[]>([]);
  const [dark, setDark] = React.useState(() => window.matchMedia?.("(prefers-color-scheme: dark)").matches ?? false);

  React.useEffect(() => {
    document.documentElement.classList.toggle("dark", dark);
  }, [dark]);

  // Each view starts at the top.
  const viewKey = `${view.name}:${"id" in view ? (view.id ?? "") : ""}`;
  React.useEffect(() => {
    document.getElementById("main")?.scrollTo({ top: 0 });
  }, [viewKey]);

  const refresh = React.useCallback(async () => setSubs(await api.list()), []);
  const upsert = React.useCallback((s: Submission) => setSubs((xs) => [s, ...xs.filter((x) => x.id !== s.id)]), []);

  React.useEffect(() => {
    (async () => {
      try {
        const st = await api.appState();
        setState(st);
        await refresh();
        mailApi.accounts().then(setMailAccounts).catch(() => {});
        const ready = (st.identity.transport.kind === "web_relay" && st.identity.transport.verified) || st.identity.transport.kind === "smtp";
        if (!ready || !st.kernel_tree) setView({ name: "onboarding" });
        // AI requests that arrived while the window was closed.
        const pending = await api.pendingApprovals();
        if (pending.length) setModal(pending[0]);
      } catch (e) {
        toast(errorText(e), "error");
      }
    })();
  }, [refresh, toast]);

  // Events from the core (MCP actions, background sync).
  React.useEffect(() => {
    let off: (() => void) | undefined;
    onUiEvent(async (e) => {
      if (e.type === "approval_requested") {
        try {
          setModal(await api.previewRequest(e.request.id));
        } catch (err) {
          toast(errorText(err), "error");
        }
      } else if (e.type === "focus") {
        const s = await api.get(e.submission_id);
        upsert(s);
        setView(s.versions.some((v) => v.sent_at) && e.view !== "compose" ? { name: "thread", id: s.id } : { name: "compose", id: s.id });
      } else if (e.type === "mail_drafted") {
        setInboxKey((k) => k + 1);
        setView({ name: "inbox" });
        toast("An AI assistant drafted a reply. Open the thread to review it; nothing was sent.");
      } else if (e.type === "reply_drafted") {
        upsert(await api.get(e.submission_id));
        setView({ name: "thread", id: e.submission_id });
      } else if (e.type === "changed") {
        api.get(e.submission_id).then(upsert).catch(() => refresh());
      }
    }).then((f) => (off = f));
    return () => off?.();
  }, [refresh, toast, upsert]);

  if (!state) return <div className="flex h-full items-center justify-center"><Spinner label="Starting PatchDrop…" /></div>;

  const current = "id" in view && view.id ? subs.find((s) => s.id === view.id) : undefined;
  const drafts = subs.filter((s) => s.status === "draft");
  const unread = subs.reduce((n, s) => n + s.unread, 0);
  const ready = (state.identity.transport.kind === "web_relay" && state.identity.transport.verified) || state.identity.transport.kind === "smtp";

  const nav = [
    { key: "compose", label: "Drop, Check, Send", icon: Upload, go: () => setView({ name: "compose" }), active: view.name === "compose" },
    { key: "submissions", label: "My Submissions", icon: ListChecks, go: () => setView({ name: "submissions" }), active: view.name === "submissions" || view.name === "thread", badge: unread },
    { key: "inbox", label: "Inbox", icon: Mail, go: () => { setInboxKey((k) => k + 1); setView({ name: "inbox" }); }, active: view.name === "inbox" },
    { key: "accounts", label: "Mail accounts", icon: AtSign, go: () => setView({ name: "accounts" }), active: view.name === "accounts" },
    { key: "settings", label: "Settings", icon: SettingsIcon, go: () => setView({ name: "settings" }), active: view.name === "settings" },
  ];

  return (
    <div className="flex h-full">
      <nav className="flex w-60 shrink-0 flex-col gap-1 border-r bg-sidebar p-3" aria-label="Main">
        <div className="mb-4 mt-1"><Logo /></div>
        {nav.map((n) => (
          <button
            key={n.key}
            type="button"
            onClick={n.go}
            aria-current={n.active ? "page" : undefined}
            className={cn(
              "flex items-center gap-2.5 rounded-lg px-2.5 py-2 text-sm font-medium transition-colors cursor-pointer",
              n.active ? "bg-card shadow-xs text-foreground" : "text-muted-foreground hover:bg-card/60 hover:text-foreground",
            )}
          >
            <n.icon className="size-4" aria-hidden /> <span className="flex-1 text-left">{n.label}</span>
            {!!n.badge && <span className="rounded-full bg-primary px-1.5 text-[11px] text-primary-foreground">{n.badge}</span>}
          </button>
        ))}
        {drafts.length > 0 && (
          <div className="mt-4 flex flex-col gap-0.5">
            <div className="px-2.5 pb-1 text-xs font-medium uppercase tracking-wide text-muted-foreground">Drafts</div>
            {drafts.map((d) => (
              <button
                key={d.id}
                type="button"
                onClick={() => setView({ name: "compose", id: d.id })}
                className={cn("truncate rounded-md px-2.5 py-1.5 text-left text-sm hover:bg-card/60 cursor-pointer", current?.id === d.id && view.name === "compose" && "bg-card")}
                title={d.title}
              >
                {d.title}
              </button>
            ))}
          </div>
        )}
        <div className="mt-auto">
          <button
            type="button"
            onClick={() => setView(ready ? { name: "settings" } : { name: "onboarding" })}
            className="flex w-full items-center gap-2 rounded-lg px-2.5 py-2 text-left text-xs text-muted-foreground hover:bg-card/60 cursor-pointer"
          >
            {ready ? <CircleCheck className="size-4 text-success" aria-hidden /> : <CircleAlert className="size-4 text-warning" aria-hidden />}
            <span className="truncate">{ready ? state.identity.email : "Connect your email"}</span>
          </button>
        </div>
      </nav>

      <main className="flex-1 overflow-y-auto px-6" id="main">
        {view.name === "onboarding" && (
          <Onboarding
            state={state}
            onChange={(s) => {
              setState(s);
              const ok = (s.identity.transport.kind === "web_relay" && s.identity.transport.verified) || s.identity.transport.kind === "smtp";
              if (ok && s.kernel_tree) setView({ name: "compose" });
            }}
          />
        )}
        {view.name === "compose" &&
          (current && current.status === "draft" ? (
            <Composer
              key={`${current.id}-v${current.version}`}
              sub={current}
              signer={{ name: state.identity.name, email: state.identity.email }}
              onChange={upsert}
              onSend={setModal}
              onDiscard={async () => {
                await api.discard(current.id);
                setSubs((xs) => xs.filter((x) => x.id !== current.id));
                setView({ name: "compose" });
              }}
            />
          ) : (
            <Dropzone
              onStaged={(s) => {
                upsert(s);
                setView({ name: "compose", id: s.id });
              }}
            />
          ))}
        {view.name === "submissions" && (
          <Submissions
            subs={subs.filter((s) => s.status !== "draft" || s.versions.some((v) => v.sent_at || v.reflected_at))}
            onOpen={(s) => setView(s.status === "draft" && !s.versions.some((v) => v.sent_at) ? { name: "compose", id: s.id } : { name: "thread", id: s.id })}
            onRefresh={setSubs}
          />
        )}
        {view.name === "thread" && current && (
          <Thread
            key={current.id}
            sub={current}
            onBack={() => setView({ name: "submissions" })}
            onChange={upsert}
            onSend={setModal}
            onRerolled={(s) => {
              upsert(s);
              setView({ name: "compose", id: s.id });
            }}
          />
        )}
        {view.name === "inbox" && <InboxPage key={inboxKey} hasAccount={mailAccounts.length > 0} onConnect={() => setView({ name: "accounts" })} />}
        {view.name === "accounts" && (
          <Accounts
            name={state.identity.name}
            email={state.identity.email}
            identity={state.identity}
            onUseRelay={() => setView({ name: "onboarding" })}
            onChange={(a) => {
              setMailAccounts(a);
              api.appState().then(setState).catch(() => {});
            }}
            onTransportChange={() => {
              api.appState().then(setState).catch(() => {});
            }}
          />
        )}
        {view.name === "settings" && <Settings state={state} mailAccounts={mailAccounts} onChange={setState} dark={dark} setDark={setDark} />}
      </main>

      <SendModal
        preview={modal}
        onClose={() => setModal(null)}
        onSent={async (o) => {
          const id = modal?.submission.id;
          if (!id) return;
          const s = await api.get(id);
          upsert(s);
          if (o.kind === "submit_to_maintainers") setView({ name: "thread", id });
        }}
      />
    </div>
  );
}

export function App() {
  return (
    <ToastProvider>
      <TooltipProvider>
        <Shell />
      </TooltipProvider>
    </ToastProvider>
  );
}
