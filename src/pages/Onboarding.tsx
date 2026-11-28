import * as React from "react";
import { CheckCircle2, FolderGit2, KeyRound, Mail, ShieldCheck, Sparkles } from "lucide-react";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input, Label } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { Tooltip } from "@/components/ui/tooltip";
import { api, errorText, pickPaths } from "@/lib/api";
import type { AppState } from "@/lib/types";
import { Spinner, useToast } from "@/components/common";
import { cn } from "@/lib/utils";

export function Onboarding({ state, onChange }: { state: AppState; onChange: (s: AppState) => void }) {
  const toast = useToast();
  const id = state.identity;
  const relayPending = id.transport.kind === "web_relay" && !id.transport.verified;
  const connected =
    (id.transport.kind === "web_relay" && id.transport.verified) || id.transport.kind === "smtp";
  const [choice, setChoice] = React.useState<"relay" | "smtp">("relay");
  const [name, setName] = React.useState(id.name);
  const [email, setEmail] = React.useState(id.email);
  const [code, setCode] = React.useState("");
  const [password, setPassword] = React.useState("");
  const [advanced, setAdvanced] = React.useState(false);
  const [server, setServer] = React.useState("");
  const [port, setPort] = React.useState("");
  const [busy, setBusy] = React.useState(false);

  const run = async (f: () => Promise<AppState>, ok?: string) => {
    setBusy(true);
    try {
      onChange(await f());
      if (ok) toast(ok);
    } catch (e) {
      toast(errorText(e), "error");
    } finally {
      setBusy(false);
    }
  };

  const valid = name.trim().length > 1 && /.+@.+\..+/.test(email);

  return (
    <div className="mx-auto flex max-w-3xl flex-col gap-6 py-10">
      <header className="flex flex-col gap-2">
        <h1 className="text-2xl font-semibold tracking-tight">Welcome to PatchDrop</h1>
        <p className="text-muted-foreground">
          Send your fix or design proposal to the Linux kernel maintainers. Two quick steps and you're ready: connect your email, then show PatchDrop where your kernel source lives.
        </p>
      </header>

      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <span className="flex size-6 items-center justify-center rounded-full bg-primary text-xs font-semibold text-primary-foreground">1</span>
            <CardTitle>Connect your email</CardTitle>
            {connected && <Badge variant="success"><CheckCircle2 aria-hidden /> Connected as {id.email}</Badge>}
          </div>
          <CardDescription>Patches are sent as plain email under your name. Your password and signing key stay in your computer's keychain.</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-5">
          <div className="grid gap-3 sm:grid-cols-2" role="radiogroup" aria-label="How to send email">
            {(
              [
                { v: "relay", icon: Sparkles, title: "Kernel.org Web Relay", tag: "Recommended", text: "No mail server setup. Verify your address once with a code we email you." },
                { v: "smtp", icon: Mail, title: "Your own email account", tag: "", text: "Gmail, Outlook, Fastmail or any provider with an app password. Also needed to reply in threads." },
              ] as const
            ).map((o) => (
              <button
                key={o.v}
                type="button"
                role="radio"
                aria-checked={choice === o.v}
                onClick={() => setChoice(o.v)}
                className={cn(
                  "flex flex-col gap-1.5 rounded-xl border p-4 text-left transition-colors cursor-pointer",
                  choice === o.v ? "border-primary bg-primary/5 ring-1 ring-primary" : "hover:bg-muted/50",
                )}
              >
                <span className="flex items-center gap-2 font-medium">
                  <o.icon className="size-4 text-primary" aria-hidden /> {o.title}
                  {o.tag && <Badge>{o.tag}</Badge>}
                </span>
                <span className="text-sm text-muted-foreground">{o.text}</span>
              </button>
            ))}
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="ob-name">Your name</Label>
              <Input id="ob-name" value={name} onChange={(e) => setName(e.target.value)} placeholder="Jane Doe" autoComplete="name" />
              <span className="text-xs text-muted-foreground">Use your real name; it goes in your sign-off.</span>
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="ob-email">Email</Label>
              <Input id="ob-email" type="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="jane@example.org" autoComplete="email" />
            </div>
          </div>

          {choice === "relay" ? (
            relayPending ? (
              <form
                className="flex flex-col gap-2 rounded-lg bg-muted/50 p-4"
                onSubmit={(e) => {
                  e.preventDefault();
                  run(() => api.verifyWebRelay(code), "Email verified. You're ready to send.");
                }}
              >
                <Label htmlFor="ob-code">We emailed a confirmation code to {id.email}. Paste it here:</Label>
                <div className="flex gap-2">
                  <Input id="ob-code" value={code} onChange={(e) => setCode(e.target.value)} placeholder="Paste the code from the email" className="font-mono" />
                  <Button type="submit" disabled={busy || !code.trim()}>Confirm</Button>
                </div>
                <button type="button" className="self-start text-xs text-muted-foreground underline cursor-pointer" onClick={() => run(() => api.startWebRelay(name, email), "New code sent.")}>
                  Send a new code
                </button>
              </form>
            ) : (
              <div className="flex items-center gap-3">
                <Button disabled={!valid || busy} onClick={() => run(() => api.startWebRelay(name, email), "Check your inbox for the confirmation code.")}>
                  <ShieldCheck /> Verify my email
                </Button>
                {busy && <Spinner label="Contacting kernel.org…" />}
              </div>
            )
          ) : (
            <form
              className="flex flex-col gap-3"
              onSubmit={(e) => {
                e.preventDefault();
                run(
                  () => api.saveSmtp({ name, email, password, server: server || undefined, port: port ? Number(port) : undefined }),
                  "Email account connected.",
                );
              }}
            >
              <div className="flex gap-2">
                <Tooltip content="One-click sign-in needs PatchDrop's OAuth app registration; use an app password for now.">
                  <span><Button variant="outline" disabled>Sign in with Google</Button></span>
                </Tooltip>
                <Tooltip content="One-click sign-in needs PatchDrop's OAuth app registration; use an app password for now.">
                  <span><Button variant="outline" disabled>Sign in with Microsoft</Button></span>
                </Tooltip>
              </div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="ob-pass">App password</Label>
                <Input id="ob-pass" type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="off" placeholder="xxxx xxxx xxxx xxxx" />
                <span className="text-xs text-muted-foreground">
                  Create one in your email provider's security settings (it's different from your normal password). Stored in your keychain only.
                </span>
              </div>
              <button type="button" className="self-start text-xs text-muted-foreground underline cursor-pointer" onClick={() => setAdvanced(!advanced)} aria-expanded={advanced}>
                {advanced ? "Hide" : "Show"} server settings
              </button>
              {advanced && (
                <div className="grid grid-cols-3 gap-2">
                  <Input className="col-span-2" value={server} onChange={(e) => setServer(e.target.value)} placeholder="smtp.example.org (auto-detected)" aria-label="Mail server" />
                  <Input value={port} onChange={(e) => setPort(e.target.value)} placeholder="587" aria-label="Port" inputMode="numeric" />
                </div>
              )}
              <Button type="submit" className="self-start" disabled={!valid || !password || busy}>
                <KeyRound /> Connect account
              </Button>
            </form>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <span className="flex size-6 items-center justify-center rounded-full bg-primary text-xs font-semibold text-primary-foreground">2</span>
            <CardTitle>Your kernel source</CardTitle>
            {state.kernel_tree && <Badge variant="success"><CheckCircle2 aria-hidden /> {state.kernel_tree}</Badge>}
          </div>
          <CardDescription>PatchDrop uses it to find the right maintainers and run the kernel's style checks. It never changes your files or branches.</CardDescription>
        </CardHeader>
        <CardContent>
          <Button
            variant="outline"
            onClick={async () => {
              const [p] = await pickPaths({ directory: true, title: "Choose your Linux kernel source folder" });
              if (p) run(() => api.setKernelTree(p), "Kernel source found.");
            }}
          >
            <FolderGit2 /> {state.kernel_tree ? "Choose a different folder" : "Choose folder"}
          </Button>
        </CardContent>
      </Card>

      {!state.engine.ready && (
        <Card>
          <CardHeader>
            <CardTitle>Patch engine</CardTitle>
            <CardDescription>
              PatchDrop runs b4, the kernel community's patch tool, in a private environment. {state.engine.problems.join(" ")}
            </CardDescription>
          </CardHeader>
          <CardContent>
            <Button onClick={() => run(() => api.installEngine(), "Patch engine installed.")} disabled={busy}>
              Set up patch engine
            </Button>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
