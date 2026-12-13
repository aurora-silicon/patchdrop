import { Bot, Copy, FolderGit2, Mail, Moon, Sun, Wrench } from "lucide-react";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { useToast } from "@/components/common";
import { api, errorText, pickPaths } from "@/lib/api";
import { mailApi } from "@/lib/mailApi";
import type { MailAccount } from "@/lib/mailTypes";
import type { AppState } from "@/lib/types";

function CopyBlock({ text, label }: { text: string; label: string }) {
  const toast = useToast();
  return (
    <div className="relative">
      <pre className="overflow-x-auto rounded-lg bg-muted/60 p-3 pr-12 font-mono text-xs" aria-label={label}>{text}</pre>
      <Button
        size="icon"
        variant="ghost"
        className="absolute right-1 top-1"
        aria-label={`Copy ${label}`}
        onClick={() => navigator.clipboard.writeText(text).then(() => toast("Copied."))}
      >
        <Copy />
      </Button>
    </div>
  );
}

export function Settings({
  state,
  mailAccounts = [],
  onChange,
  dark,
  setDark,
}: {
  state: AppState;
  mailAccounts?: MailAccount[];
  onChange: (s: AppState) => void;
  dark: boolean;
  setDark: (d: boolean) => void;
}) {
  const toast = useToast();
  const t = state.identity.transport;
  const smtpAccounts = mailAccounts.filter((a) => a.auth !== "oauth2" && !(t.kind === "smtp" && t.user.toLowerCase() === a.login.toLowerCase()));
  const run = async (f: () => Promise<AppState>, ok: string) => {
    try {
      onChange(await f());
      toast(ok);
    } catch (e) {
      toast(errorText(e), "error");
    }
  };
  return (
    <div className="mx-auto flex max-w-3xl flex-col gap-5 py-8">
      <h1 className="text-2xl font-semibold tracking-tight">Settings</h1>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2"><Mail className="size-4" aria-hidden /> Email</CardTitle>
          <CardDescription>
            {state.identity.name} &lt;{state.identity.email}&gt; ·{" "}
            {t.kind === "web_relay" ? "kernel.org web relay" : t.kind === "smtp" ? `${t.server}:${t.port}` : "not connected"}
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          <div className="flex flex-col gap-1 rounded-lg border p-3" data-testid="patatt-setting">
            <div className="flex items-start gap-2.5">
              <input
                id="patatt-signing"
                type="checkbox"
                className="mt-0.5 size-4 shrink-0 accent-[var(--primary)]"
                checked={state.patatt_signing}
                disabled={t.kind !== "smtp"}
                onChange={(e) => run(() => api.setPatattSigning(e.target.checked), e.target.checked ? "Your patches will carry a patatt signature." : "patatt signing is off.")}
                aria-describedby="patatt-hint"
              />
              <label htmlFor="patatt-signing" className="text-sm font-medium">
                Cryptographic signature (patatt), separate from your sign-off
              </label>
            </div>
            <p id="patatt-hint" className="text-xs text-muted-foreground">
              {t.kind === "web_relay"
                ? "Always on with the kernel.org web relay: it is how the relay knows the mail is from you. The key stays in your keychain."
                : "Optional. Adds a signature header that proves the email came from you. It does not replace your Signed-off-by (DCO) line, which you certify for each version when you send. The key stays in your keychain."}
            </p>
          </div>
          {smtpAccounts.length > 0 && (
            <div className="flex flex-wrap gap-2">
              {smtpAccounts.map((a) => (
                <Button
                  key={a.id}
                  variant="secondary"
                  size="sm"
                  data-testid="settings-use-for-patches"
                  onClick={() =>
                    run(async () => {
                      await mailApi.useForPatches(a.id);
                      return api.appState();
                    }, `Patches will now be sent through ${a.login}.`)
                  }
                >
                  Send patches through {a.login}
                </Button>
              ))}
            </div>
          )}
          <Button className="w-fit" variant="outline" onClick={() => run(() => api.forgetAccount(), "Account removed from this computer.")}>
            Disconnect and remove saved passwords
          </Button>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2"><FolderGit2 className="size-4" aria-hidden /> Kernel source</CardTitle>
          <CardDescription>{state.kernel_tree ?? "Not set"}</CardDescription>
        </CardHeader>
        <CardContent>
          <Button variant="outline" onClick={async () => { const [p] = await pickPaths({ directory: true, title: "Choose your Linux kernel source folder" }); if (p) run(() => api.setKernelTree(p), "Kernel source updated."); }}>
            Choose folder
          </Button>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2"><Bot className="size-4" aria-hidden /> AI assistants (MCP)</CardTitle>
          <CardDescription>
            Let Claude Code, Claude Desktop or Cursor stage patches, read reviews and draft replies. They can never send: every email needs your click here.
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-3 text-sm">
          <div>
            <div className="mb-1 font-medium">Claude Code</div>
            <CopyBlock label="Claude Code command" text={state.mcp.claude_code} />
          </div>
          <div>
            <div className="mb-1 font-medium">Claude Desktop / Cursor (mcpServers config)</div>
            <CopyBlock label="MCP config" text={state.mcp.claude_desktop} />
          </div>
          {state.mcp.url && (
            <div className="text-xs text-muted-foreground">
              Local HTTP endpoint: <code>{state.mcp.url}</code> (token in mcp.json in PatchDrop's data folder).
            </div>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2"><Wrench className="size-4" aria-hidden /> Patch engine</CardTitle>
          <CardDescription>Tools PatchDrop runs for you.</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-wrap gap-2 text-sm">
          <Badge variant={state.engine.b4 ? "success" : "destructive"}>b4 {state.engine.b4 ?? "missing"}</Badge>
          <Badge variant={state.engine.git ? "success" : "destructive"}>{state.engine.git ?? "git missing"}</Badge>
          <Badge variant={state.engine.perl ? "success" : "destructive"}>{state.engine.perl ? "perl" : "perl missing"}</Badge>
          <Badge variant={state.engine.python ? "success" : "secondary"}>{state.engine.python ?? "python missing"}</Badge>
          {state.engine.problems.map((p) => <p key={p} className="w-full text-destructive">{p}</p>)}
          {!state.engine.b4 && <Button size="sm" onClick={() => run(() => api.installEngine(), "Patch engine installed.")}>Set up patch engine</Button>}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Appearance &amp; privacy</CardTitle>
          <CardDescription>PatchDrop has no telemetry. It only talks to lore.kernel.org, Patchwork and the mail service you connected.</CardDescription>
        </CardHeader>
        <CardContent>
          <Button variant="outline" onClick={() => setDark(!dark)}>{dark ? <Sun /> : <Moon />} {dark ? "Light" : "Dark"} theme</Button>
        </CardContent>
      </Card>
      <p className="text-center text-xs text-muted-foreground">PatchDrop {state.version} · MIT licensed</p>
    </div>
  );
}
