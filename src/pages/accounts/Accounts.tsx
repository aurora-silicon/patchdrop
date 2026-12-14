import * as React from "react";
import { Mail, Trash2 } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { useToast } from "@/components/common";
import { errorText } from "@/lib/api";
import { mailApi } from "@/lib/mailApi";
import type { MailAccount } from "@/lib/mailTypes";
import type { Identity } from "@/lib/types";
import { LinkAccount } from "./LinkAccount";

export function Accounts({
  name,
  email,
  identity,
  onUseRelay,
  onChange,
  onTransportChange,
}: {
  name: string;
  email: string;
  identity?: Identity;
  onUseRelay: () => void;
  onChange?: (a: MailAccount[]) => void;
  onTransportChange?: () => void;
}) {
  const toast = useToast();
  const [accounts, setAccounts] = React.useState<MailAccount[] | null>(null);
  const set = React.useCallback(
    (a: MailAccount[]) => {
      setAccounts(a);
      onChange?.(a);
    },
    [onChange],
  );
  React.useEffect(() => {
    mailApi.accounts().then(set).catch((e) => toast(errorText(e), "error"));
  }, [set, toast]);

  return (
    <div className="mx-auto flex max-w-3xl flex-col gap-5 py-8">
      <header>
        <h1 className="text-2xl font-semibold tracking-tight">Mail accounts</h1>
        <p className="text-sm text-muted-foreground">Read kernel mail and reply from PatchDrop. Patches can still go through the kernel.org web relay if you prefer.</p>
      </header>
      {accounts?.map((a) => {
        const usedForPatches = identity?.transport.kind === "smtp" && identity.transport.user.toLowerCase() === a.login.toLowerCase();
        return (
          <Card key={a.id}>
            <CardContent className="flex flex-col gap-2 pt-5 text-sm" data-testid="account-card">
              <div className="flex flex-wrap items-center gap-2">
                <Mail className="size-4" aria-hidden />
                <span className="font-medium">{a.login}</span>
                <Badge variant="secondary">{a.provider}</Badge>
                {usedForPatches && <Badge variant="success">Used for patches</Badge>}
                {a.problem && <Badge variant="warning">{a.problem}</Badge>}
                <Button
                  size="sm"
                  variant="ghost"
                  className="ml-auto"
                  aria-label={`Remove ${a.login}`}
                  onClick={async () => {
                    await mailApi.removeAccount(a.id);
                    set((accounts ?? []).filter((x) => x.id !== a.id));
                  }}
                >
                  <Trash2 aria-hidden /> Remove
                </Button>
              </div>
              <label className="flex flex-wrap items-center gap-2">
                <span className="text-muted-foreground">Send as</span>
                <select
                  className="h-8 rounded-md border bg-background px-2"
                  value={a.default_from}
                  onChange={async (e) => {
                    try {
                      const u = await mailApi.setDefaultFrom(a.id, e.target.value);
                      set((accounts ?? []).map((x) => (x.id === u.id ? u : x)));
                      onTransportChange?.();
                    } catch (err) {
                      toast(errorText(err), "error");
                    }
                  }}
                >
                  {a.identities.map((i) => <option key={i.email} value={i.email}>{i.name} &lt;{i.email}&gt;</option>)}
                </select>
                <span className="text-xs text-muted-foreground">Your Signed-off-by and patch signature use this address too.</span>
              </label>
              {a.auth !== "oauth2" && !usedForPatches && (
                <div className="pt-1">
                  <Button
                    size="sm"
                    variant="outline"
                    data-testid="use-for-patches"
                    onClick={async () => {
                      try {
                        await mailApi.useForPatches(a.id);
                        onTransportChange?.();
                        toast(`Patches will now be sent through ${a.login}.`);
                      } catch (err) {
                        toast(errorText(err), "error");
                      }
                    }}
                  >
                    Send patches through {a.login}
                  </Button>
                </div>
              )}
            </CardContent>
          </Card>
        );
      })}
      <LinkAccount defaultName={name} defaultEmail={email} onUseRelay={onUseRelay} onLinked={(a) => set([...(accounts ?? []).filter((x) => x.id !== a.id), a])} />
    </div>
  );
}
