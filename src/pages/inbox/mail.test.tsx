import { beforeEach, describe, expect, it } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { TooltipProvider } from "@/components/ui/tooltip";
import { ToastProvider } from "@/components/common";
import { mailMockSent, resetMailMock } from "@/lib/mailMock";
import { InboxPage } from "./Inbox";
import { Accounts } from "@/pages/accounts/Accounts";
import { LinkAccount } from "@/pages/accounts/LinkAccount";
import { api } from "@/lib/api";

const wrap = (ui: React.ReactNode) => render(<ToastProvider><TooltipProvider>{ui}</TooltipProvider></ToastProvider>);

describe("Inbox", () => {
  beforeEach(() => resetMailMock());

  it("lists kernel traffic, replies list-correct, and sends only after the human click", async () => {
    const u = userEvent.setup();
    wrap(<InboxPage hasAccount onConnect={() => {}} />);
    const list = await screen.findByTestId("inbox-list");
    expect(within(list).getByText(/Reply to your patch/)).toBeInTheDocument();
    expect(within(list).getByText(/Review request/)).toBeInTheDocument();
    expect(within(list).getAllByText(/CI \/ bot/).length).toBeGreaterThan(0);

    await u.click(within(list).getByText(/load VCE firmware/));
    const replyButtons = await screen.findAllByRole("button", { name: /Reply/ });
    await u.click(replyButtons[1]);
    const box = (await screen.findByLabelText("Your reply")) as HTMLTextAreaElement;
    expect(box.value).toMatch(/^On .*, Rita Reviewer wrote:\n> /);

    // Top-posting is caught before anything can be sent.
    await u.clear(box);
    await u.type(box, "Yes, resume too.{enter}{enter}> Does this also happen after resume?{enter}");
    expect(screen.getByTestId("netiquette")).toHaveTextContent("top-posting");
    await u.click(screen.getByTestId("mail-review-send"));
    expect(await screen.findByTestId("mail-confirm-send")).toBeDisabled();
    expect(mailMockSent).toHaveLength(0);
    await u.click(screen.getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());

    await u.clear(box);
    await u.type(box, "> Does this also happen after resume?{enter}{enter}Yes; v2 moves the resume path to the same order.{enter}");
    expect(await screen.findByTestId("netiquette-ok")).toBeInTheDocument();
    await u.click(screen.getByTestId("mail-review-send"));
    const raw = await screen.findByTestId("mail-raw");
    expect(raw).toHaveTextContent("In-Reply-To: <rev-1@amd.com>");
    expect(raw).toHaveTextContent("References: <vce-v1@patchdrop.example> <rev-1@amd.com>");
    expect(raw).toHaveTextContent("Cc: amd-gfx@lists.freedesktop.org");
    expect(raw).toHaveTextContent("text/plain");
    expect(mailMockSent).toHaveLength(0);
    await u.click(screen.getByTestId("mail-confirm-send"));
    await waitFor(() => expect(mailMockSent).toHaveLength(1));
  });

  it("applies a patch from a thread to a new branch", async () => {
    const u = userEvent.setup();
    wrap(<InboxPage hasAccount onConnect={() => {}} />);
    await u.click(await screen.findByText(/cs42l84: report jack type/));
    await u.click(await screen.findByTestId("apply-to-tree"));
    expect(await screen.findByText(/Your current branch wasn't touched/)).toBeInTheDocument();
  });
});

describe("LinkAccount", () => {
  beforeEach(() => resetMailMock());

  it("links an iCloud+ custom domain: login is the primary address, From is the custom domain", async () => {
    const u = userEvent.setup();
    let linked: { login: string; default_from: string } | null = null;
    wrap(<LinkAccount defaultName="Pat Developer" defaultEmail="pat@patchdrop.example" onLinked={(a) => (linked = a)} />);
    await u.click(screen.getByTestId("la-find"));
    expect(await screen.findByTestId("la-hint")).toHaveTextContent("primary iCloud address");
    expect(screen.getByTestId("deliverability")).toHaveTextContent("DMARC");
    await u.type(screen.getByLabelText(/primary iCloud address/), "pat.dev@icloud.com");
    await u.type(screen.getByLabelText("App password"), "wrong");
    await u.click(screen.getByTestId("la-test"));
    expect(await screen.findByTestId("probe-report")).toHaveTextContent("app-specific password");
    expect(screen.getByTestId("la-save")).toBeDisabled();

    await u.clear(screen.getByLabelText("App password"));
    await u.type(screen.getByLabelText("App password"), "abcd-efgh-ijkl-mnop");
    await u.click(screen.getByTestId("la-test"));
    await waitFor(() => expect(screen.getByTestId("probe-report")).toHaveTextContent("will send as pat@patchdrop.example"));
    await u.click(screen.getByTestId("la-save"));
    await waitFor(() => expect(linked).toMatchObject({ login: "pat.dev@icloud.com", default_from: "pat@patchdrop.example" }));
  });

  it("warns before testing when a non-iCloud Apple ID is entered for iCloud Mail", async () => {
    const u = userEvent.setup();
    wrap(<LinkAccount defaultName="Pat Developer" defaultEmail="pat@patchdrop.example" onLinked={() => {}} />);
    await u.click(screen.getByTestId("la-find"));
    const login = await screen.findByLabelText(/primary iCloud address/);
    await u.type(login, "pat@gmail.com");
    expect(screen.getByTestId("icloud-login-warning")).toHaveTextContent(
      "iCloud Mail signs in with your @icloud.com address (Settings > Apple Account > iCloud > iCloud Mail on a Mac/iPhone shows it), not your Apple ID email.",
    );
    await u.clear(login);
    await u.type(login, "pat@icloud.com");
    expect(screen.queryByTestId("icloud-login-warning")).toBeNull();
  });

  it("persists the accepted bare iCloud login returned by probe", async () => {
    const u = userEvent.setup();
    let linked: { login: string; default_from: string } | null = null;
    wrap(<LinkAccount defaultName="Pat Developer" defaultEmail="pat@patchdrop.example" onLinked={(a) => (linked = a)} />);
    await u.click(screen.getByTestId("la-find"));
    await u.type(await screen.findByLabelText(/primary iCloud address/), "pat.dev@icloud.com");
    await u.type(screen.getByLabelText("App password"), "bare-only");
    await u.click(screen.getByTestId("la-test"));
    await waitFor(() => expect(screen.getByTestId("la-save")).toBeEnabled());
    await u.click(screen.getByTestId("la-save"));
    await waitFor(() => expect(linked).toMatchObject({ login: "pat.dev", default_from: "pat@patchdrop.example" }));
  });

  it("asks before trusting a self-signed certificate", async () => {
    const u = userEvent.setup();
    wrap(<LinkAccount defaultName="Pat Developer" defaultEmail="pat@selfhosted.test" onLinked={() => {}} />);
    await u.click(screen.getByTestId("la-find"));
    await u.type(await screen.findByLabelText("Password"), "secret");
    await u.click(screen.getByTestId("la-test"));
    const prompt = await screen.findByTestId("trust-prompt");
    const trust = within(prompt).getByRole("button", { name: /Trust this certificate/ });
    expect(trust).toBeDisabled();
    await u.click(within(prompt).getByRole("checkbox"));
    await u.click(trust);
    await waitFor(() => expect(screen.queryByTestId("trust-prompt")).toBeNull());
    expect(screen.getByTestId("la-save")).toBeEnabled();
  });

  it("offers sending patches through a linked SMTP account when web relay is active", async () => {
    const u = userEvent.setup();
    await api.startWebRelay("Pat Developer", "pat@patchdrop.example");
    const st = await api.verifyWebRelay("code123");
    let current = st.identity;
    const { rerender } = wrap(
      <Accounts
        name={current.name}
        email={current.email}
        identity={current}
        onUseRelay={() => {}}
        onTransportChange={async () => {
          current = (await api.appState()).identity;
        }}
      />,
    );
    await u.click(screen.getByTestId("la-find"));
    await u.type(await screen.findByLabelText(/primary iCloud address/), "pat.dev@icloud.com");
    await u.type(screen.getByLabelText("App password"), "abcd-efgh-ijkl-mnop");
    await u.click(screen.getByTestId("la-test"));
    await waitFor(() => expect(screen.getByTestId("la-save")).toBeEnabled());
    await u.click(screen.getByTestId("la-save"));

    const switchBtn = await screen.findByTestId("use-for-patches");
    expect(switchBtn).toHaveTextContent("Send patches through pat.dev@icloud.com");
    await u.click(switchBtn);
    await waitFor(async () => {
      const next = await api.appState();
      expect(next.identity.transport.kind).toBe("smtp");
      current = next.identity;
    });
    rerender(
      <ToastProvider>
        <TooltipProvider>
          <Accounts name={current.name} email={current.email} identity={current} onUseRelay={() => {}} />
        </TooltipProvider>
      </ToastProvider>,
    );
    expect(screen.getByText("Used for patches")).toBeInTheDocument();
  });
});
