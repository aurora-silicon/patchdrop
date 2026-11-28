import { describe, expect, it, vi, beforeEach } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { TooltipProvider } from "@/components/ui/tooltip";
import { ToastProvider } from "./common";
import { DcoStep } from "./DcoStep";
import type { DcoStatus, Submission } from "@/lib/types";

const certifyDco = vi.fn();
vi.mock("@/lib/api", () => ({
  api: { certifyDco: (id: string, req: unknown) => certifyDco(id, req) },
  errorText: (e: unknown) => String(e),
}));

const ME = { name: "Example Dev", email: "dev@example.org" };
const ANN = "Ann Author <ann@example.org>";

function sub(version: number, dco: Partial<DcoStatus> = {}): Submission {
  return {
    id: "s1",
    title: "foo: two fixes",
    version,
    patches: [
      { index: 1, title: "foo: mine", author: "Example Dev <dev@example.org>", signed_off_by: ["Example Dev <dev@example.org>"] },
      { index: 2, title: "foo: Ann's", author: ANN, signed_off_by: [ANN] },
    ],
    preflight: {
      ok: false,
      summary: "",
      issues: [],
      blockers: [],
      autofixes: [],
      ran_at: 0,
      dco: {
        dco_version: "1.1",
        signer: "Example Dev <dev@example.org>",
        signoff_line: "Signed-off-by: Example Dev <dev@example.org>",
        version,
        certified: false,
        certification: null,
        patches: [
          { index: 1, title: "foo: mine", author: "Example Dev <dev@example.org>", signoffs: ["Example Dev <dev@example.org>"], sender_signed: true, author_signed: true, author_differs: false, sender_last: true, state: "signed" },
          { index: 2, title: "foo: Ann's", author: ANN, signoffs: [ANN], sender_signed: false, author_signed: true, author_differs: true, sender_last: false, state: "missing" },
        ],
        ...dco,
      },
    },
  } as unknown as Submission;
}

const wrap = (ui: React.ReactNode) => <ToastProvider><TooltipProvider>{ui}</TooltipProvider></ToastProvider>;

describe("Sign-off (DCO) step", () => {
  beforeEach(() => certifyDco.mockReset().mockResolvedValue(sub(1, { certified: true })));

  it("shows the DCO 1.1 text, the summary, the identity and per-patch status", () => {
    render(wrap(<DcoStep sub={sub(1)} signer={ME} onChange={() => {}} />));
    const text = screen.getByRole("region", { name: /Developer Certificate of Origin 1.1/ });
    expect(text).toHaveTextContent("Developer's Certificate of Origin 1.1");
    expect(text).toHaveTextContent("(c) The contribution was provided directly to me by some other");
    expect(text).toHaveTextContent("including my sign-off) is maintained indefinitely");
    expect(screen.getByRole("list", { name: "Plain-English summary" }).children).toHaveLength(4);
    expect(screen.getByTestId("dco-signoff-line")).toHaveTextContent("Signed-off-by: Example Dev <dev@example.org>");
    const rows = screen.getAllByTestId("dco-patch");
    expect(rows[0]).toHaveTextContent("Signed");
    expect(rows[1]).toHaveTextContent("Sign-off missing");
    expect(rows[1]).toHaveTextContent(`From: ${ANN} will be kept`);
  });

  it("the button stays disabled until the human ticks the box", async () => {
    const onChange = vi.fn();
    render(wrap(<DcoStep sub={sub(1)} signer={ME} onChange={onChange} />));
    const button = screen.getByTestId("dco-certify");
    expect(button).toBeDisabled();
    await userEvent.click(button);
    expect(certifyDco).not.toHaveBeenCalled();
    const box = screen.getByLabelText("I certify the Developer Certificate of Origin 1.1 for these patches");
    expect(box).not.toBeChecked();
    await userEvent.click(box);
    expect(button).toBeEnabled();
    await userEvent.click(button);
    await waitFor(() => expect(certifyDco).toHaveBeenCalledWith("s1", { version: 1, dco_version: "1.1", certified: true }));
    expect(onChange).toHaveBeenCalled();
  });

  it("starts unticked again for every new version", async () => {
    const { rerender } = render(wrap(<DcoStep sub={sub(1)} signer={ME} onChange={() => {}} />));
    await userEvent.click(screen.getByTestId("dco-tick"));
    expect(screen.getByTestId("dco-tick")).toBeChecked();
    rerender(wrap(<DcoStep sub={sub(2)} signer={ME} onChange={() => {}} />));
    expect(screen.getByTestId("dco-tick")).not.toBeChecked();
    expect(screen.getByTestId("dco-certify")).toBeDisabled();
  });

  it("shows who certified which version, without a checkbox", () => {
    const cert = { name: "Example Dev", email: "dev@example.org", dco_version: "1.1", certified_at: 0, version: 3, tip: "abc", added_to: [2] };
    render(wrap(<DcoStep sub={sub(3, { certified: true, certification: cert })} signer={ME} onChange={() => {}} />));
    expect(screen.getByTestId("dco-certified")).toHaveTextContent("Certified for v3 by Example Dev <dev@example.org>");
    expect(screen.queryByTestId("dco-tick")).toBeNull();
  });

  it("can't be certified while an author hasn't signed off", () => {
    const s = sub(1);
    s.preflight!.dco!.patches[1] = { ...s.preflight!.dco!.patches[1], author_signed: false, signoffs: [], state: "author_unsigned" };
    render(wrap(<DcoStep sub={s} signer={ME} onChange={() => {}} />));
    expect(screen.getByTestId("dco-tick")).toBeDisabled();
    expect(screen.getByTestId("dco-certify")).toBeDisabled();
    expect(screen.getAllByTestId("dco-patch")[1]).toHaveTextContent("Author hasn't signed off");
  });
});
