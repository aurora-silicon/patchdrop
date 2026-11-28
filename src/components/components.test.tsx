import { describe, expect, it, vi, beforeEach } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { TooltipProvider } from "@/components/ui/tooltip";
import { ToastProvider } from "./common";
import { RecipientPills } from "./RecipientPills";
import { SendModal } from "./SendModal";
import type { SendPreview } from "@/lib/types";

const confirmSend = vi.fn();
const cancelApproval = vi.fn();
vi.mock("@/lib/api", () => ({
  api: {
    confirmSend: (id: string) => confirmSend(id),
    cancelApproval: (id: string) => cancelApproval(id),
  },
  errorText: (e: unknown) => String(e),
}));

const wrap = (ui: React.ReactNode) => render(<ToastProvider><TooltipProvider>{ui}</TooltipProvider></ToastProvider>);

function preview(origin: string): SendPreview {
  return {
    request: { id: "appr-1", submission_id: "s1", kind: "submit_to_maintainers", origin, created: 0, note: "v2 addresses Rita's comments" },
    submission: { id: "s1", title: "drm/radeon: fix VCE", mode: "patch", version: 2 } as SendPreview["submission"],
    rendered: [{ subject: "[PATCH v2] drm/radeon: fix VCE", from: "Me <me@x>", to: ["Alex <alex@amd.com>"], cc: ["amd-gfx@lists.freedesktop.org"], raw: "..." }],
    warnings: [],
  };
}

describe("SendModal (the human approval gate)", () => {
  beforeEach(() => {
    confirmSend.mockReset().mockResolvedValue({ kind: "submit_to_maintainers", recipients_delivered: ["alex@amd.com"], log: "" });
    cancelApproval.mockReset().mockResolvedValue(undefined);
  });

  it("never sends until the human clicks, and flags AI-originated requests", async () => {
    const onSent = vi.fn();
    wrap(<SendModal preview={preview("mcp")} onClose={() => {}} onSent={onSent} />);
    expect(screen.getByTestId("ai-request-banner")).toHaveTextContent("can't send anything itself");
    expect(screen.getByText("“v2 addresses Rita's comments”")).toBeInTheDocument();
    expect(screen.getByText("Alex <alex@amd.com>")).toBeInTheDocument();
    expect(confirmSend).not.toHaveBeenCalled();
    await userEvent.click(screen.getByTestId("confirm-send"));
    await waitFor(() => expect(confirmSend).toHaveBeenCalledWith("appr-1"));
    expect(onSent).toHaveBeenCalled();
  });

  it("cancelling withdraws the request without sending", async () => {
    const onClose = vi.fn();
    wrap(<SendModal preview={preview("ui")} onClose={onClose} onSent={() => {}} />);
    expect(screen.queryByTestId("ai-request-banner")).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(cancelApproval).toHaveBeenCalledWith("appr-1"));
    expect(confirmSend).not.toHaveBeenCalled();
    expect(onClose).toHaveBeenCalled();
  });
});

describe("RecipientPills", () => {
  it("removes and restores pills, adds new ones", async () => {
    const onToggle = vi.fn();
    const onAdd = vi.fn().mockResolvedValue(undefined);
    const { rerender } = wrap(
      <RecipientPills
        recipients={[
          { name: "Alex Deucher", email: "alexander.deucher@amd.com", kind: "person", field: "to", reason: "Maintains AMDGPU", removed: false },
          { name: "", email: "amd-gfx@lists.freedesktop.org", kind: "list", field: "cc", reason: "Mailing list", removed: true },
        ]}
        onToggle={onToggle}
        onAdd={onAdd}
      />,
    );
    await userEvent.click(screen.getByRole("button", { name: "Remove Alex Deucher" }));
    expect(onToggle).toHaveBeenCalledWith("alexander.deucher@amd.com", true);
    await userEvent.click(screen.getByRole("button", { name: "Add amd-gfx@lists.freedesktop.org back" }));
    expect(onToggle).toHaveBeenCalledWith("amd-gfx@lists.freedesktop.org", false);
    await userEvent.click(screen.getAllByRole("button", { name: /Add$/ })[0]);
    await userEvent.type(screen.getByLabelText("Add To recipient"), "jane@example.org{enter}");
    expect(onAdd).toHaveBeenCalledWith("jane@example.org", "to");
    rerender(<ToastProvider><TooltipProvider><RecipientPills recipients={[]} onToggle={onToggle} onAdd={onAdd} /></TooltipProvider></ToastProvider>);
    expect(screen.getByText(/Recipients appear here/)).toBeInTheDocument();
  });
});
