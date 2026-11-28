import { describe, expect, it } from "vitest";
import { mockInvoke } from "./mock";
import type { ReplyDraft, SendPreview, Submission } from "./types";

// The browser fixture must behave like the core: no Signed-off-by appears
// unless the human certified the DCO, and nothing hints at AI disclosure.

const AI_TEXT = /assisted-by|generated[ -](with|by)|claude|chatgpt|copilot|gpt-|\bllm\b|language model|ai-assisted/i;

describe("mock backend: DCO", () => {
  it("never adds a sign-off without the human's certification, and resets on reroll", async () => {
    await mockInvoke("start_web_relay", { name: "Example Dev", email: "dev@example.org" });
    let s = await mockInvoke<Submission>("stage", { req: { branch: "egpu-radeon-vce", mode: "patch" } });
    expect(s.patches[0].signed_off_by).toEqual(["Ann Author <ann@example.org>"]);
    expect(s.preflight?.dco?.patches[0].state).toBe("missing");
    expect(s.preflight?.ok).toBe(false);

    await mockInvoke("rerun_preflight", { id: s.id });
    await mockInvoke("set_metadata", { id: s.id, meta: { testing: "Booted." } });
    const p = await mockInvoke<SendPreview>("prepare_send", { id: s.id, kind: "submit_to_maintainers" });
    expect(p.blockers?.some((b) => b.startsWith("DCO not certified"))).toBe(true);
    await expect(mockInvoke("confirm_send", { requestId: p.request.id })).rejects.toMatch(/Not sent/);
    await expect(mockInvoke("certify_dco", { id: s.id, req: { version: 1, dco_version: "1.1", certified: false } })).rejects.toMatch(/Tick the box/);
    await expect(mockInvoke("certify_dco", { id: s.id, req: { version: 2, dco_version: "1.1", certified: true } })).rejects.toMatch(/now v1/);
    s = await mockInvoke<Submission>("get_submission", { id: s.id });
    expect(s.patches[0].signed_off_by).toEqual(["Ann Author <ann@example.org>"]);
    expect(s.dco_certifications).toEqual([]);

    s = await mockInvoke<Submission>("certify_dco", { id: s.id, req: { version: 1, dco_version: "1.1", certified: true } });
    expect(s.patches[0].signed_off_by).toEqual(["Ann Author <ann@example.org>", "Example Dev <dev@example.org>"]);
    expect(s.patches[0].author).toBe("Ann Author <ann@example.org>");
    expect(s.preflight?.dco?.certified).toBe(true);
    expect(s.preflight?.ok).toBe(true);
    s = await mockInvoke<Submission>("certify_dco", { id: s.id, req: { version: 1, dco_version: "1.1", certified: true } });
    expect(s.patches[0].message.match(/Signed-off-by: Example Dev/g)).toHaveLength(1);

    s = await mockInvoke<Submission>("reroll", { id: s.id, req: { changelog: "Reworded" } });
    expect(s.version).toBe(2);
    expect(s.preflight?.dco?.certified).toBe(false);
    expect(s.preflight?.blockers.some((b) => b.includes("fresh sign-off"))).toBe(true);
  });

  it("renders series, cover letters and replies without AI disclosure text", async () => {
    const s = await mockInvoke<Submission>("stage", { req: { mode: "rfc" } });
    await mockInvoke("set_metadata", { id: s.id, meta: { cover_subject: "drm/radeon: VCE", cover_body: "Explains it." } });
    const p = await mockInvoke<SendPreview>("prepare_send", { id: s.id, kind: "test_to_myself" });
    for (const m of p.rendered) expect(m.raw + m.subject + m.from).not.toMatch(AI_TEXT);
    const r = await mockInvoke<ReplyDraft>("draft_reply", { id: "drm-amdgpu-gfx7-egpu-rfc-k3j9d", msgid: "rita-2@example.org", body: "Thanks!" });
    expect(r.body).not.toMatch(AI_TEXT);
    const v2 = await mockInvoke<Submission>("reroll", { id: "drm-amdgpu-gfx7-egpu-rfc-k3j9d", req: { changelog: "Use a helper" } });
    expect(v2.changelog).not.toMatch(AI_TEXT);
    for (const pt of v2.patches) expect(pt.message).not.toMatch(AI_TEXT);
  });
});
