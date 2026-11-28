import { test, expect, type Page } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

const sent = (page: Page) => page.evaluate(() => (window as any).__patchdropMock.sent as { kind: string; id: string }[]);

test("onboarding: kernel.org relay + kernel tree", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Welcome to PatchDrop" })).toBeVisible();
  await page.getByLabel("Your name").fill("Jane Doe");
  await page.getByLabel("Email", { exact: true }).fill("jane@example.org");
  await page.getByRole("button", { name: "Verify my email" }).click();
  await page.getByLabel(/We emailed a confirmation code/).fill("abc123");
  await page.getByRole("button", { name: "Confirm" }).click();
  await expect(page.getByText("Connected as jane@example.org")).toBeVisible();
  await page.getByRole("button", { name: "Choose folder" }).click();
  await expect(page.getByRole("heading", { name: "Drop, Check, Send" })).toBeVisible();
});

test("drop, check, send a test to myself; real submit needs the click", async ({ page }) => {
  await page.goto("/?onboarded=1");
  await page.getByRole("radio", { name: "Design Proposal / RFC" }).click();
  await page.getByRole("button", { name: "Choose files" }).click();
  await expect(page.getByRole("heading", { name: /load VCE firmware/ })).toBeVisible();
  await expect(page.getByTestId("checks")).toContainText("Fixed for you");
  await expect(page.getByTestId("recipient-pill")).toHaveCount(7);
  await page.getByRole("button", { name: "Remove linux-kernel@vger.kernel.org" }).click();
  await expect(page.locator('[data-email="linux-kernel@vger.kernel.org"]')).toHaveClass(/line-through/);

  await page.getByTestId("send-test").click();
  const modal = page.getByTestId("send-modal");
  await expect(modal).toContainText("Send a test to yourself");
  await expect(modal).toContainText("[RFC PATCH]");
  await expect(modal).not.toContainText("linux-kernel@vger.kernel.org");
  expect(await sent(page)).toHaveLength(0);
  await modal.getByTestId("confirm-send").click();
  await expect(page.getByText(/Test sent to dev@example.org/)).toBeVisible();
  expect((await sent(page)).map((s) => s.kind)).toEqual(["test_to_myself"]);

  await page.getByTestId("send-real").click();
  await expect(modal).toContainText("Will be delivered to");
  await modal.getByRole("button", { name: "Cancel" }).click();
  expect((await sent(page)).map((s) => s.kind)).toEqual(["test_to_myself"]);
});

test("an AI request opens the modal and sends nothing without a click", async ({ page }) => {
  await page.goto("/?onboarded=1");
  await expect(page.getByRole("heading", { name: "Drop, Check, Send" })).toBeVisible();
  await page.evaluate(() => (window as any).__patchdropMock.simulateMcpApproval("drm-radeon-fix-vce-init-ab12c", "submit_to_maintainers"));
  const modal = page.getByTestId("send-modal");
  await expect(modal.getByTestId("ai-request-banner")).toContainText("Your AI assistant asked to send this");
  await page.waitForTimeout(1500);
  expect(await sent(page)).toHaveLength(0);
  await modal.getByRole("button", { name: "Cancel" }).click();
  await expect(modal).toBeHidden();
  expect(await sent(page)).toHaveLength(0);
  // The withdrawn request can't be replayed.
  const replay = await page.evaluate(async () => {
    const m = await import("/src/lib/mock.ts");
    try {
      await m.mockInvoke("confirm_send", { requestId: "appr-forged" });
      return "sent";
    } catch (e) {
      return String(e);
    }
  });
  expect(replay).toContain("already been used");
});

test("submissions, chat thread, reply and one-click v2", async ({ page }) => {
  await page.goto("/?onboarded=1");
  await page.getByRole("button", { name: /My Submissions/ }).click();
  await expect(page.getByTestId("submission-card")).toHaveCount(1);
  await page.getByRole("button", { name: "Show all" }).click();
  await expect(page.getByTestId("submission-card")).toHaveCount(2);
  await page.getByText("drm/amdgpu: gfx7: avoid DC ZVA on uncached BAR mappings").click();
  await expect(page.getByTestId("trailer-banner")).toContainText("2 new approval tags collected — ready for v2.");
  await expect(page.getByTestId("inline-comment")).toContainText("gfx_v7_0.c");
  await expect(page.getByText("Suggests another approach")).toBeVisible();
  await expect(page.getByText("Build & boot checks passed")).toBeVisible();

  await page.getByRole("button", { name: "Reply to Rita Reviewer" }).last().click();
  const box = page.locator("textarea#reply");
  await expect(box).toHaveValue(/^On .* Rita Reviewer wrote:\n> /);
  await box.press("End");
  await box.pressSequentially("\nThanks, I'll use a helper in v2.");
  await page.getByRole("button", { name: "Send reply…" }).click();
  await expect(page.getByTestId("send-modal")).toContainText("Send your reply");
  await page.getByTestId("confirm-send").click();
  await expect(page.getByText("Reply sent.")).toBeVisible();

  await page.getByTestId("post-v2").click();
  const dlg = page.getByTestId("reroll-dialog");
  await expect(dlg).toContainText("Reviewed-by: Rita Reviewer");
  await dlg.getByLabel("What changed").fill("Use amdgpu_bo_clear_io() (Rita)");
  await dlg.getByTestId("reroll-confirm").click();
  await expect(page.getByText("What changed since v1")).toBeVisible();
  await expect(page.getByText(/Changes in v2:/)).toBeVisible();
  await expect(page.getByText("RFC PATCH v2")).toBeVisible();
});

for (const path of ["/", "/?onboarded=1"]) {
  test(`no serious accessibility violations on ${path}`, async ({ page }) => {
    await page.goto(path);
    await page.waitForTimeout(400);
    const r = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
    const serious = r.violations.filter((v) => v.impact === "serious" || v.impact === "critical");
    expect(serious.map((v) => `${v.id}: ${v.nodes.map((n) => n.target).join(" ")}`)).toEqual([]);
  });
}
