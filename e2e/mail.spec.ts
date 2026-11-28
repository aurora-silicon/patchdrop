import { test, expect, type Page } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

const mailSent = (page: Page) => page.evaluate(() => (window as any).__mailMockSent as unknown[]);

test("link an iCloud+ custom-domain alias, then reply from the inbox only after the click", async ({ page }) => {
  await page.goto("/?onboarded=1");
  await page.getByRole("button", { name: "Mail accounts" }).click();
  await page.getByLabel("Your name").fill("Pat Developer");
  await page.getByLabel("Address you send from").fill("pat@patchdrop.example");
  await page.getByTestId("la-find").click();
  await expect(page.getByTestId("la-hint")).toContainText("app-specific password");
  await page.getByLabel(/primary iCloud address/).fill("pat.dev@icloud.com");
  await page.getByLabel("App password").fill("abcd-efgh-ijkl-mnop");
  await page.getByTestId("la-test").click();
  await expect(page.getByTestId("probe-report")).toContainText("will send as pat@patchdrop.example");
  await page.getByTestId("la-save").click();
  await expect(page.getByTestId("account-card")).toContainText("pat.dev@icloud.com");

  await page.getByRole("button", { name: "Inbox", exact: true }).click();
  await page.getByTestId("inbox-list").getByText(/load VCE firmware/).click();
  await page.getByRole("button", { name: "Reply", exact: true }).nth(1).click();
  const box = page.getByLabel("Your reply");
  await box.fill("On Thu, Rita Reviewer wrote:\n> Does this also happen after resume?\n\nYes; v2 fixes the resume path too.\n");
  await expect(page.getByTestId("netiquette-ok")).toBeVisible();
  await page.getByTestId("mail-review-send").click();
  await expect(page.getByTestId("mail-raw")).toContainText("From: Pat Developer <pat@patchdrop.example>");
  expect(await mailSent(page)).toHaveLength(0);
  await page.getByTestId("mail-confirm-send").click();
  await expect.poll(() => mailSent(page).then((x) => x.length)).toBe(1);
});

for (const view of ["Inbox", "Mail accounts"]) {
  test(`no serious accessibility violations on ${view}`, async ({ page }) => {
    await page.goto("/?onboarded=1");
    await page.getByRole("button", { name: view, exact: true }).click();
    await page.waitForTimeout(400);
    const r = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
    const serious = r.violations.filter((v) => v.impact === "serious" || v.impact === "critical");
    expect(serious.map((v) => `${v.id}: ${v.nodes.map((n) => n.target).join(" ")}`)).toEqual([]);
  });
}
