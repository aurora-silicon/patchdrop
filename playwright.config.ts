import { defineConfig, devices } from "@playwright/test";

// UI flows against the browser build (fixture backend in src/lib/mock.ts).
// The Rust e2e test (crates/patchdrop-core/tests/e2e.rs) covers the real engine.
export default defineConfig({
  testDir: "e2e",
  timeout: 30_000,
  fullyParallel: true,
  reporter: [["list"]],
  use: {
    baseURL: "http://127.0.0.1:1420",
    trace: "retain-on-failure",
    viewport: { width: 1280, height: 860 },
    launchOptions: process.env.PLAYWRIGHT_CHROMIUM ? { executablePath: process.env.PLAYWRIGHT_CHROMIUM } : {},
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"], viewport: { width: 1280, height: 860 } } }],
  webServer: { command: "npx vite --port 1420 --strictPort", url: "http://127.0.0.1:1420", reuseExistingServer: true, timeout: 60_000 },
});
