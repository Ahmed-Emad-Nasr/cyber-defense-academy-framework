import { defineConfig, devices } from "@playwright/test";
/* Two retries: over the internet one slow answer is not a broken site. A test counts as failed only when all three tries fail. */
export default defineConfig({
  testDir: ".",
  outputDir: "../../test-results/live",
  timeout: 60_000,
  expect: { timeout: 20_000 },
  retries: 2,
  workers: process.env.LIVE_URL ? 2 : 1,
  reporter: [["list"], ["json", { outputFile: "../../.health/browser.json" }]],
  use: { launchOptions: process.env.PW_CHROMIUM ? { executablePath: process.env.PW_CHROMIUM } : {}, screenshot: "only-on-failure" },
  projects: [
    { name: "computer", use: { ...devices["Desktop Chrome"] } },
    { name: "phone", use: { ...devices["Pixel 7"] } },
  ],
});
