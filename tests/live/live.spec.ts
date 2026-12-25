/**
 * Does the site work for a visitor? Opens it in a real browser, on a computer and on a phone, and does what a learner does.
 *   npm run test:live                          the built site (dist/), served like GitHub Pages — runs before every publish
 *   LIVE_URL=https://… npm run test:live       the live site — runs after every publish and every day
 * Tests whose name starts with "main:" decide whether the site is broken for visitors (see scripts/health/browser-result.ts).
 */
import { test, expect, type Page } from "@playwright/test";
import path from "node:path";
import { pagesServer } from "./pages-server.ts";
import { CORE } from "../../scripts/health/lib.ts";

let site = process.env.LIVE_URL?.replace(/\/*$/, "/") ?? "", close = () => {};
test.beforeAll(async () => { if (!site) { const s = await pagesServer(path.resolve(import.meta.dirname, "../../dist")); site = s.url; close = s.close; } });
test.afterAll(() => close());

/** script errors, files of the site that do not load, and requests to any other host */
function watch(page: Page) {
  const wrong: string[] = [], host = new URL(site).host;
  page.on("pageerror", e => wrong.push("script error: " + String(e.message || e).slice(0, 200)));
  page.on("response", r => { const u = new URL(r.url()); if (u.host === host && r.status() >= 400 && !/favicon/.test(u.pathname)) wrong.push(`HTTP ${r.status()} for ${u.pathname}`); });
  page.on("request", r => { const u = new URL(r.url()); if (/^https?:$/.test(u.protocol) && u.host !== host) wrong.push("request to another host: " + u.host); });
  return wrong;
}

for (const [p] of CORE) test(`main: ${p} opens`, async ({ page }) => {
  const wrong = watch(page);
  const res = await page.goto(site + (p === "index.html" ? "" : p));
  expect(res!.status()).toBe(200);
  await expect.poll(() => page.evaluate(() => document.body.innerText.trim().length), { message: "the page shows text" }).toBeGreaterThan(300);
  await page.waitForTimeout(800);
  expect(wrong).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth), "no sideways scroll").toBeLessThanOrEqual(1);
});

test("main: SentinelDesk shows its alerts and opens a case", async ({ page }) => {
  const wrong = watch(page);
  await page.goto(site + "practice.html#monitoring");
  await page.getByLabel("Search alerts").fill("105302");
  await expect(page.getByRole("button", { name: "Take ownership of 105302" })).toBeVisible();
  await page.goto(site + "practice.html#case/" + encodeURIComponent("CD#PA027"));
  await expect(page.locator("details.px-panel", { hasText: "Case summary" })).toContainText("Next steps");
  expect(wrong).toEqual([]);
});

test("main: the question bank asks a question and marks the answer", async ({ page }) => {
  const wrong = watch(page);
  await page.goto(site + "qbank.html#practice");
  await page.getByLabel("Format", { exact: true }).selectOption("mc");
  await page.locator(".qb-opt").first().click();
  await page.getByRole("button", { name: "Check" }).click();
  await expect(page.locator(".qb-fb")).toBeVisible();
  expect(wrong).toEqual([]);
});

test("main: a session of the Practice app loads its questions and pictures", async ({ page }) => {
  const wrong = watch(page);
  await page.goto(site + "index.html#/m/1/9/4/1");
  const picture = page.locator(".brief .ev img").first();
  await expect(picture).toBeVisible();
  await expect.poll(() => picture.evaluate((x: HTMLImageElement) => x.naturalWidth)).toBeGreaterThan(400);
  expect(wrong).toEqual([]);
});

test("a simulation: the screen loads, the answer stays closed until you open it", async ({ page }) => {
  const wrong = watch(page);
  await page.goto(site + "sims/m1.html");
  await page.locator("#list a").first().click(); // the list opens one simulation at a time
  const one = page.locator("article:visible").first(), answer = one.locator(".ch-ans");
  await expect.poll(() => one.locator("img").first().evaluate((x: HTMLImageElement) => x.naturalWidth)).toBeGreaterThan(400);
  await expect(answer).toBeHidden(); await one.locator("summary").click(); await expect(answer).toBeVisible();
  expect(wrong).toEqual([]);
});

test("Find a page finds a command and opens it", async ({ page }) => {
  await page.goto(site + "glossary.html");
  await page.keyboard.press("Control+k");
  await page.locator(".cda-find input").fill("netstat");
  await expect(page.locator(".cda-find li").first()).toContainText("netstat");
  await page.keyboard.press("Enter"); await page.waitForURL(/commands(\.html)?#c-/);
});

test("the instructor console stays locked", async ({ page }) => {
  await page.goto(site + "practice.html#instructor");
  await expect(page.locator('input[type="password"]')).toBeVisible();
  const res = await page.request.get(site + "assets/data/instructor.enc.js");
  const text = await res.text();
  expect(text).toMatch(/CDA_INSTRUCTOR_ENC=\{[^}]*"ct":"/); // encrypted, not the console itself
});

test("offline: after one visit the site opens without internet", async ({ page, context, isMobile }) => {
  test.skip(isMobile, "one browser is enough");
  await page.goto(site);
  await page.evaluate(async () => { await navigator.serviceWorker.ready; });
  await page.reload();
  await expect.poll(() => page.evaluate(() => !!navigator.serviceWorker.controller), { message: "the service worker controls the page" }).toBe(true);
  await page.goto(site + "glossary.html"); await page.waitForTimeout(1500);
  await context.setOffline(true);
  await page.goto(site + "glossary.html");
  await page.locator("#q").fill("proxy"); await expect(page.locator("#n")).toHaveText(/^\d{1,2} words?$/);
  await context.setOffline(false);
});
