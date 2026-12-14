/**
 * Browser smoke tests on the built site (dist/):
 *  - file://  : the site opened by double-click on a computer, no server, no network
 *  - http + base path + offline : GitHub Pages style; after one online visit the service worker serves
 *    the app with the network switched off (how it runs offline on a phone / installed PWA)
 */
import { test, expect, type Page } from "@playwright/test";
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const DIST = path.resolve(import.meta.dirname, "../../dist");
const FILE = pathToFileURL(DIST).href + "/";
const BASE = "/cyber-defense-academy-framework/";

function trackErrors(page: Page) {
  const errors: string[] = [];
  page.on("pageerror", e => errors.push(String(e.message || e)));
  page.on("console", m => { if (m.type() === "error" && !/favicon|net::ERR_INTERNET_DISCONNECTED|Failed to load resource/.test(m.text())) errors.push(m.text()); });
  return errors;
}

const PAGES = ["index.html", "index.html#/m/10/18/1/3", "index.html#/m/10/20", "investigations.html", "investigations.html#tip/mitre", "investigations.html#kb-tools",
  "investigations.html#c-PA027", "investigations.html#sim", "workbench.html", "grc_lab.html", "study.html", "specialist.html", "foundations.html", "labs.html", "routes.html"];

test.describe("file:// (computer, no server)", () => {
  for (const p of PAGES) {
    test(`loads ${p} with no errors`, async ({ page }) => {
      const errors = trackErrors(page);
      await page.goto(FILE + p);
      await page.waitForTimeout(1200);
      expect(errors).toEqual([]);
      const w = await page.evaluate(() => [document.documentElement.scrollWidth, innerWidth]);
      expect(w[0], "no horizontal scroll").toBeLessThanOrEqual(w[1] + 1);
    });
  }

  test("real routes forward to the legacy app (old hash routes)", async ({ page }) => {
    await page.goto(FILE + "casedesk/tip/mitre.html");
    await page.waitForURL(/investigations\.html#tip\/mitre$/);
    await page.goto(FILE + "casedesk/cases/PA027.html");
    await page.waitForURL(/investigations\.html#c-PA027$/);
    await page.goto(FILE + "practice/m/10/18.html");
    await page.waitForURL(/index\.html#\/m\/10\/18(\/1\/1)?$/); // the Practice app opens set 1 of the session itself
  });

  test("route index island hydrates and filters (Preact as a classic script)", async ({ page }) => {
    const errors = trackErrors(page);
    await page.goto(FILE + "routes.html");
    const input = page.getByLabel("Search pages");
    await input.fill("PA027");
    await expect(page.locator(".ri-count")).toHaveText(/^1 result$/);
    await expect(page.locator(".ri a", { hasText: "PA027" })).toHaveCount(1);
    expect(errors).toEqual([]);
  });

  test("simulator: start a scenario, run a search with the TypeScript query engine, open the report", async ({ page }) => {
    const errors = trackErrors(page);
    await page.goto(FILE + "investigations.html#sim");
    await page.waitForTimeout(800);
    expect(await page.evaluate(() => typeof (window as any).QE?.run === "function" && typeof (window as any).CDA?.grading?.simScore === "function")).toBe(true);
    const r = await page.evaluate(() => { const QE = (window as any).QE; QE.load((window as any).LAB?.sim?.scenarios?.[0]?.estate ?? JSON.parse(document.getElementById("dataL")!.textContent!).sim.scenarios[0].estate); return QE.run("index=* | stats count by index"); });
    expect(r.ok).toBe(true);
    expect(errors).toEqual([]);
  });

  test("header analyser in the knowledge base uses the TypeScript module", async ({ page }) => {
    await page.goto(FILE + "investigations.html#kb-tools");
    const v = await page.evaluate(() => (window as any).CDA.header.hdrAnalyse('From: "CEO" <ceo@gmail.com>\nReply-To: x@pay.example\nAuthentication-Results: spf=fail; dmarc=fail', "corp.example").verdict[0]);
    expect(v).toBe("bad");
  });
});

test.describe("http + base path + offline (GitHub Pages / phone)", () => {
  let server: http.Server; let origin = "";
  test.beforeAll(async () => {
    const types: Record<string, string> = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".json": "application/json", ".webmanifest": "application/manifest+json", ".svg": "image/svg+xml", ".woff2": "font/woff2", ".png": "image/png", ".webp": "image/webp" };
    server = http.createServer((req, res) => {
      let u = decodeURIComponent(new URL(req.url!, "http://x").pathname);
      if (!u.startsWith(BASE)) { res.writeHead(404).end(); return; }
      let f = path.join(DIST, u.slice(BASE.length) || "index.html");
      if (fs.existsSync(f) && fs.statSync(f).isDirectory()) f = path.join(f, "index.html");
      if (!fs.existsSync(f) && fs.existsSync(f + ".html")) f += ".html";
      if (!fs.existsSync(f)) { res.writeHead(404).end(); return; }
      res.writeHead(200, { "content-type": types[path.extname(f)] || "application/octet-stream" }).end(fs.readFileSync(f));
    });
    await new Promise<void>(r => server.listen(0, "127.0.0.1", r));
    origin = `http://127.0.0.1:${(server.address() as any).port}`;
  });
  test.afterAll(() => server.close());

  test("works online under the base path, then fully offline from the service worker", async ({ page, context }) => {
    const errors = trackErrors(page);
    await page.goto(origin + BASE + "index.html");
    await page.evaluate(async () => { await navigator.serviceWorker.ready; });
    await page.waitForFunction(async () => { const ks = await caches.keys(); if (!ks.length) return false; const c = await caches.open(ks[0]); return (await c.keys()).length > 100; }, null, { timeout: 60_000 });
    await page.goto(origin + BASE + "routes.html"); // visit once online (runtime-cached like any page)
    await page.goto(origin + BASE + "casedesk/tip/mitre"); // extension-less URL, as GitHub Pages serves it
    await page.waitForURL(/investigations\.html#tip\/mitre$/);
    await context.setOffline(true);
    for (const p of ["index.html", "index.html#/m/10/18", "investigations.html", "investigations.html#sim", "workbench.html", "grc_lab.html", "study.html", "routes.html"]) {
      const res = await page.goto(origin + BASE + p);
      expect(res?.ok() ?? true, `offline ${p}`).toBeTruthy();
      await page.waitForTimeout(600);
      expect(await page.evaluate(() => document.body.innerText.length), `offline ${p} has content`).toBeGreaterThan(200);
    }
    expect(errors).toEqual([]);
    await context.setOffline(false);
  });
});

test.describe("Phase 2: company model pages (file://)", () => {
  test("entity page: overview, relationships graph, timeline, notes persist", async ({ page }) => {
    const errors = trackErrors(page);
    await page.goto(FILE + "entity/host/host-ws-fin-05.html");
    await expect(page.locator("h1")).toHaveText("WS-FIN-05");
    await page.click('a[href="#relationships"]');
    await expect(page.locator("svg.eg")).toBeVisible();
    await page.click('a[href="#notes"]');
    await page.fill("textarea.notes", "checked with W. Ali");
    await page.waitForTimeout(500);
    await page.reload();
    await page.click('a[href="#notes"]');
    await expect(page.locator("textarea.notes")).toHaveValue("checked with W. Ali");
    expect(errors).toEqual([]);
  });

  test("person page shows the alerts and cases of their accounts and devices", async ({ page }) => {
    await page.goto(FILE + "entity/person/per-a-helmy.html#records");
    await expect(page.locator("#records li").first()).toBeVisible();
  });

  test("global search finds entities of every kind", async ({ page }) => {
    const errors = trackErrors(page);
    await page.goto(FILE + "entities.html");
    await page.getByLabel("Search entities").fill("CHG-4471");
    await expect(page.locator(".es-r a").first()).toContainText("CHG-4471");
    await page.getByLabel("Search entities").fill("203.0.113.71");
    await expect(page.locator(".es-r a").first()).toContainText("203.0.113.71");
    expect(errors).toEqual([]);
  });

  test("CaseDesk shows the case's company entities and links to their pages", async ({ page }) => {
    const errors = trackErrors(page);
    await page.goto(FILE + "investigations.html#c-PA027");
    await page.click("#cda-ent-btn");
    const link = page.locator("#cda-ent-panel a", { hasText: "203.0.113.172" });
    await expect(link).toBeVisible();
    await link.click();
    await expect(page.locator("h1")).toHaveText("203.0.113.172");
    expect(errors).toEqual([]);
  });

  test("company profile shows the company clock", async ({ page }) => {
    await page.goto(FILE + "company.html");
    await expect(page.locator("#clock")).toContainText("company time");
  });
});
