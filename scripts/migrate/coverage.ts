/** Phase 11: writes docs/coverage.md (domain × level × certification coverage). node scripts/migrate/coverage.ts */
import fs from "node:fs";
import path from "node:path";
import { loadData } from "../check-data.ts";
import { buildBank, domainsOf } from "../../src/lib/qbank/build.ts";
import { buildPractice } from "../../src/lib/practice/build.ts";
import { buildCaseDesk } from "../../src/lib/practice/casedesk.ts";
import { coverageMatrix, coverageMarkdown } from "../../src/lib/qbank/coverage.ts";
const ROOT = path.resolve(import.meta.dirname, "../..");
const d: Record<string, any> = loadData();
const alerts = [...buildPractice(d, new Map()).alerts, ...buildCaseDesk(d["cases/_order.json"].files.flatMap((o: any) => d[`cases/${o.file}.json`])).alerts];
const bank = buildBank(d, alerts);
const src: Record<string, number> = {}; for (const q of bank) src[q.src] = (src[q.src] ?? 0) + 1;
fs.writeFileSync(path.join(ROOT, "docs/coverage.md"), coverageMarkdown(coverageMatrix(bank, alerts, t => domainsOf(t)), bank.length, src));
console.log(`coverage: ${bank.length} questions, ${alerts.length} alerts`);
