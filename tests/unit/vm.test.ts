/** Phase 8: VMs — Linux shell over a VFS from real rows, Windows model/PowerShell/tasks, labs gate. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { loadData } from "../../scripts/check-data.ts";
import { buildRegistry } from "../../src/lib/entities/registry.ts";
import { buildSocData } from "../../src/lib/soc/build.ts";
import { decodeRow } from "../../src/lib/logs/rows.ts";
import { buildVfs, exec, type Shell } from "../../src/lib/vm/linux.ts";
import { winModel, ps, winTasks, eventXml } from "../../src/lib/vm/windows.ts";
import { labChecks } from "../../scripts/checks/labs.ts";
import { TERM } from "../../src/lib/query-engine/index.ts";

const d: Record<string, any> = loadData();
const soc = buildSocData(d, buildRegistry(d));
const rows = (h: string) => (soc.hostRows[h] ?? []).map((ref: string) => { const [o, t, n] = ref.split(":"); const e = o === "LAB" ? d["assets/lab-estate.json"] : d["sim/scenarios.json"].find((s: any) => s.id === o).estate; return { ref, table: t, r: decodeRow(e.tables[t], e.tables[t].rows[Number(n)]) as Record<string, any> }; });

test("linux VM: files come from the host's rows and the shell pipes like a real one", () => {
  const fs = buildVfs("LNX-WEB-02", rows("host-lnx-web-02"));
  const auth = fs["/var/log/auth.log"].split("\n");
  assert.ok(auth.length > 50);
  let sh: Shell = { cwd: "/var/log", user: "root", host: "lnx-web-02", fs, history: [], auth: [] };
  const run = (l: string) => { const r = exec(sh, l); sh = r.sh; return r.out; };
  const failed = auth.filter(l => /Failed password/.test(l)).length;
  assert.equal(run("grep -c 'Failed password' auth.log"), String(failed));
  assert.equal(run("grep 'Failed password' auth.log | wc -l"), String(failed));
  assert.match(run("grep 'Failed password' auth.log | awk '{print $NF}' | sort | uniq -c | sort -rn | head -n 1"), /^\s+\d+ \S+$/);
  assert.equal(run("cd /nope"), "cd: /nope: No such file or directory");
  assert.match(run("rm auth.log"), /do not change evidence/);
  assert.match(run("ls -la /var/log"), /auth\.log/);
  assert.ok(run("find / -name '*.log'").includes("/var/log/audit/audit.log"));
  assert.match(run("history"), /grep -c/);
});

test("windows VM: model, XML view, PowerShell and data-derived tasks", () => {
  const m = winModel("WS-OPS-02", rows("host-ws-ops-02"));
  assert.ok(m.events.length > 100 && m.procs.length > 10);
  const x = eventXml(m.events[0], "WS-OPS-02"); assert.match(x, /<EventID>/); assert.match(x, /<Computer>WS-OPS-02<\/Computer>/);
  const failed = m.events.filter(e => e.id === "4625").length;
  assert.equal(ps(m, "Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625} | Measure-Object", "w.naguib"), `Count : ${failed}`);
  assert.match(ps(m, "Remove-Item C:\\x", "u"), /read-only/);
  assert.match(ps(m, "Get-Process | Select-Object -First 3", "u"), /ProcessName/);
  const t = winTasks(m); assert.ok(t.length >= 2); assert.equal(t[0].a[0], String(failed));
});

test("labs: gate passes, every help command answers, a wrong command is reported", () => {
  assert.deepEqual(labChecks(d), []);
  const l = d["training/labs.json"].labs[0];
  assert.ok(TERM.run(l, l.help[0][0]).hit);
  assert.ok(TERM.run(l, "rm -rf /").miss);
  const bad = structuredClone(d); bad["training/labs.json"].labs[0].help.push(["frobnicate", "x"]);
  assert.match(labChecks(bad).map(p => p.msg).join(), /frobnicate/);
});
