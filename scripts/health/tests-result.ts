/** Collects the outcome of the test steps of pages.yml: node scripts/health/tests-result.ts "Types=success" "Unit tests=failure" [--strict]
 *  --strict (pull requests): a failed test fails the run. On a push it is reported, and the publish goes on. */
import { args, finish, flag } from "./lib.ts";

const results = args.filter(a => a.includes("=") && !a.startsWith("--")).map(a => [a.slice(0, a.lastIndexOf("=")), a.slice(a.lastIndexOf("=") + 1)] as const);
const bad = results.filter(([, r]) => r !== "success");
const n = finish("Tests", [`${results.length - bad.length} of ${results.length} groups passed`],
  bad.map(([name, r]) => `**${name}** ${r === "failure" ? "failed" : "did not run"}: open the run, job "tests", to see which one and why${flag("strict") ? "" : ". The site was published all the same"}`));
process.exit(n && flag("strict") ? 1 : 0);
