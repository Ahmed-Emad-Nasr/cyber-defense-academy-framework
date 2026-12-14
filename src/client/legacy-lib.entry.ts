/** Classic-script bundle for the legacy pages (works on file://): exposes the TypeScript libraries as globals. */
import { QE, TERM } from "../lib/query-engine/index.ts";
import * as header from "../lib/header-analyser/index.ts";
import * as grading from "../lib/grading/index.ts";
import * as storage from "../lib/storage/index.ts";

const w = window as unknown as Record<string, unknown>;
w.QE = QE;
w.TERM = TERM;
w.CDA = Object.assign((w.CDA as object) || {}, { header, grading, storage });
