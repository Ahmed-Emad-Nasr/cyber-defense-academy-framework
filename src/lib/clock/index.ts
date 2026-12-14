/**
 * The shared simulated clock (prompt §3). One company time for the SIEM, simulator, tickets, change calendar
 * and shifts. Company time = epoch + (real elapsed since the learner started) × speed. Pure functions + a tiny
 * localStorage-backed session so every page agrees.
 */
export interface ClockConfig { epoch: string; speed: number; timezone: string }
export interface ClockSession { startedReal: number; epoch: string; speed: number }

export const CLOCK_KEY = "soc-clock";

export function companyTime(cfg: ClockConfig, session: ClockSession | null, realNow: number): Date {
  const s = session ?? { startedReal: realNow, epoch: cfg.epoch, speed: cfg.speed };
  return new Date(Date.parse(s.epoch) + (realNow - s.startedReal) * s.speed);
}

/** local wall-clock string in the company time zone, e.g. "2027-04-12 08:00" */
export function formatLocal(d: Date, timezone: string): string {
  const p = Object.fromEntries(new Intl.DateTimeFormat("en-GB", { timeZone: timezone, year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", hourCycle: "h23" }).formatToParts(d).map(x => [x.type, x.value]));
  return `${p.year}-${p.month}-${p.day} ${p.hour}:${p.minute}`;
}

/** which SOC shift is on duty at a company time ("HH:MM–HH:MM" windows, local time, may cross midnight) */
export function shiftAt(shifts: { id: string; hours: string }[], d: Date, timezone: string): string | null {
  const [hh, mm] = formatLocal(d, timezone).slice(11).split(":").map(Number);
  const t = hh * 60 + mm;
  for (const s of shifts) {
    const [a, b] = s.hours.split(/[–-]/).map(x => { const [h, m] = x.trim().split(":").map(Number); return h * 60 + m; });
    if (a < b ? t >= a && t < b : t >= a || t < b) return s.id;
  }
  return null;
}

/** read or start the learner's clock session (never throws) */
export function session(store: { getItem(k: string): string | null; setItem(k: string, v: string): void } | null, cfg: ClockConfig, realNow = Date.now()): ClockSession {
  try {
    const raw = store?.getItem(CLOCK_KEY);
    if (raw) { const s = JSON.parse(raw); if (s && typeof s.startedReal === "number" && s.epoch) return s; }
    const s = { startedReal: realNow, epoch: cfg.epoch, speed: cfg.speed };
    store?.setItem(CLOCK_KEY, JSON.stringify(s));
    return s;
  } catch { return { startedReal: realNow, epoch: cfg.epoch, speed: cfg.speed }; }
}
