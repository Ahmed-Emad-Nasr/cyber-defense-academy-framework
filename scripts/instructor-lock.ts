/**
 * Instructor console lock. The instructor bundle is encrypted with AES-256-GCM; the key is derived from the
 * instructor password with PBKDF2-SHA-256 (310,000 iterations, random salt). The password is never stored in the
 * repository: set CDA_INSTRUCTOR_PASSWORD when building (locally, or as a GitHub Actions secret) to re-encrypt.
 * Without it the build reuses the committed secure/instructor.enc.json and warns if the console code changed.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export const ITER = 310_000;
export interface Enc { v: 1; alg: "AES-256-GCM"; kdf: "PBKDF2-SHA-256"; iter: number; salt: string; iv: string; ct: string; src: string }
export function encrypt(code: string, password: string): Enc {
  const salt = crypto.randomBytes(16), iv = crypto.randomBytes(12);
  const key = crypto.pbkdf2Sync(password.normalize("NFC"), salt, ITER, 32, "sha256");
  const c = crypto.createCipheriv("aes-256-gcm", key, iv);
  const ct = Buffer.concat([c.update(code, "utf8"), c.final(), c.getAuthTag()]); // WebCrypto expects ciphertext || tag
  return { v: 1, alg: "AES-256-GCM", kdf: "PBKDF2-SHA-256", iter: ITER, salt: salt.toString("base64"), iv: iv.toString("base64"), ct: ct.toString("base64"), src: sha(code) };
}
export function decrypt(e: Enc, password: string): string {
  const key = crypto.pbkdf2Sync(password.normalize("NFC"), Buffer.from(e.salt, "base64"), e.iter, 32, "sha256");
  const buf = Buffer.from(e.ct, "base64"), tag = buf.subarray(buf.length - 16), body = buf.subarray(0, buf.length - 16);
  const d = crypto.createDecipheriv("aes-256-gcm", key, Buffer.from(e.iv, "base64")); d.setAuthTag(tag);
  return Buffer.concat([d.update(body), d.final()]).toString("utf8");
}
export const sha = (s: string) => crypto.createHash("sha256").update(s).digest("hex");

/** returns the blob to publish; re-encrypts when a password is given, else reuses the committed one */
export function lockInstructor(code: string, root: string, password = process.env.CDA_INSTRUCTOR_PASSWORD ?? ""): { enc: Enc | null; note: string } {
  const file = path.join(root, "secure/instructor.enc.json");
  const old: Enc | null = fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, "utf8")) : null;
  if (password) {
    if (old && old.src === sha(code)) { try { decrypt(old, password); return { enc: old, note: "instructor console: unchanged, committed blob kept" }; } catch { /* new password: re-encrypt */ } }
    const enc = encrypt(code, password); fs.mkdirSync(path.dirname(file), { recursive: true }); fs.writeFileSync(file, JSON.stringify(enc) + "\n");
    return { enc, note: "instructor console: re-encrypted (commit secure/instructor.enc.json)" };
  }
  if (!old) return { enc: null, note: "instructor console: no CDA_INSTRUCTOR_PASSWORD and no committed blob — the instructor page will say it is unavailable" };
  return { enc: old, note: old.src === sha(code) ? "instructor console: committed blob is current" : "WARNING instructor console code changed but CDA_INSTRUCTOR_PASSWORD is not set — publishing the previous encrypted version" };
}
