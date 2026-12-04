import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { appendFileSync, existsSync, readFileSync } from "node:fs";
import { redactString } from "./dlp.js";

export interface AuditEntry {
  seq: number;
  ts: string;
  type: string;
  data: unknown;
  prev: string;
  hash: string;
}

export interface VerifyResult {
  ok: boolean;
  entries: number;
  brokenAt?: number;
  reason?: string;
}

/** A signed pointer to the log head. Store it somewhere the agent cannot write to. */
export interface Checkpoint {
  seq: number;
  head: string;
  ts: string;
  sig: string;
}

export const GENESIS = "0".repeat(64);
const SENSITIVE_KEY = /(secret|token|password|passwd|api[_-]?key|authorization|cookie|private[_-]?key)/i;

/** Deterministic JSON: object keys sorted recursively. */
export function canonical(v: unknown): string {
  if (v === undefined) return "null";
  if (v === null || typeof v !== "object") return JSON.stringify(v) ?? "null";
  if (Array.isArray(v)) return `[${v.map(canonical).join(",")}]`;
  const keys = Object.keys(v).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonical((v as Record<string, unknown>)[k])}`).join(",")}}`;
}

export const sha256 = (s: string): string => createHash("sha256").update(s).digest("hex");

function hashEntry(e: Omit<AuditEntry, "hash">): string {
  return sha256(canonical({ seq: e.seq, ts: e.ts, type: e.type, data: e.data, prev: e.prev }));
}

/** Redact sensitive keys and secret-looking values, and truncate long strings. */
export function sanitize(v: unknown, maxStr = 500, depth = 0): unknown {
  if (depth > 8) return "[depth]";
  if (typeof v === "string") {
    const t = redactString(v).text;
    return t.length > maxStr ? `${t.slice(0, maxStr)}…[+${t.length - maxStr}]` : t;
  }
  if (typeof v !== "object" || v === null) return v;
  if (Array.isArray(v)) return v.slice(0, 50).map((x) => sanitize(x, maxStr, depth + 1));
  const out: Record<string, unknown> = {};
  for (const [k, val] of Object.entries(v)) out[k] = SENSITIVE_KEY.test(k) ? "[REDACTED]" : sanitize(val, maxStr, depth + 1);
  return out;
}

/** Append-only, hash-chained log. Editing, deleting, or reordering any entry breaks verification. */
export class AuditLog {
  private chain: AuditEntry[] = [];
  private lastHash = GENESIS;
  private nextSeq = 0;
  private readonly file: string | undefined;
  private readonly keep: boolean;
  private readonly listeners = new Set<(e: AuditEntry) => void>();

  /** `keepInMemory: false` with a `file` keeps only the head in RAM, for long-running agents. */
  constructor(opts: { file?: string; keepInMemory?: boolean } = {}) {
    this.file = opts.file;
    this.keep = opts.keepInMemory ?? true;
    if (this.file && existsSync(this.file)) {
      const loaded = AuditLog.loadFile(this.file);
      const v = AuditLog.verifyEntries(loaded);
      if (!v.ok) throw new Error(`audit file failed verification at #${v.brokenAt}: ${v.reason}`);
      this.nextSeq = loaded.length;
      this.lastHash = loaded[loaded.length - 1]?.hash ?? GENESIS;
      if (this.keep) this.chain = loaded;
    }
  }

  append(type: string, data: unknown): AuditEntry {
    const base = { seq: this.nextSeq, ts: new Date().toISOString(), type, data: sanitize(data), prev: this.lastHash };
    const entry: AuditEntry = { ...base, hash: hashEntry(base) };
    this.nextSeq++;
    this.lastHash = entry.hash;
    if (this.keep) this.chain.push(entry);
    if (this.file) appendFileSync(this.file, JSON.stringify(entry) + "\n", { mode: 0o600 });
    for (const fn of this.listeners) {
      try {
        fn(entry);
      } catch {
        /* a broken subscriber must never break the log */
      }
    }
    return entry;
  }

  /** Stream entries to SIEMs, dashboards, or alerting. Returns an unsubscribe function. */
  subscribe(fn: (e: AuditEntry) => void): () => void {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  head(): string {
    return this.lastHash;
  }

  get size(): number {
    return this.nextSeq;
  }

  get entries(): readonly AuditEntry[] {
    return this.chain;
  }

  verify(): VerifyResult {
    if (!this.keep && this.file) return AuditLog.verifyEntries(AuditLog.loadFile(this.file));
    return AuditLog.verifyEntries(this.chain);
  }

  /** HMAC-sign the current head. Detects tail truncation, which a bare hash chain cannot. */
  checkpoint(key: string): Checkpoint {
    if (this.nextSeq === 0) throw new Error("nothing to checkpoint");
    return AuditLog.signHead(this.nextSeq - 1, this.lastHash, key);
  }

  /** Checkpoint a log loaded from disk. Refuses a log that does not verify: signing tampered content would bless it. */
  static checkpointEntries(entries: readonly AuditEntry[], key: string): Checkpoint {
    if (entries.length === 0) throw new Error("nothing to checkpoint");
    const v = AuditLog.verifyEntries(entries);
    if (!v.ok) throw new Error(`refusing to checkpoint a broken log: ${v.reason}`);
    const last = entries[entries.length - 1]!;
    return AuditLog.signHead(last.seq, last.hash, key);
  }

  private static signHead(seq: number, head: string, key: string): Checkpoint {
    return { seq, head, ts: new Date().toISOString(), sig: createHmac("sha256", key).update(`${seq}:${head}`).digest("hex") };
  }

  static verifyCheckpoint(entries: readonly AuditEntry[], cp: Checkpoint, key: string): VerifyResult {
    const expect = createHmac("sha256", key).update(`${cp.seq}:${cp.head}`).digest();
    const got = Buffer.from(String(cp.sig), "hex");
    if (got.length !== expect.length || !timingSafeEqual(got, expect)) return { ok: false, entries: entries.length, reason: "checkpoint signature invalid" };
    const v = AuditLog.verifyEntries(entries);
    if (!v.ok) return v;
    const e = entries[cp.seq];
    if (!e || e.hash !== cp.head) return { ok: false, entries: entries.length, reason: "log truncated or rewritten before checkpoint" };
    return v;
  }

  /** Check the log still contains an externally stored head hash. */
  static verifyAnchor(entries: readonly AuditEntry[], head: string): VerifyResult {
    const v = AuditLog.verifyEntries(entries);
    if (!v.ok) return v;
    return entries.some((e) => e.hash === head) ? v : { ok: false, entries: entries.length, reason: "anchor not found: log truncated or rewritten" };
  }

  static verifyEntries(entries: readonly AuditEntry[]): VerifyResult {
    let prev = GENESIS;
    for (let i = 0; i < entries.length; i++) {
      const e = entries[i]!;
      if (e.seq !== i) return { ok: false, entries: entries.length, brokenAt: i, reason: "sequence gap or reorder" };
      if (e.prev !== prev) return { ok: false, entries: entries.length, brokenAt: i, reason: "prev-hash mismatch" };
      if (hashEntry(e) !== e.hash) return { ok: false, entries: entries.length, brokenAt: i, reason: "entry content altered" };
      prev = e.hash;
    }
    return { ok: true, entries: entries.length };
  }

  static loadFile(path: string): AuditEntry[] {
    return readFileSync(path, "utf8")
      .split("\n")
      .filter(Boolean)
      .map((line, i) => {
        try {
          return JSON.parse(line) as AuditEntry;
        } catch {
          throw new Error(`audit file line ${i + 1} is not valid JSON`);
        }
      });
  }
}
