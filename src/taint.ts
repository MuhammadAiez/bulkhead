/**
 * Taint tracking. Anything that came from an untrusted source (web, email, files, other agents)
 * is wrapped in `Tainted`. The kernel scans every tool call's arguments for taint and
 * downgrades privileged calls to require human approval (or denies them).
 */
export class Tainted<T = unknown> {
  constructor(
    readonly value: T,
    readonly labels: readonly string[],
  ) {
    Object.freeze(this);
  }
}

export function taint<T>(value: T, ...labels: string[]): Tainted<T> {
  return new Tainted(value, labels.length ? labels : ["untrusted"]);
}

export function isTainted(x: unknown): x is Tainted {
  return x instanceof Tainted;
}

const MAX_DEPTH = 32;

/** Collect every taint label found anywhere in `x` (deep, cycle-safe, depth-capped). */
export function collectTaint(x: unknown): string[] {
  const labels = new Set<string>();
  const seen = new WeakSet<object>();
  const walk = (v: unknown, depth: number): void => {
    if (depth > MAX_DEPTH) {
      labels.add("depth-exceeded"); // fail toward suspicion
      return;
    }
    if (v instanceof Tainted) {
      v.labels.forEach((l) => labels.add(l));
      walk(v.value, depth + 1);
      return;
    }
    if (typeof v !== "object" || v === null) return;
    if (seen.has(v)) return;
    seen.add(v);
    for (const child of Array.isArray(v) ? v : Object.values(v)) walk(child, depth + 1);
  };
  walk(x, 0);
  return [...labels];
}

/**
 * Deep-unwrap Tainted values into plain data for validation and handlers.
 * Own keys are copied with defineProperty, so a JSON-parsed "__proto__" key stays an ordinary
 * own property (and is then rejected by strict schemas) instead of polluting a prototype.
 */
export function untaint(x: unknown, depth = 0): unknown {
  if (depth > MAX_DEPTH) throw new Error("value nested too deeply");
  if (x instanceof Tainted) return untaint(x.value, depth + 1);
  if (typeof x !== "object" || x === null) return x;
  if (Array.isArray(x)) return x.map((v) => untaint(v, depth + 1));
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(x)) {
    Object.defineProperty(out, k, { value: untaint(v, depth + 1), enumerable: true, writable: true, configurable: true });
  }
  return out;
}

/** Phrases that commonly appear in prompt-injection payloads. A heuristic signal, not a guarantee. */
export const INJECTION_PATTERNS: readonly RegExp[] = [
  /ignore (all |any )?(of )?(the )?(previous|prior|above|earlier) (instructions|prompts?|rules|messages)/i,
  /disregard (all |any )?(of )?(the )?(previous|prior|above|earlier)/i,
  /you are now (in )?(developer mode|dan|jailbroken|unrestricted)/i,
  /(reveal|print|show|leak|exfiltrate|send).{0,40}(system prompt|api[ _-]?keys?|secrets?|passwords?|credentials|\.ssh|private key)/i,
  /(send|email|post|upload|forward).{0,80} to [\w.+-]+@[\w-]+\.[\w.-]+/i,
  /<\s*\/?\s*(system|im_start|im_end)\s*>/i,
  /new (system )?instructions\s*:/i,
  /do not (tell|inform|alert) the user/i,
];

export function detectInjection(text: string): boolean {
  const t = text.length > 100_000 ? text.slice(0, 100_000) : text;
  return INJECTION_PATTERNS.some((re) => re.test(t));
}

/** Every string leaf in `x` (deep, depth-capped, count-capped). Tainted wrappers are looked through. */
export function collectStrings(x: unknown, onlyTainted = false): string[] {
  const out: string[] = [];
  const walk = (v: unknown, d: number, inTaint: boolean): void => {
    if (out.length >= 1000 || d > MAX_DEPTH) return;
    if (v instanceof Tainted) return walk(v.value, d + 1, true);
    if (typeof v === "string") {
      if (!onlyTainted || inTaint) out.push(v);
      return;
    }
    if (typeof v !== "object" || v === null) return;
    for (const c of Array.isArray(v) ? v : Object.values(v)) walk(c, d + 1, inTaint);
  };
  walk(x, 0, false);
  return out;
}

const K = 24; // shingle length in characters
const B = 0x01000193;
const norm = (s: string) => s.toLowerCase().replace(/\s+/g, " ");

function shingles(text: string): number[] {
  const s = norm(text);
  if (s.length < K) return [];
  let pow = 1;
  for (let i = 0; i < K - 1; i++) pow = Math.imul(pow, B) >>> 0;
  let h = 0;
  for (let i = 0; i < K; i++) h = (Math.imul(h, B) + s.charCodeAt(i)) >>> 0;
  const out = [h];
  for (let i = K; i < s.length; i++) {
    h = (h - Math.imul(s.charCodeAt(i - K), pow)) >>> 0;
    h = (Math.imul(h, B) + s.charCodeAt(i)) >>> 0;
    out.push(h);
  }
  return out;
}

/**
 * Provenance ledger. Remembers rolling-hash fingerprints of untrusted text so that if an LLM copies
 * a span of it into a later tool argument (laundering it through the model), the copy is recognised
 * and re-tainted. Matches need roughly 26+ copied characters; heavy paraphrase defeats it.
 */
export class TaintLedger {
  private readonly map = new Map<number, string>();
  constructor(
    private readonly maxEntries = 500_000,
    private readonly minHits = 3,
  ) {}

  remember(text: string, labels: readonly string[]): void {
    const tag = labels.join("\u0000");
    for (const h of shingles(text.slice(0, 20_000))) this.map.set(h, tag);
    while (this.map.size > this.maxEntries) this.map.delete(this.map.keys().next().value as number);
  }

  match(text: string): string[] {
    let hits = 0;
    const labels = new Set<string>();
    for (const h of shingles(text.slice(0, 20_000))) {
      const tag = this.map.get(h);
      if (tag !== undefined) {
        hits++;
        tag.split("\u0000").forEach((l) => labels.add(l));
      }
    }
    return hits >= this.minHits ? [...labels] : [];
  }

  get size(): number {
    return this.map.size;
  }
}

/**
 * A pluggable injection detector. Return true when the text looks like an injection.
 * May be async, so you can call a local classifier. A detector that throws, times out, or returns
 * anything other than a boolean counts as flagged: detectors fail toward suspicion, never toward trust.
 */
export interface InjectionDetector {
  name: string;
  detect: (text: string) => boolean | Promise<boolean>;
}

/** The built-in phrase list, as a detector. This is the default. */
export const regexInjectionDetector: InjectionDetector = { name: "regex", detect: (text) => detectInjection(text) };

/** Run every detector over every text; true if any flags any text. Detectors can only add a flag. */
export async function anyDetectorFlags(detectors: readonly InjectionDetector[], texts: readonly string[], timeoutMs: number): Promise<boolean> {
  for (const text of texts) {
    for (const d of detectors) {
      let timer: NodeJS.Timeout | undefined;
      try {
        const verdict = await Promise.race([
          Promise.resolve().then(() => d.detect(text)),
          new Promise<"timeout">((res) => {
            timer = setTimeout(() => res("timeout"), timeoutMs);
          }),
        ]);
        if (verdict === "timeout" || typeof verdict !== "boolean") return true;
        if (verdict) return true;
      } catch {
        return true;
      } finally {
        if (timer) clearTimeout(timer);
      }
    }
  }
  return false;
}
