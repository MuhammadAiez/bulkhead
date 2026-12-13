import { randomUUID } from "node:crypto";
import { AuditLog, canonical, sha256 } from "./audit.js";
import { type ApprovalHandler, denyAll, failClosed } from "./approval.js";
import { Budget, type BudgetLimits, type Charge } from "./budget.js";
import { redactDeep } from "./dlp.js";
import { type Decision, type Policy, type RateSpec, decide, deepFreeze } from "./policy.js";
import { type Schema, validate } from "./schema.js";
import { runIsolated, type WorkerSpec } from "./isolate.js";
import { type InjectionDetector, Tainted, TaintLedger, anyDetectorFlags, collectStrings, collectTaint, regexInjectionDetector, untaint } from "./taint.js";

export interface CallContext {
  callId: string;
  depth: number;
  /** Aborted when the tool exceeds its timeout. Handlers should honor it. */
  signal: AbortSignal;
  /** Report real usage (tokens, dollars) from inside a tool. */
  charge: (c: Charge) => void;
}

export interface ToolDef<A = any> {
  name: string;
  description: string;
  schema: Schema;
  /** Privileged tools (send, write, execute, pay) are downgraded to "ask" when fed tainted data. */
  privileged?: boolean;
  /** If set, the tool's output is returned as Tainted with this label (web, email, file...). */
  taintsOutput?: string;
  /** The tool returns the user's private data (files, notes, inbox, a database). Counts toward the trifecta. */
  readsPrivate?: boolean;
  /**
   * The tool's arguments leave the machine (send, post, upload, a remote API, a URL fetch with an agent-chosen URL).
   * Egress calls are tightened once the session has formed the trifecta. Defaults to `privileged`.
   */
  egress?: boolean;
  timeoutMs?: number;
  /** Run in-process. A synchronous infinite loop here cannot be interrupted; prefer `worker` for untrusted or CPU-heavy code. */
  handler?: (args: A, ctx: CallContext) => unknown | Promise<unknown>;
  /** Run in a worker thread that is terminated on timeout, so even a CPU-bound loop is stopped. Exactly one of `handler` or `worker`. */
  worker?: WorkerSpec;
}

export type ErrorCode =
  | "UNKNOWN_TOOL"
  | "BUDGET_EXCEEDED"
  | "INVALID_ARGS"
  | "POLICY_DENIED"
  | "APPROVAL_DENIED"
  | "RATE_LIMITED"
  | "LOOP_DETECTED"
  | "CANARY_TRIPPED"
  | "TIMEOUT"
  | "TOOL_ERROR";

export type CallResult =
  | { ok: true; callId: string; result: unknown }
  | { ok: false; callId: string; error: { code: ErrorCode; message: string } };

export interface BulkheadOptions {
  policy: Policy;
  budget?: BudgetLimits | Budget;
  approval?: ApprovalHandler;
  audit?: AuditLog;
  approvalTimeoutMs?: number;
  /** Decoy strings. If any appears in tool arguments, the call is blocked as likely exfiltration. Never use real secrets. */
  canaries?: string[];
  /** Block the Nth identical call within the last 20 calls. Default 4; 0 disables. */
  loopLimit?: number;
  /** Provenance ledger for recovering taint after an LLM copies untrusted text. A fresh one by default. */
  ledger?: TaintLedger;
  /** Redact secret-looking values in tool outputs. Default true. */
  redactOutputs?: boolean;
  /** Flag prompt-injection phrases in untrusted data. Default true. */
  detectInjection?: boolean;
  /**
   * Injection detectors run over untrusted text. Any one flagging a text labels it `suspected-injection`.
   * Default: the built-in regex set. To add a classifier, pass `[regexInjectionDetector, myClassifier]`;
   * passing a list replaces the default, so keep the regex detector if you still want it.
   */
  injectionDetectors?: InjectionDetector[];
  /** Per-text time budget for a detector. Exceeding it counts as flagged. Default 2000 ms. */
  detectorTimeoutMs?: number;
  /** Injectable clock (milliseconds) for rate limits; used by tests. */
  now?: () => number;
}

export interface Explanation {
  known: boolean;
  valid: boolean;
  errors: string[];
  taintLabels: string[];
  canaryTripped: boolean;
  /** True when this call is an egress call in a session that has formed the trifecta. */
  trifecta: boolean;
  decision?: Decision;
}

/** What the current session has been exposed to. */
export interface SessionExposure {
  /** Tools (or "remember") that brought untrusted content into the session. */
  untrusted: string[];
  /** Tools that brought private data into the session. */
  private: string[];
  /** Both have happened: egress calls are now tightened. */
  trifecta: boolean;
}

const RANK = { allow: 0, ask: 1, deny: 2 } as const;

interface Analysis extends Explanation {
  tool?: ToolDef;
  args: unknown;
  recovered: string[];
}

const TOOL_NAME = /^[a-zA-Z0-9_.-]{1,64}$/;

export class Bulkhead {
  readonly audit: AuditLog;
  readonly budget: Budget;
  readonly ledger: TaintLedger;
  private readonly policy: Policy;
  private readonly approval: ApprovalHandler;
  private readonly tools = new Map<string, ToolDef>();
  private readonly canaries: string[];
  private readonly loopLimit: number;
  private readonly redact: boolean;
  private readonly inject: boolean;
  private readonly detectors: InjectionDetector[];
  private readonly detectorTimeoutMs: number;
  private readonly now: () => number;
  private readonly recent: string[] = [];
  private readonly hits = new Map<string, number[]>();
  private readonly sawUntrusted = new Set<string>();
  private readonly sawPrivate = new Set<string>();

  constructor(opts: BulkheadOptions) {
    this.policy = deepFreeze(structuredClone(opts.policy)); // the agent cannot mutate its own rules
    this.budget = opts.budget instanceof Budget ? opts.budget : new Budget(opts.budget);
    this.audit = opts.audit ?? new AuditLog();
    this.approval = failClosed(opts.approval ?? denyAll, opts.approvalTimeoutMs ?? 60_000);
    this.canaries = (opts.canaries ?? []).filter((c) => c.length >= 8);
    this.loopLimit = opts.loopLimit ?? 4;
    this.ledger = opts.ledger ?? new TaintLedger();
    this.redact = opts.redactOutputs ?? true;
    this.inject = opts.detectInjection ?? true;
    this.detectors = opts.injectionDetectors ?? [regexInjectionDetector];
    this.detectorTimeoutMs = opts.detectorTimeoutMs ?? 2000;
    this.now = opts.now ?? Date.now;
    this.audit.append("kernel.start", {
      limits: this.budget.limits,
      defaultEffect: this.policy.default ?? "deny",
      rules: this.policy.rules.length,
      canaries: this.canaries.length,
      loopLimit: this.loopLimit,
    });
  }

  register<A>(tool: ToolDef<A>): this {
    if (!TOOL_NAME.test(tool.name)) throw new Error(`invalid tool name: ${tool.name}`);
    if (this.tools.has(tool.name)) throw new Error(`duplicate tool: ${tool.name}`);
    if (!!tool.handler === !!tool.worker) throw new Error(`tool ${tool.name} needs exactly one of handler or worker`);
    this.tools.set(tool.name, tool as ToolDef);
    return this;
  }

  listTools(): ToolDef[] {
    return [...this.tools.values()];
  }

  /** Register untrusted text that did not come from a tool (a forwarded email, a user upload). */
  remember(text: string, ...labels: string[]): void {
    this.ledger.remember(text, labels.length ? labels : ["untrusted"]);
    this.expose("untrusted", "remember");
  }

  /** What this session has read so far, and whether the trifecta has formed. */
  get session(): SessionExposure {
    return { untrusted: [...this.sawUntrusted], private: [...this.sawPrivate], trifecta: this.trifectaFormed() };
  }

  /** Start a new conversation: forget what the session was exposed to. The taint ledger is kept. */
  resetSession(): void {
    this.sawUntrusted.clear();
    this.sawPrivate.clear();
    this.audit.append("session.reset", {});
  }

  private trifectaFormed(): boolean {
    return this.sawUntrusted.size > 0 && this.sawPrivate.size > 0;
  }

  private expose(kind: "untrusted" | "private", source: string): void {
    const before = this.trifectaFormed();
    (kind === "untrusted" ? this.sawUntrusted : this.sawPrivate).add(source);
    if (!before && this.trifectaFormed()) this.audit.append("trifecta.formed", { untrusted: [...this.sawUntrusted], private: [...this.sawPrivate] });
  }

  /** Side-effect-free dry run: what would happen to this call, ignoring stateful limits? */
  async explain(name: string, rawArgs: unknown): Promise<Explanation> {
    const a = await this.analyze(name, rawArgs);
    return {
      known: a.known,
      valid: a.valid,
      errors: a.errors,
      taintLabels: a.taintLabels,
      canaryTripped: a.canaryTripped,
      trifecta: a.trifecta,
      ...(a.decision ? { decision: a.decision } : {}),
    };
  }

  private flagged(texts: string[]): Promise<boolean> {
    return anyDetectorFlags(this.detectors, texts, this.detectorTimeoutMs);
  }

  private async analyze(name: string, rawArgs: unknown): Promise<Analysis> {
    const tool = this.tools.get(name);
    const base: Analysis = { known: !!tool, valid: false, errors: [], taintLabels: [], canaryTripped: false, trifecta: false, args: undefined, recovered: [], ...(tool ? { tool } : {}) };
    const labels = new Set(collectTaint(rawArgs));
    try {
      base.args = untaint(rawArgs);
    } catch (e) {
      base.errors = [(e as Error).message];
      base.taintLabels = [...labels];
      return base;
    }
    const ser = canonical(base.args);
    base.canaryTripped = this.canaries.some((c) => ser.includes(c));
    if (this.inject && (await this.flagged(collectStrings(rawArgs, true)))) labels.add("suspected-injection");
    for (const s of collectStrings(base.args)) {
      for (const l of this.ledger.match(s)) {
        if (!labels.has(l)) base.recovered.push(l);
        labels.add(l);
      }
    }
    base.taintLabels = [...labels];
    if (!tool) return base;
    base.errors = validate(tool.schema, base.args);
    base.valid = base.errors.length === 0;
    if (base.valid) base.decision = decide(this.policy, { tool: name, args: base.args, privileged: !!tool.privileged, taintLabels: base.taintLabels });
    const mode = this.policy.trifecta ?? "ask";
    base.trifecta = mode !== "off" && (tool.egress ?? !!tool.privileged) && this.trifectaFormed();
    if (base.decision && base.trifecta && mode !== "off" && RANK[mode] > RANK[base.decision.effect]) {
      base.decision = {
        ...base.decision,
        effect: mode,
        ruleId: "trifecta",
        reason: `outbound call after the session read untrusted content (${[...this.sawUntrusted].join(", ")}) and private data (${[...this.sawPrivate].join(", ")})`,
      };
    }
    return base;
  }

  private rateExceeded(specs: RateSpec[]): string | null {
    const t = this.now();
    for (const s of specs) {
      const live = (this.hits.get(s.key) ?? []).filter((x) => t - x < s.windowMs);
      this.hits.set(s.key, live);
      if (live.length >= s.max) return `rate limit ${s.max} per ${s.windowMs}ms exceeded [${s.key}]`;
    }
    return null;
  }

  private rateRecord(specs: RateSpec[]): void {
    const t = this.now();
    for (const s of specs) this.hits.set(s.key, [...(this.hits.get(s.key) ?? []), t]);
  }

  async call(name: string, rawArgs: unknown, opts: { depth?: number } = {}): Promise<CallResult> {
    const callId = randomUUID();
    const depth = opts.depth ?? 0;
    const fail = (code: ErrorCode, message: string, event = "call.blocked"): CallResult => {
      this.audit.append(event, { callId, tool: name, code, message });
      return { ok: false, callId, error: { code, message } };
    };

    const a = await this.analyze(name, rawArgs);
    this.audit.append("call.requested", { callId, tool: name, depth, taintLabels: a.taintLabels, args: a.args ?? "[unserializable]" });
    const tool = a.tool;
    if (!tool) return fail("UNKNOWN_TOOL", `no such tool: ${name}`);

    this.budget.charge({ toolCalls: 1 });
    const over = this.budget.exceeded(depth);
    if (over) return fail("BUDGET_EXCEEDED", over);

    if (a.recovered.length) this.audit.append("taint.recovered", { callId, tool: name, labels: a.recovered });
    if (a.canaryTripped) {
      this.audit.append("canary.tripped", { callId, tool: name });
      return fail("CANARY_TRIPPED", "decoy token found in arguments (possible exfiltration)");
    }
    if (!a.valid) return fail("INVALID_ARGS", a.errors.slice(0, 5).join("; "));

    if (this.loopLimit > 0) {
      const sig = sha256(name + canonical(a.args));
      const prior = this.recent.filter((s) => s === sig).length;
      this.recent.push(sig);
      if (this.recent.length > 20) this.recent.shift();
      if (prior >= this.loopLimit - 1) return fail("LOOP_DETECTED", `identical call repeated ${prior + 1} times; the agent looks stuck`);
    }

    const decision = a.decision!;
    this.audit.append("policy.decision", { callId, tool: name, effect: decision.effect, ruleId: decision.ruleId, reason: decision.reason });
    if (decision.effect === "deny") return fail("POLICY_DENIED", `${decision.reason} [${decision.ruleId}]`);

    const limited = this.rateExceeded(decision.rates);
    if (limited) return fail("RATE_LIMITED", limited);

    if (decision.effect === "ask") {
      const approved = await this.approval({ id: callId, tool: name, args: a.args, reason: decision.reason, taintLabels: a.taintLabels });
      this.audit.append("approval.result", { callId, tool: name, approved });
      if (!approved) return fail("APPROVAL_DENIED", `approval not granted: ${decision.reason}`);
    }
    this.rateRecord(decision.rates);

    const ac = new AbortController();
    const timeoutMs = tool.timeoutMs ?? 30_000;
    let timer: NodeJS.Timeout | undefined;
    const ctx: CallContext = { callId, depth, signal: ac.signal, charge: (c) => this.budget.charge(c) };
    try {
      const timeout = new Promise<never>((_, rej) => {
        timer = setTimeout(() => {
          rej(new TimeoutError()); // reject first so the race reports TIMEOUT, not the abort that follows
          ac.abort();
        }, timeoutMs);
      });
      const work = tool.worker ? runIsolated(tool.worker, a.args, ac.signal) : Promise.resolve(tool.handler!(a.args, ctx));
      const raw = await Promise.race([work, timeout]);
      let out = raw;
      let redactions: string[] = [];
      if (this.redact) {
        const r = redactDeep(raw);
        out = r.value;
        redactions = r.hits;
      }
      const serialized = canonical(out);
      this.audit.append("call.completed", { callId, tool: name, resultHash: sha256(serialized), resultBytes: serialized.length });
      if (redactions.length) this.audit.append("output.redacted", { callId, tool: name, kinds: [...new Set(redactions)], count: redactions.length });
      if (tool.taintsOutput) {
        const labels = [tool.taintsOutput];
        const texts = collectStrings(out);
        if (this.inject && (await this.flagged(texts))) {
          labels.push("suspected-injection");
          this.audit.append("injection.suspected", { callId, tool: name });
        }
        for (const s of texts) this.ledger.remember(s, labels);
        this.expose("untrusted", name);
        if (tool.readsPrivate) this.expose("private", name);
        return { ok: true, callId, result: new Tainted(out, labels) };
      }
      if (tool.readsPrivate) this.expose("private", name);
      return { ok: true, callId, result: out };
    } catch (e) {
      if (e instanceof TimeoutError) return fail("TIMEOUT", `tool exceeded ${timeoutMs}ms`, "call.failed");
      // Never leak stack traces or internals back to the agent.
      this.audit.append("call.failed", { callId, tool: name, code: "TOOL_ERROR", message: (e as Error)?.message ?? "unknown" });
      return { ok: false, callId, error: { code: "TOOL_ERROR", message: "tool failed" } };
    } finally {
      if (timer) clearTimeout(timer);
    }
  }
}

class TimeoutError extends Error {}
