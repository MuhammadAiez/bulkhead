export interface BudgetLimits {
  maxTokens?: number;
  maxUsd?: number;
  maxToolCalls?: number;
  maxWallMs?: number;
  maxDepth?: number;
}

export interface Charge {
  tokens?: number;
  usd?: number;
  toolCalls?: number;
}

/** Conservative defaults: an unconfigured agent cannot run away. */
export const DEFAULT_LIMITS: Required<BudgetLimits> = {
  maxTokens: 200_000,
  maxUsd: 5,
  maxToolCalls: 50,
  maxWallMs: 5 * 60_000,
  maxDepth: 4,
};

export class Budget {
  readonly limits: Readonly<Required<BudgetLimits>>;
  private used = { tokens: 0, usd: 0, toolCalls: 0 };
  private readonly startedAt: number;

  constructor(limits: BudgetLimits = {}, private readonly now: () => number = Date.now) {
    this.limits = Object.freeze({ ...DEFAULT_LIMITS, ...limits });
    this.startedAt = now();
  }

  charge(c: Charge): void {
    for (const v of [c.tokens, c.usd, c.toolCalls]) {
      if (v !== undefined && (!Number.isFinite(v) || v < 0)) throw new Error("invalid charge");
    }
    this.used.tokens += c.tokens ?? 0;
    this.used.usd += c.usd ?? 0;
    this.used.toolCalls += c.toolCalls ?? 0;
  }

  /** Returns a human-readable reason if any limit is exceeded, otherwise null. */
  exceeded(depth = 0): string | null {
    const l = this.limits;
    if (this.used.toolCalls > l.maxToolCalls) return `tool-call cap exceeded (${l.maxToolCalls})`;
    if (this.used.tokens > l.maxTokens) return `token cap exceeded (${l.maxTokens})`;
    if (this.used.usd > l.maxUsd) return `spend cap exceeded ($${l.maxUsd})`;
    if (this.now() - this.startedAt > l.maxWallMs) return `wall-clock cap exceeded (${l.maxWallMs}ms)`;
    if (depth > l.maxDepth) return `recursion depth cap exceeded (${l.maxDepth})`;
    return null;
  }

  usage() {
    return { ...this.used, elapsedMs: this.now() - this.startedAt };
  }
}
