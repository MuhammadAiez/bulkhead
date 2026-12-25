# Architecture

Every call to `kernel.call(tool, args)` runs the same fixed pipeline. Each stage can stop the call, and every stage writes to the audit chain.

| # | Stage | Module | Fails with |
|---|---|---|---|
| 1 | Analyze: unwrap taint, run injection detectors (pluggable; regex by default), recover taint from the ledger, check canaries | `taint.ts`, `kernel.ts` | n/a |
| 2 | Record the request (args sanitized and redacted) | `audit.ts`, `dlp.ts` | n/a |
| 3 | Tool lookup | `kernel.ts` | `UNKNOWN_TOOL` |
| 4 | Budget check (calls, tokens, $, time, depth) | `budget.ts` | `BUDGET_EXCEEDED` |
| 5 | Canary tripwire | `kernel.ts` | `CANARY_TRIPPED` |
| 6 | Schema validation (strict) | `schema.ts` | `INVALID_ARGS` |
| 7 | Loop detection (identical calls in a recent window) | `kernel.ts` | `LOOP_DETECTED` |
| 8 | Policy decision (deny > ask > allow; injection and taint guards) | `policy.ts` | `POLICY_DENIED` |
| 9 | Rate limits from matching rules | `kernel.ts` | `RATE_LIMITED` |
| 10 | Human approval (fail closed) | `approval.ts` | `APPROVAL_DENIED` |
| 11 | Execute with timeout and abort signal; `worker` tools run in a thread that is terminated on timeout | `kernel.ts`, `isolate.ts` | `TIMEOUT`, `TOOL_ERROR` |
| 12 | Redact outputs, record completion (result hash, not payload) | `dlp.ts`, `audit.ts` | n/a |
| 13 | Wrap output as `Tainted`, flag injection, fingerprint it into the ledger | `taint.ts` | n/a |

## Design decisions

- **Validation before policy.** Policy conditions then operate on well-formed data, never on surprises.
- **Restrictive-wins, not first-match.** Reordering rules can never accidentally widen access.
- **Taint can only tighten.** Guards may turn *allow* into *ask* or *deny*. Nothing turns *deny* into *allow*.
- **Injection flags are labels, not verdicts.** `suspected-injection` is just a taint label. Policy decides what it means (`injectionPrivileged`: deny by default, or ask).
- **Taint survives the model.** Text is fingerprinted with a rolling hash (24-character shingles). When an LLM copies a span into a later argument, the ledger recognizes it. Heavy paraphrase defeats this, by design a best-effort layer.
- **Results are logged as hashes.** Logs prove what happened without becoming a second copy of sensitive data.
- **Checkpoints close the truncation gap.** A hash chain alone cannot show that the tail was cut off. An HMAC-signed checkpoint stored elsewhere can.
- **Zero dependencies.** Fewer supply-chain risks and a codebase you can audit in one sitting.

## MCP firewall

`bulkhead wrap` is an MCP server that starts other MCP servers and forwards their tools (`firewall.ts`).

```
chat app ──▶ McpGateway ──▶ pin check ──▶ kernel.call (all 13 stages) ──▶ McpClient ──▶ server A, B, C
```

- **One kernel for every server.** Session exposure is shared, so a page read through server A and notes read through server B tighten what server C may send.
- **The server is never asked what its tools do.** MCP annotations such as `readOnlyHint` come from the party being guarded against. Traits live in your firewall file, and a missing trait counts as true.
- **Pins only shrink.** During a session tools can be withheld, never added or redefined. The client is always shown the pinned definition (`pins.ts`).
- **A narrow pipe.** Only `tools/list` and `tools/call` are forwarded. Server instructions, resources, prompts, and sampling requests are dropped, because nothing governs them.
- **Server-supplied regexes are ignored.** `fromJsonSchema` skips `pattern`, so a hostile server cannot hang the process.

## Extending

Implement `ApprovalHandler` for a ticketing system or a mobile push. `slackApproval` is the built-in Slack implementation: it posts Approve/Deny buttons and decides only on a signed, fresh click. Wrap any tool-calling loop by routing its tool calls through `kernel.call` (see the Anthropic and OpenAI helpers in `adapters.ts`, and the Vercel AI SDK and LangGraph helpers in `frameworks.ts`). Injection detection is pluggable: pass `injectionDetectors` to add a classifier. Subagents should call with `{ depth: parentDepth + 1 }` so recursion is bounded. Stream events to a SIEM with `audit.subscribe`.
