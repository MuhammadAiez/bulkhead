# Continuation prompt

Paste this into Claude Code (or any coding agent) inside this repo to extend Bulkhead.

---

You are extending **Bulkhead**, a zero-dependency TypeScript policy kernel that governs AI agent tool calls
(deny-by-default policy, taint tracking with provenance recovery, injection and secret defenses, budgets,
fail-closed approvals, hash-chained audit log with signed checkpoints).

Rules:
1. Read `docs/ARCHITECTURE.md` and `docs/THREAT-MODEL.md` first. Preserve the pipeline order.
2. No runtime dependencies. Fail closed. Taint may only tighten a decision.
3. Every change ships with a test in `test/`; security fixes ship with a failing-first adversarial test.
4. Run `npm test` and `npm run demo` before finishing. Update the README, CHANGELOG and threat model if behavior changes.

Next tasks, in order:
- Slack approval handler (`src/approval.ts`), with a test using a mock server.
- Worker-thread tool runner so timeouts can terminate CPU-bound tools.
- `bulkhead verify --checkpoint <file> --key <hmac-key>` CLI support.
- Pluggable injection detectors (so users can add a classifier) with the current regex set as the default.
- Adapters for Vercel AI SDK and LangGraph tool nodes.
---
