# Changelog

## 0.2.0
- **Prompt-injection guard:** untrusted data that looks like an injection is flagged `suspected-injection`; privileged tools receiving it are denied by default.
- **Taint recovery:** a rolling-hash provenance ledger re-taints untrusted text that a model copied into plain arguments.
- **Secret redaction (DLP):** tool outputs and the audit log are scrubbed for common key and token shapes.
- **Canary tripwires:** decoy strings that block a call and log an exfiltration attempt.
- **Loop detection and per-rule rate limits.**
- **Audit:** HMAC-signed checkpoints (detect tail truncation), external anchors, live subscribers, disk-backed mode.
- **Dry run:** `kernel.explain()` shows what would happen to a call without running it.
- **Policy tooling:** strict JSON policy parser, linter, and an attack-corpus exposure report (`bulkhead lint`, `bulkhead redteam`).
- **Adapters:** Anthropic Messages and OpenAI tool-call helpers; untrusted results are spotlighted in a data envelope.
- MCP server now spotlights untrusted output too.

## 0.1.0
- Policy engine (deny by default, most restrictive wins), budgets, taint tracking, fail-closed approvals, hash-chained audit log, strict schema validation, MCP stdio server.
