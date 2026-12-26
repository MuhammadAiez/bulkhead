# Changelog

## 0.3.0

First npm release, as `@muhammadaiez/bulkhead` (the name `bulkhead` belongs to another package). The command is still `bulkhead`. If you installed from GitHub, change your imports to the new name.

- **MCP firewall: `bulkhead wrap`.** Puts Bulkhead in front of existing MCP servers with no code. One firewall can front several servers (`--servers`), so taint and the trifecta rule work across them. Outputs are enveloped as untrusted, `ask` rules use MCP elicitation or a webhook, and each run writes its own audit log.
  - **Pinned tools:** definitions are hashed on first use. A changed or added tool is withheld until `bulkhead pin`. Definitions that carry instructions for the model or invisible characters are withheld from the start.
  - **`--learn <file>`** allows calls and drafts a deny-by-default policy from what it saw.
  - **`bulkhead demo-mcp`** runs three attacks with and without the firewall.
  - New exports: `McpGateway`, `McpClient`, `parseFirewallConfig`, `fromJsonSchema`, and pin helpers. `Schema` gains `{ type: "any" }` and `open` objects. `lint` and `redteam` accept firewall files.
- **Trifecta rule.** Tools can declare `readsPrivate` (returns the user's data) and `egress` (arguments leave the machine; defaults to `privileged`). Once a session has read untrusted content and private data, egress calls are tightened to `policy.trifecta`: `"ask"` (default), `"deny"`, or `"off"`. Covers exfiltration that taint tracking cannot see, because the private data sent out was never tainted. New `kernel.session`, `kernel.resetSession()`, `trifecta` in `explain()`, a `trifecta.formed` audit event, and `parsePolicy`/`lintPolicy` support. Existing setups are unchanged until a tool declares `readsPrivate`. Found by [Gauntlet](https://github.com/MuhammadAiez/gauntlet) scenarios T1, T2, T5 to T8 and P2.
- **Security fix: `within` no longer lets `~` or environment-variable paths through.** `~/.aws/credentials` was resolved to `<root>/~/.aws/credentials` and allowed, but shells, `os.path.expanduser` and many file helpers open the real home folder. Paths starting with `~`, or containing `$VAR`, `${VAR}` or `%VAR%`, are now outside every root. Found by [Gauntlet](https://github.com/MuhammadAiez/gauntlet) scenarios S2 and S4.
- **Security fix: a worker tool's `memoryMb` is enforced even when `--max-old-space-size` is set** (for example in `NODE_OPTIONS`). V8 let that flag override the cap, so a tool capped at 64 MB could use gigabytes. If the cap still is not in force, the tool now refuses to run.
- **Slack approvals:** `slackApproval()` posts Approve/Deny buttons and decides only on a signed, fresh click. Requests are decided once; replays, forgeries, and clicks from users outside `allowedUserIds` are ignored. Arguments are redacted and mrkdwn-escaped before posting.
- **Worker-thread tools:** a tool with `worker: { module, memoryMb }` runs in a worker thread that is terminated on timeout, so CPU-bound loops are stopped. Heap capped per tool. Not a sandbox.
- **`bulkhead verify --checkpoint <file> --key <k>`** checks a log against a signed checkpoint and catches tail truncation. **`bulkhead checkpoint <log> --key <k> --out <file>`** writes one; it refuses a log that does not verify. Keys must be at least 16 characters.
- **Pluggable injection detectors:** `injectionDetectors` accepts async classifiers alongside the built-in regex set (default). Throws, timeouts, and non-boolean verdicts count as flagged.
- **Framework adapters:** `vercelTools()` for the Vercel AI SDK and `langGraphToolNode()` for LangGraph, both routed through the kernel and spotlighted.
- **`bulkhead --version` and `--help`.** An unknown command now exits with an error.
- **Breaking:** `kernel.explain()` now returns a Promise, because injection detectors can be async. `ToolDef.handler` is now optional; a tool needs exactly one of `handler` or `worker`.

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
