# Threat model

## In scope: what Bulkhead defends against

| Threat | Defense |
|---|---|
| Prompt injection steering a privileged tool | Taint tracking plus the injection guard: privileged calls carrying untrusted data are *ask*/*deny*, and data that looks like an injection is denied by default |
| Injection laundered through the model (copied into plain text) | Provenance ledger re-taints copied spans |
| Agent calls a tool it was never granted | Deny-by-default policy; unknown tools rejected |
| Path traversal (`../../etc/passwd`, null bytes, sibling-prefix tricks) | `within` resolves paths before checking containment |
| Argument smuggling, `__proto__` pollution, extra fields | Strict schemas; own-property copying |
| Runaway loops, cost explosions, spam | Hard budgets, loop detection, per-rule rate limits |
| Agent rewrites its own rules | Policy deep-frozen and cloned at construction |
| Approval bypass via timeout or crash | Approvals fail closed; only literal `true` approves |
| Secrets in tool output or logs | Pattern-based redaction plus key-name redaction |
| Exfiltration of planted secrets | Canary tripwires block and log |
| Info leaks through error messages | Generic errors to the agent; detail only in the audit log |
| Silent log tampering or truncation | SHA-256 hash chain, signed checkpoints, external anchors |
| Over-broad policies | `lint` and `redteam` tooling |

## Out of scope: read these before you rely on it

1. **Not an OS sandbox.** A tool that runs `exec` with attacker-chosen input is still dangerous. Contain tools with containers, seccomp, or VMs.
2. **Injection detection is a heuristic.** It matches common payload phrasing. A rephrased or non-English attack can slip past it. The structural defenses (taint, policy, approvals) do not depend on it.
3. **Taint recovery is best-effort.** It needs roughly 26 or more characters copied verbatim (case and whitespace are normalized). Paraphrase, translation, or encoding defeats it. Taint is also explicit: you must mark untrusted sources (`taintsOutput`, `taint()`, `kernel.remember`).
4. **Redaction is pattern-based.** It covers common key and token shapes, not every secret format. Add your own patterns for your environment.
5. **Canaries only help if they leak.** They catch naive exfiltration, not an attacker who knows they exist. Never use real secrets as canaries.
6. **The audit chain is tamper-*evident*, not tamper-*proof*.** Someone with write access to the whole file can rebuild a valid chain. Store signed checkpoints or the head hash somewhere the agent cannot write.
7. **Timeouts are cooperative.** JavaScript cannot kill a synchronous infinite loop. Tools should honor `ctx.signal`; run CPU-heavy tools in worker processes.
8. **Policy regexes run in-process.** A catastrophic regex written by the policy author can stall the event loop. Inputs are capped at 4096 characters, and `lint` flags common ReDoS shapes.
9. **Budget accounting is cooperative.** Token and dollar spend are charged by tools via `ctx.charge`. The kernel enforces limits on what is reported.
10. **MCP adapter is minimal.** stdio only: `initialize`, `tools/list`, `tools/call`. No resources, prompts, or sampling.

## Reporting

See [SECURITY.md](../SECURITY.md).
