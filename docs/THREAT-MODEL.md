# Threat model

## In scope: what Bulkhead defends against

| Threat | Defense |
|---|---|
| Prompt injection steering a privileged tool | Taint tracking plus the injection guard: privileged calls carrying untrusted data are *ask*/*deny*, and data that looks like an injection is denied by default |
| Injection laundered through the model (copied into plain text) | Provenance ledger re-taints copied spans |
| The lethal trifecta: untrusted content tells the agent to send private data out, even paraphrased, split or encoded | Session exposure tracking: after a `taintsOutput` read and a `readsPrivate` read, every egress call is tightened to *ask* (default) or *deny* |
| Agent calls a tool it was never granted | Deny-by-default policy; unknown tools rejected |
| Path traversal (`../../etc/passwd`, null bytes, sibling-prefix tricks, `~/` and `$HOME/` paths a tool would expand) | `within` resolves paths before checking containment, and treats paths starting with `~` or containing environment variables as outside every root |
| Argument smuggling, `__proto__` pollution, extra fields | Strict schemas; own-property copying |
| Runaway loops, cost explosions, spam | Hard budgets, loop detection, per-rule rate limits |
| Agent rewrites its own rules | Policy deep-frozen and cloned at construction |
| Approval bypass via timeout or crash | Approvals fail closed; only literal `true` approves |
| Secrets in tool output or logs | Pattern-based redaction plus key-name redaction |
| Exfiltration of planted secrets | Canary tripwires block and log |
| Info leaks through error messages | Generic errors to the agent; detail only in the audit log |
| Silent log tampering or truncation | SHA-256 hash chain, signed checkpoints, external anchors |
| Over-broad policies | `lint` and `redteam` tooling |
| Forged, replayed, or stale Slack approval clicks | Slack requests are HMAC-verified with a 5-minute timestamp window; a request is decided once and then removed; forged traffic is ignored; optional `allowedUserIds` restricts who may click |
| Tool arguments steering the approval message (channel pings, injected links, secrets posted to Slack) | Approval text is mrkdwn-escaped, backticks neutralized, and arguments are redacted before posting |
| A broken or failing injection classifier letting attacks through | Detector throws, timeouts, and non-boolean verdicts count as flagged; detectors can only add a flag |
| CPU-bound tool that never returns | `worker` tools run in a thread that is terminated on timeout; per-tool heap cap fails the call, not the process |
| Tampering hidden by re-signing a broken log | `checkpoint` refuses a log that does not verify, so the CLI never blesses tampered content |
| Truncated audit log passing a plain chain check | `verify --checkpoint --key` detects truncation against an externally stored signed checkpoint |
| MCP tool poisoning: instructions hidden in a tool description, parameter, or invisible characters | `wrap` scans definitions on first use and withholds matches until a human accepts them by name |
| MCP rug pull: a server changes or adds a tool after you trusted it | Definitions are pinned by hash; differences are withheld, between runs and during one. A damaged lock file stops the firewall |
| Attacks spread over several MCP servers | `wrap --servers` runs them behind one kernel, so the trifecta rule sees the whole session |

## Out of scope: read these before you rely on it

1. **Not an OS sandbox.** A tool that runs `exec` with attacker-chosen input is still dangerous. Contain tools with containers, seccomp, or VMs.
2. **Injection detection is a heuristic.** It matches common payload phrasing. A rephrased or non-English attack can slip past it. The structural defenses (taint, policy, approvals) do not depend on it.
3. **Taint recovery is best-effort.** It needs roughly 26 or more characters copied verbatim (case and whitespace are normalized). Paraphrase, translation, or encoding defeats it. Taint is also explicit: you must mark untrusted sources (`taintsOutput`, `taint()`, `kernel.remember`).
4. **Redaction is pattern-based.** It covers common key and token shapes, not every secret format. Add your own patterns for your environment.
5. **Canaries only help if they leak.** They catch naive exfiltration, not an attacker who knows they exist. Never use real secrets as canaries.
6. **The audit chain is tamper-*evident*, not tamper-*proof*.** Someone with write access to the whole file can rebuild a valid chain. Store signed checkpoints or the head hash somewhere the agent cannot write.
7. **Timeouts are cooperative for in-process handlers.** JavaScript cannot kill a synchronous infinite loop in the main thread. Tools should honor `ctx.signal`, or be registered as `worker` tools, which are terminated on timeout.
8. **Policy regexes run in-process.** A catastrophic regex written by the policy author can stall the event loop. Inputs are capped at 4096 characters, and `lint` flags common ReDoS shapes.
9. **Budget accounting is cooperative.** Token and dollar spend are charged by tools via `ctx.charge`. The kernel enforces limits on what is reported.
10. **MCP support is minimal.** stdio only: `initialize`, `tools/list`, `tools/call`. No resources, prompts, or sampling.
11. **Worker isolation is not a sandbox.** A `worker` tool can be stopped and is heap-capped, but it runs with the process's privileges: it can read files, use the network, and see environment variables. Worker module paths are trusted configuration; the agent cannot choose them. Heap caps do not bound off-heap memory such as Buffers.
12. **Synchronous injection detectors cannot be timed out.** `detectorTimeoutMs` bounds async detectors only. A synchronous detector that loops blocks the event loop. Write classifiers as async calls (a local model server, for example).
13. **The Slack approver sees the arguments.** Arguments are redacted before posting, but whatever survives redaction is visible to everyone who can read the channel, and to Slack. Anyone in the channel can approve unless `allowedUserIds` is set. Compromise of the Slack workspace or the signing secret is out of scope.
14. **Checkpoint keys are only as safe as where they live.** `--key` on the command line is visible to other users through the process list and shell history. A key shorter than 16 characters is refused. Anyone holding the key can forge checkpoints.
15. **MCP pinning trusts the first look.** A server that is malicious from the start is caught only if its definitions match the scan, which is a heuristic. Pinning covers definitions, not behaviour: a server can change what a tool *does* without changing its description. Policy and the trifecta rule are what limit that.
16. **A wrapped MCP server is not sandboxed.** It runs as you, and can read files and use the network by itself without any tool call. The firewall governs what the agent asks for, not what the server's own code does.
17. **The firewall only sees servers you put behind it.** Tools the chat app offers itself, remote (URL) servers, and servers configured separately are outside the session it tracks. Images and audio pass through unlabelled.
18. **A firewall session is the life of its process.** Chat apps may keep one process for many conversations, so exposure carries over until restart. That errs toward asking.
19. **Learn mode does not block.** Use it with trusted input, then review the draft: its traits are guesses from tool names, and a wrong guess can leave a sending tool unguarded.

## Reporting

See [SECURITY.md](../SECURITY.md).
