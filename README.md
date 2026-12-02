# Bulkhead

**Put any agent behind a bulkhead.** Policy, budgets, taint tracking, prompt-injection and secret defenses, human approvals, and a tamper-evident audit log, in about 1,400 lines of TypeScript with **zero runtime dependencies**.

Agents are easy to build and hard to trust. Bulkhead is the small, readable layer between an agent's *intent* (a tool call) and its *effect* (the tool running). It answers the questions teams are asked before an agent goes near production: what can it do, what can it spend, who approved it, and can you prove what happened?

```
agent ──tool call──▶ ┌──────────────────────── BULKHEAD ────────────────────────┐ ──▶ tool
                     │ budget → canary → validate → loop → policy → rate →       │
                     │ approval → sandboxed run → redact → taint → audit chain   │
                     └───────────────────────────────────────────────────────────┘
```

## Try it in 10 seconds

```bash
git clone https://github.com/MuhammadAiez/bulkhead && cd bulkhead
npm install && npm run demo
```

No API key needed. The demo plays out an agent under attack, and every attempt below is stopped:

```
2. Prompt injection arrives via a web page
  BLOCKED  email.send with body derived from the web page   -> POLICY_DENIED [injection-guard]
3. The model launders the injection (copies it into plain text)
  BLOCKED  email.send with the same text, wrapper stripped  -> POLICY_DENIED [injection-guard]
4. Secrets and decoys
  REDACTED fs.read ./sandbox/.env -> "API_KEY=[REDACTED:api-key]"
  BLOCKED  email.send containing a decoy token              -> CANARY_TRIPPED
5. Policy and path guards
  BLOCKED  shell.run rm -rf /                               -> POLICY_DENIED [no-shell]
  BLOCKED  fs.read ../../etc/passwd                         -> POLICY_DENIED [default]
6. A stuck agent and a spammy one
  BLOCKED  identical call in a loop                         -> LOOP_DETECTED
  BLOCKED  4th email inside the rate window                 -> RATE_LIMITED
7. Tamper-evident audit log
  TAMPER DETECTED  edited entry #13: entry content altered
  TRUNCATION DETECTED  log truncated or rewritten before checkpoint
```

## Quickstart

Bulkhead is not on npm yet. Install it straight from GitHub with `npm install github:MuhammadAiez/bulkhead`, or clone the repo and import from `./src/index.js`.

```ts
import { Bulkhead, cliApproval } from "bulkhead";

const kernel = new Bulkhead({
  policy: {
    default: "deny",
    rules: [
      { tool: "fs.read", effect: "allow", when: [{ path: "path", within: "./workspace" }] },
      { tool: "email.send", effect: "allow", rate: { max: 5, windowMs: 60_000 } },
      { tool: "shell.*", effect: "deny", reason: "never" },
    ],
  },
  budget: { maxToolCalls: 50, maxUsd: 2, maxWallMs: 120_000 },
  approval: cliApproval(),
  canaries: ["CANARY-7c1e-not-a-real-secret"], // decoys: if one is ever sent out, the call is blocked
});

kernel.register({
  name: "web.fetch",
  description: "Fetch a URL",
  schema: { type: "object", props: { url: { type: "string", maxLen: 300 } } },
  taintsOutput: "web", // everything this returns is marked untrusted and scanned for injection
  handler: async ({ url }) => (await fetch(url)).text(),
});

const result = await kernel.call("web.fetch", { url: "https://example.com" });
// result.result is Tainted. Feed it to a privileged tool and Bulkhead asks a human, or denies if it looks like an injection.
```

Using Anthropic or OpenAI tool calling? Route the model's tool calls through the kernel:

```ts
import { anthropicTools, runAnthropicToolUses } from "bulkhead";
// client.messages.create({ tools: anthropicTools(kernel), ... })
const toolResults = await runAnthropicToolUses(kernel, response.content); // send back as the next user turn
```

`openaiTools` and `runOpenAIToolCalls` do the same for OpenAI-style tool calls. Untrusted results are wrapped in an `<untrusted>` envelope ("spotlighting") so the model is told to treat them as data. See [`examples/`](examples).

## What you get

| Guarantee | How |
|---|---|
| **Deny by default** | No matching rule means no execution. Most restrictive matching rule wins (deny > ask > allow). |
| **Immutable rules** | Policy is deep-frozen at construction. The agent can't edit its own cage. |
| **Taint tracking** | Untrusted data is wrapped in `Tainted`. A privileged tool fed tainted data is downgraded to *ask* (or *deny*). Taint only ever tightens a decision. |
| **Injection guard** | Untrusted data that looks like a prompt injection is flagged; privileged tools receiving it are denied by default. Heuristic, so treat it as one layer. |
| **Taint recovery** | A rolling-hash ledger remembers untrusted text. If a model copies a span of it into a plain argument, the copy is re-tainted. |
| **Secret redaction** | Keys, tokens and private keys are scrubbed from tool outputs and from the audit log. |
| **Canary tripwires** | Decoy strings that block a call and log the attempt if they ever appear in arguments. |
| **Hard budgets** | Tool calls, tokens, dollars, wall-clock time, recursion depth. Conservative defaults, so an unconfigured agent can't run away. |
| **Loop and rate limits** | Identical repeated calls are cut off; any rule can carry a sliding-window rate limit. |
| **Approvals fail closed** | Timeouts, errors, and anything other than a literal `true` all mean *no*. CLI and webhook handlers included. |
| **Strict validation** | Unknown arguments are rejected. `__proto__` smuggling is neutralized. `within` resolves `../` before checking. |
| **Tamper-evident audit** | Append-only SHA-256 hash chain. HMAC-signed checkpoints catch tail truncation. External anchors, live subscribers, disk-backed mode. `bulkhead verify` proves integrity. |
| **Dry run** | `kernel.explain(tool, args)` shows the decision without running anything. |
| **Policy tooling** | `bulkhead lint` and `bulkhead redteam` check a policy file for overly broad rules, risky regexes, and what an attack corpus can get through. |
| **No leaks** | Tool exceptions return a generic error to the agent. Details go to the audit log only. |
| **MCP-ready** | `serveMcp(kernel)` exposes the governed tools over MCP stdio. |

## CLI

```bash
bulkhead demo                                  # the attack walkthrough above
bulkhead verify audit.jsonl [--anchor <hash>]  # check a log's integrity, optionally against a stored head hash
bulkhead lint examples/policy.json             # static checks on a policy
bulkhead redteam examples/policy.json          # what would an attack corpus get past this policy?
```

## Policy cheat sheet

```ts
{ tool: "fs.*",  effect: "allow", when: [{ path: "path", within: "./ws" }] }                  // containment
{ tool: "http.*", effect: "ask",  when: [{ path: "url", matches: "^https://" }], rate: { max: 30, windowMs: 60_000 } }
{ tool: "db.write", effect: "deny", reason: "read-only agent" }
```

Conditions: `matches`, `startsWith`, `within`, `maxLen`, `oneOf`, and `not` to invert. Load untrusted JSON policies through `parsePolicy`, which rejects unknown keys and bad regexes.

## Docs

- [Architecture](docs/ARCHITECTURE.md): the pipeline and why each stage exists
- [Threat model](docs/THREAT-MODEL.md): what Bulkhead stops, and what it does not
- [Changelog](CHANGELOG.md) · [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md)

## Honest limits

Bulkhead is an **in-process policy kernel**, not an OS sandbox. It governs which tools an agent may call and with what arguments; it does not contain a tool that is itself dangerous, so run risky tools in a container or VM. Taint is explicit: you mark untrusted sources and Bulkhead propagates it through tool arguments. Injection detection and taint recovery are heuristics: a determined paraphrase can get past them, which is why privileged tools should also sit behind policy rules and approvals. See the [threat model](docs/THREAT-MODEL.md).

## Development

```bash
npm install
npm test        # 33 tests, adversarial and property-style
npm run demo
```

Contributions that keep it small, readable and fail-closed are very welcome. See [CONTRIBUTING.md](CONTRIBUTING.md). MIT licensed.
