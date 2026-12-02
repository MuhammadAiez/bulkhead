// Run: node dist/examples/mcp-server.js   (speaks MCP over stdio)
import { Bulkhead, serveMcp, webhookApproval } from "../src/index.js";

const kernel = new Bulkhead({
  policy: { rules: [{ tool: "time.now", effect: "allow" }] },
  budget: { maxToolCalls: 100 },
  // stdin carries the protocol, so use a webhook (or leave the default: "ask" decisions are denied).
  approval: process.env.APPROVAL_URL ? webhookApproval(process.env.APPROVAL_URL) : undefined,
});
kernel.register({
  name: "time.now",
  description: "Current UTC time",
  schema: { type: "object", props: {} },
  handler: () => new Date().toISOString(),
});
serveMcp(kernel);
