// Shows where Bulkhead sits in a tool-calling loop. No SDK import, so it runs offline:
// `messages` stands in for the response you would get from the Anthropic Messages API.
import { Bulkhead, anthropicTools, runAnthropicToolUses } from "../src/index.js";

const kernel = new Bulkhead({ policy: { rules: [{ tool: "web.fetch", effect: "allow" }] } });
kernel.register({
  name: "web.fetch",
  description: "Fetch a URL",
  schema: { type: "object", props: { url: { type: "string", maxLen: 300 } } },
  taintsOutput: "web",
  handler: ({ url }: { url: string }) => `<html>pretend page for ${url}</html>`,
});

// 1. Advertise the governed tools:  client.messages.create({ tools: anthropicTools(kernel), ... })
console.log("tools:", JSON.stringify(anthropicTools(kernel).map((t) => t.name)));

// 2. The model answers with tool_use blocks. Run them through the kernel instead of your own tools:
const assistantContent = [{ type: "tool_use", id: "toolu_1", name: "web__fetch", input: { url: "https://example.com" } }];
const toolResults = await runAnthropicToolUses(kernel, assistantContent);

// 3. Send `toolResults` back as the next user message. Untrusted output arrives spotlighted:
console.log(toolResults[0]?.content);
