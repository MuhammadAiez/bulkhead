// Same idea for OpenAI-style tool calls. Runs offline with a stand-in response.
import { Bulkhead, openaiTools, runOpenAIToolCalls } from "../src/index.js";

const kernel = new Bulkhead({ policy: { rules: [{ tool: "time.now", effect: "allow" }] } });
kernel.register({ name: "time.now", description: "Current UTC time", schema: { type: "object", props: {} }, handler: () => new Date().toISOString() });

console.log("tools:", JSON.stringify(openaiTools(kernel).map((t) => t.function.name)));
const toolCalls = [{ id: "call_1", function: { name: "time__now", arguments: "{}" } }];
console.log(await runOpenAIToolCalls(kernel, toolCalls)); // -> [{ role: "tool", tool_call_id, content }]
