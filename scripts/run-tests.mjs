// Runs every compiled test file. Done in Node rather than the shell so it behaves the same on
// Windows, macOS, and Linux, and on Node 20 (which cannot glob inside `node --test`).
import { readdirSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { join } from "node:path";

const dir = new URL("../dist/test/", import.meta.url);
const files = readdirSync(dir)
  .filter((f) => f.endsWith(".test.js"))
  .sort()
  .map((f) => join("dist", "test", f));

if (files.length === 0) {
  console.error("no compiled test files found in dist/test");
  process.exit(1);
}

const result = spawnSync(process.execPath, ["--test", ...files], { stdio: "inherit" });
process.exit(result.status ?? 1);
