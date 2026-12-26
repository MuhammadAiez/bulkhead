// Packs Bulkhead, installs the tarball into an empty folder, and uses it the way a new user would.
// Catches files missing from the package, which tests run inside the repo cannot see.
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const repo = fileURLToPath(new URL("..", import.meta.url));
const pkg = JSON.parse(readFileSync(join(repo, "package.json"), "utf8"));
const dir = mkdtempSync(join(tmpdir(), "bulkhead-pack-"));
const shell = process.platform === "win32"; // npm and npx are .cmd files there
// Under `npm publish --dry-run`, npm passes dry-run on to nested commands, and nothing would be packed.
const env = { ...process.env, npm_config_dry_run: "false" };
const run = (cmd, args, cwd = dir) => execFileSync(cmd, args, { cwd, env, encoding: "utf8", shell, stdio: ["ignore", "pipe", "inherit"] });
const check = (what, ok) => {
  if (!ok) throw new Error(`package check failed: ${what}`);
  console.log(`ok  ${what}`);
};

try {
  const [packed] = JSON.parse(run("npm", ["pack", "--json", "--ignore-scripts", "--pack-destination", dir], repo));
  const files = packed.files.map((f) => f.path);
  check(`packed ${files.length} files, ${Math.round(packed.size / 1024)} kB`, files.length > 0);
  check("no tests, sources or secrets in the package", !files.some((f) => /(^|\/)(test|node_modules)\/|\.env|(?<!\.d)\.ts$/.test(f)));
  writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "consumer", private: true, type: "module" }));
  run("npm", ["install", "--no-audit", "--no-fund", "--ignore-scripts", join(dir, packed.filename)]);
  const installed = JSON.parse(run("npm", ["ls", "--all", "--json"]));
  check("installs with no other packages", Object.keys(installed.dependencies).length === 1 && !installed.dependencies[pkg.name].dependencies);
  check("bulkhead --version", run("npx", ["--no-install", "bulkhead", "--version"]).trim() === pkg.version);
  run("npx", ["--no-install", "bulkhead", "demo"]);
  check("bulkhead demo", true);
  const demo = run("npx", ["--no-install", "bulkhead", "demo-mcp"]);
  check("bulkhead demo-mcp blocks all three attacks", demo.match(/BLOCKED/g)?.length === 3);
  writeFileSync(join(dir, "use.js"), `import { Bulkhead, McpGateway, runIsolated } from "${pkg.name}";
const k = new Bulkhead({ policy: { rules: [] } }).register({ name: "a", description: "", schema: { type: "object", props: {} }, handler: () => 1 });
console.log((await k.call("a", {})).error.code, typeof McpGateway, typeof runIsolated);`);
  check("import works and denies by default", run("node", ["use.js"]).trim() === "POLICY_DENIED function function");
} finally {
  rmSync(dir, { recursive: true, force: true });
}
