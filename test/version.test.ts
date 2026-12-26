import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { VERSION } from "../src/index.js";

const read = (f: string) => readFileSync(new URL(`../../${f}`, import.meta.url), "utf8");

test("version: package.json, the lockfile, the code, the changelog and the README agree", () => {
  const pkg = JSON.parse(read("package.json"));
  assert.equal(pkg.version, VERSION);
  assert.equal(JSON.parse(read("package-lock.json")).version, VERSION);
  assert.match(read("CHANGELOG.md"), new RegExp(`^## ${VERSION.replaceAll(".", "\\.")}$`, "m"));
  for (const m of read("README.md").matchAll(/@muhammadaiez\/bulkhead@([\d.]+\d)/g)) assert.equal(m[1], VERSION);
});

test("cli: --version prints it, --help succeeds, an unknown command fails", () => {
  const cli = fileURLToPath(new URL("../src/cli.js", import.meta.url));
  const run = (...a: string[]) => execFileSync(process.execPath, [cli, ...a], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
  assert.equal(run("--version").trim(), VERSION);
  assert.match(run("--help"), /wrap/);
  assert.throws(() => run("wrpa"));
});
