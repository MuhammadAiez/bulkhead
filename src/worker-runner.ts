// Entry point for isolated tool workers. Loaded by isolate.ts; not part of the public API.
import { parentPort, workerData } from "node:worker_threads";

const { module: moduleUrl, args } = workerData as { module: string; args: unknown };

(async () => {
  const mod = (await import(moduleUrl)) as { default?: unknown };
  if (typeof mod.default !== "function") throw new Error("worker module must default-export a function");
  const value: unknown = await (mod.default as (a: unknown) => unknown)(args);
  parentPort!.postMessage({ ok: true, value });
})().catch((e: unknown) => {
  parentPort!.postMessage({ ok: false, message: e instanceof Error ? e.message : "unknown" });
});
