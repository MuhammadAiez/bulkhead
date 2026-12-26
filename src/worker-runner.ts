// Entry point for isolated tool workers. Loaded by isolate.ts; not part of the public API.
import { getHeapStatistics } from "node:v8";
import { parentPort, workerData } from "node:worker_threads";

const { module: moduleUrl, args, memoryMb } = workerData as { module: string; args: unknown; memoryMb: number };
/** V8 adds a young generation (48 MB by default) on top of the cap. Anything well past that means the cap was ignored. */
const HEAP_SLACK_MB = 200;

(async () => {
  const limit = getHeapStatistics().heap_size_limit / 2 ** 20;
  if (limit > memoryMb + HEAP_SLACK_MB) throw new Error(`heap cap of ${memoryMb} MB is not in force (V8 reports ${Math.round(limit)} MB); is a heap size flag set?`);
  const mod = (await import(moduleUrl)) as { default?: unknown };
  if (typeof mod.default !== "function") throw new Error("worker module must default-export a function");
  const value: unknown = await (mod.default as (a: unknown) => unknown)(args);
  parentPort!.postMessage({ ok: true, value });
})().catch((e: unknown) => {
  parentPort!.postMessage({ ok: false, message: e instanceof Error ? e.message : "unknown" });
});
