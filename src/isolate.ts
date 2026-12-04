import { Worker } from "node:worker_threads";
import { pathToFileURL } from "node:url";
import { isAbsolute, resolve } from "node:path";

export interface WorkerSpec {
  /** Absolute path (or file:// URL) to an ES module whose default export is `(args) => result`. */
  module: string;
  /** Heap cap for the worker, in MB. Default 256. Exceeding it fails the call, not the process. */
  memoryMb?: number;
}

const DEFAULT_MEMORY_MB = 256;

/**
 * Run a tool in a worker thread. Unlike an in-process handler, a worker can be terminated while it
 * is stuck in a synchronous loop, which is what makes timeouts real for CPU-bound tools.
 * Arguments and results cross the boundary by structured clone, so nothing live is shared.
 * Workers do not get `ctx.charge` or `ctx.signal`: they are pure functions of their arguments.
 */
export function runIsolated(spec: WorkerSpec, args: unknown, signal: AbortSignal): Promise<unknown> {
  const href = spec.module.startsWith("file:") ? spec.module : pathToFileURL(isAbsolute(spec.module) ? spec.module : resolve(spec.module)).href;
  const runner = new URL("./worker-runner.js", import.meta.url);
  return new Promise<unknown>((res, rej) => {
    let settled = false;
    let worker: Worker;
    const finish = (fn: () => void) => {
      if (settled) return;
      settled = true;
      signal.removeEventListener("abort", onAbort);
      void worker?.terminate();
      fn();
    };
    const onAbort = () => finish(() => rej(new Error("aborted")));
    if (signal.aborted) return onAbort();
    signal.addEventListener("abort", onAbort, { once: true });
    try {
      worker = new Worker(runner, {
        workerData: { module: href, args: structuredClone(args) },
        resourceLimits: { maxOldGenerationSizeMb: spec.memoryMb ?? DEFAULT_MEMORY_MB },
      });
    } catch (e) {
      return finish(() => rej(e));
    }
    worker.on("message", (m: { ok: boolean; value?: unknown; message?: string }) => finish(() => (m.ok ? res(m.value) : rej(new Error(m.message ?? "worker failed")))));
    worker.on("error", (e) => finish(() => rej(e)));
    worker.on("exit", (code) => finish(() => rej(new Error(`worker exited with code ${code}`))));
  });
}
