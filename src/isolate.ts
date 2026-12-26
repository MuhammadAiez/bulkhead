import { setFlagsFromString } from "node:v8";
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
 * V8 lets a process-wide --max-old-space-size (often set in NODE_OPTIONS) override a worker's own heap cap.
 * Clear it while workers start, then put it back. The main thread is unaffected: its heap is already sized.
 */
const globalHeapMb = [...(process.env.NODE_OPTIONS ?? "").split(/\s+/), ...process.execArgv].map((o) => /^--max[-_]old[-_]space[-_]size=(\d+)$/.exec(o)?.[1]).filter(Boolean).at(-1);
let starting = 0;
function liftGlobalHeapFlag(): () => void {
  if (!globalHeapMb) return () => {};
  if (starting++ === 0) setFlagsFromString("--max-old-space-size=0");
  let done = false;
  return () => {
    if (done) return;
    done = true;
    if (--starting === 0) setFlagsFromString(`--max-old-space-size=${globalHeapMb}`);
  };
}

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
    let restore = () => {};
    const finish = (fn: () => void) => {
      if (settled) return;
      settled = true;
      restore();
      signal.removeEventListener("abort", onAbort);
      void worker?.terminate();
      fn();
    };
    const onAbort = () => finish(() => rej(new Error("aborted")));
    if (signal.aborted) return onAbort();
    signal.addEventListener("abort", onAbort, { once: true });
    const memoryMb = spec.memoryMb ?? DEFAULT_MEMORY_MB;
    try {
      restore = liftGlobalHeapFlag();
      worker = new Worker(runner, {
        workerData: { module: href, args: structuredClone(args), memoryMb },
        resourceLimits: { maxOldGenerationSizeMb: memoryMb },
      });
      worker.once("online", () => restore());
    } catch (e) {
      return finish(() => rej(e));
    }
    worker.on("message", (m: { ok: boolean; value?: unknown; message?: string }) => finish(() => (m.ok ? res(m.value) : rej(new Error(m.message ?? "worker failed")))));
    worker.on("error", (e) => finish(() => rej(e)));
    worker.on("exit", (code) => finish(() => rej(new Error(`worker exited with code ${code}`))));
  });
}
