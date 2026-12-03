import { fileURLToPath } from "node:url";
import { resolve } from "node:path";
import { resolveLocalWorker } from "../local-runtime.js";
import { executeStoreWorker, runStoreCommand } from "../store-tools.js";

// Node executes the fixture file directly, preserving the real pipes, deadline and child handle.
export const fixtureIO = {
  resolve: resolveLocalWorker,
  execute: (script: string, frame: Buffer, timeout: number) =>
    executeStoreWorker(process.execPath, frame, timeout, script),
};

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = await runStoreCommand(process.argv.slice(2), fixtureIO);
}
