import assert from "node:assert/strict";
import test from "node:test";
import {LocalBrokerError, LocalContextBroker} from "../broker.js";
import {WorkerChannel} from "../local-worker.js";

for (const refused of [false, true]) {
  test(`decoded ${refused ? "refusal" : "completion"} survives host shutdown`, {timeout: 15_000}, async () => {
    const broker = await LocalContextBroker.create("root-lifecycle-outcome",
      process.env.CIGAR_TEST_WORKER ? {workerPath: process.env.CIGAR_TEST_WORKER} : {});
    const epoch = broker.capabilities().epoch;
    const original = WorkerChannel.prototype.call;
    let decoded = 0;
    WorkerChannel.prototype.call = async function<T>(command: Record<string, unknown>): Promise<T> {
      try { return await original.call(this, command) as T; }
      finally {
        // The actual native response has already been decoded and settled.
        // Close at the boundary before the public broker wrapper resumes.
        decoded++;
        await broker.close();
      }
    };
    try {
      if (refused) {
        await assert.rejects(broker.replaceSource("docs", {epoch, version: "999"}, [], {
          authority: "root-fixture", upstream_revision: "one", observed_at_ms: 1,
          valid_until_ms: null, origin: "host", derived_from: [],
        }), error => error instanceof LocalBrokerError && error.code === "Conflict" && error.dispatched === true);
      } else {
        assert.deepEqual(await broker.sourceRevision("docs"), {epoch, version: "0"});
      }
      assert.equal(decoded, 1);
    } finally {
      WorkerChannel.prototype.call = original;
      await broker.close();
    }
    await assert.rejects(broker.sourceRevision("docs"),
      error => error instanceof LocalBrokerError && error.code === "Closed" && error.dispatched === false);
    assert.equal(decoded, 1);
  });
}
