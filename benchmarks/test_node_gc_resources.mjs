import test from "node:test";
import assert from "node:assert/strict";
import {constants} from "node:perf_hooks";
import {NaturalGcDiagnostics} from "./node_gc_resources.mjs";

test("natural GC aggregate retains only last major with explicit asynchronous caveat", () => {
  const observer = new NaturalGcDiagnostics(false);
  observer.accept([{startTime: 0, duration: 2, detail: {kind: constants.NODE_PERFORMANCE_GC_MAJOR, flags: 0}},
    {startTime: 0, duration: 1, detail: {kind: constants.NODE_PERFORMANCE_GC_MINOR, flags: 0}}]);
  const result = observer.snapshot();
  assert.equal(result.entries, 2);
  assert.equal(result.major, 1);
  assert.equal(result.minor, 1);
  assert.equal(result.forced, 0);
  assert.equal(result.duration_ms, 3);
  assert.equal(result.notification_snapshot_is_gc_boundary, false);
  assert.equal(result.observer_internal_queue_bound_proven, false);
  assert.ok(result.last_major.notification_lag_ms >= 0);
  result.last_major.memory_bytes.heapUsed = -1;
  assert.ok(observer.snapshot().last_major.memory_bytes.heapUsed > 0);
  observer.close();
});
test("oversized notification closes capture without processing event history", () => {
  const observer = new NaturalGcDiagnostics(false);
  observer.accept(new Array(4097));
  observer.accept([{startTime: 0, duration: 1, detail: {kind: constants.NODE_PERFORMANCE_GC_MAJOR}}]);
  assert.equal(observer.snapshot().entries, 0);
  assert.equal(observer.snapshot().oversized_batches, 1);
  assert.equal(observer.snapshot().observer_closed, true);
});
test("actual public observer installs and disconnects without requesting GC", () => {
  const observer = new NaturalGcDiagnostics();
  const result = observer.snapshot();
  assert.ok(result.spaces.length > 0 && result.spaces.length <= 32);
  assert.ok(result.spaces.every(space => Number.isFinite(space.used_bytes)));
  observer.close();
  observer.close();
  assert.equal(observer.snapshot().observer_closed, true);
});
