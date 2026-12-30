// Optional diagnostic observer; never requests GC or retains individual entries.
import {PerformanceObserver, constants, performance} from "node:perf_hooks";
import {getHeapSpaceStatistics} from "node:v8";

const LIMIT = Number.MAX_SAFE_INTEGER;
function add(value, increment) { return Math.min(LIMIT, value + increment); }
export function heapSpaces() {
  return getHeapSpaceStatistics().slice(0, 32).map(space => ({
    name: space.space_name.slice(0, 64), size_bytes: space.space_size,
    used_bytes: space.space_used_size, available_bytes: space.space_available_size,
    physical_bytes: space.physical_space_size,
  }));
}
export class NaturalGcDiagnostics {
  #observer;
  #closed = false;
  #state = {entries: 0, major: 0, minor: 0, incremental: 0, weak: 0, other: 0,
    forced: 0, duration_ms: 0, oversized_batches: 0, last_major: null};
  constructor(observe = true) {
    if (observe) {
      this.#observer = new PerformanceObserver(list => this.accept(list.getEntries()));
      this.#observer.observe({entryTypes: ["gc"]});
    }
  }
  accept(entries) {
    if (this.#closed) return;
    // Observer internals are Node-owned; this only bounds application processing.
    if (entries.length > 4096) {
      this.#state.oversized_batches = add(this.#state.oversized_batches, 1);
      this.close();
      return;
    }
    for (const entry of entries) {
      const kind = entry.detail?.kind;
      const category = kind === constants.NODE_PERFORMANCE_GC_MAJOR ? "major"
        : kind === constants.NODE_PERFORMANCE_GC_MINOR ? "minor"
        : kind === constants.NODE_PERFORMANCE_GC_INCREMENTAL ? "incremental"
        : kind === constants.NODE_PERFORMANCE_GC_WEAKCB ? "weak" : "other";
      this.#state.entries = add(this.#state.entries, 1);
      this.#state[category] = add(this.#state[category], 1);
      const duration = Number.isFinite(entry.duration) && entry.duration >= 0 ? entry.duration : 0;
      this.#state.duration_ms = add(this.#state.duration_ms, duration);
      if ((entry.detail?.flags & constants.NODE_PERFORMANCE_GC_FLAGS_FORCED) !== 0)
        this.#state.forced = add(this.#state.forced, 1);
      if (category === "major") {
        const observed = performance.now();
        this.#state.last_major = {event_end_ms: entry.startTime + duration,
          observed_ms: observed, notification_lag_ms: Math.max(0, observed - entry.startTime - duration),
          memory_bytes: process.memoryUsage(), spaces: heapSpaces()};
      }
    }
  }
  snapshot() {
    return structuredClone({schema: "cigar.node-natural-gc.v1", ...this.#state,
      observer_closed: this.#closed, spaces: heapSpaces(),
      notification_snapshot_is_gc_boundary: false, observer_internal_queue_bound_proven: false});
  }
  close() { this.#closed = true; this.#observer?.disconnect(); }
}
