// Diagnostic sampling only: no snapshots, forced GC, private handles or content.
import {getHeapStatistics} from "node:v8";

export function resourceSample(retained = {}) {
  const memory = process.memoryUsage();
  const heap = getHeapStatistics();
  const counts = {};
  for (const name of process.getActiveResourcesInfo()) counts[name] = (counts[name] ?? 0) + 1;
  return {
    schema: "cigar.node-resources.v1", pid: process.pid, runtime: process.version,
    monotonic_ms: performance.now(), memory_bytes: memory,
    heap: {used_heap_size: heap.used_heap_size, total_heap_size: heap.total_heap_size,
      total_physical_size: heap.total_physical_size, malloced_memory: heap.malloced_memory},
    active_resources: counts,
    harness: {tickets: retained.tickets ?? 0, contexts: retained.contexts ?? 0,
      rendered_bytes: retained.rendered_bytes ?? 0},
    // arrayBuffers is included in external; these fields must never be summed.
    array_buffers_included_in_external: true,
  };
}
