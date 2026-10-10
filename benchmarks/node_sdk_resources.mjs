// Explicit diagnostic snapshots; never inspect private SDK fields or handles.
import {resourceSample} from "./node_resources.mjs";

export function sdkResourceSample(client) {
  const transport_ownership = {status:"unobserved",sockets:null,listeners:null,timers:null};
  const base = {schema:"cigar.sdk-resource-diagnostic.v1",transport_ownership};
  if (typeof client?.diagnostics !== "function") {
    return {...base,status:"unavailable",pending:null,max_pending:null,cleanup_failures:null};
  }
  const value=client.diagnostics();
  if (value?.schema!=="cigar.client-lifecycle.v1" ||
      ![value.pending,value.max_pending,value.cleanup_failures].every(Number.isSafeInteger) ||
      value.pending<0 || value.max_pending<1 || value.pending>value.max_pending || value.cleanup_failures<0) {
    throw new Error("InvalidSdkLifecycleDiagnostics");
  }
  // Select counters only. SDK replies may contain additional fields; do not
  // retain error text, credentials, tickets, contexts, or arbitrary properties.
  return {...base,status:"observed",pending:value.pending,max_pending:value.max_pending,
    cleanup_failures:value.cleanup_failures};
}

export function nodeResourceDiagnostic(client, retained) {
  return {status:"ok",resources:resourceSample(retained),sdk:sdkResourceSample(client)};
}
