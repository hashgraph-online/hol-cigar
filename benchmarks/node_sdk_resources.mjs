// Explicit diagnostic snapshots; never inspect private SDK fields or handles.
import {resourceSample} from "./node_resources.mjs";

export const TRANSPORT_PROFILE="cigar.mixed-memory.transport-observed.v1";
const kinds=["sockets","timers","abort_listeners","event_handlers","write_callbacks"];
function counts(value) {
  if (value===null || typeof value!=="object" || Array.isArray(value) ||
      Object.keys(value).length!==kinds.length ||
      !kinds.every(k=>Number.isSafeInteger(value[k]) && value[k]>=0))
    throw new Error("InvalidSdkTransportCounters");
  return Object.fromEntries(kinds.map(k=>[k,value[k]]));
}
export function transportResourceSample(client) {
  if (typeof client?.transportDiagnostics!=="function") throw new Error("SdkTransportDiagnosticsRequired");
  const v=client.transportDiagnostics();
  if (v?.schema!=="cigar.client-transport-ownership.v1" || v.enabled!==true ||
      v.scope!=="individual_client_registered_resources" || typeof v.coverage_complete!=="boolean" ||
      typeof v.saturated!=="boolean" || !Number.isSafeInteger(v.omitted_socket_observations) ||
      v.omitted_socket_observations<0) throw new Error("InvalidSdkTransportDiagnostics");
  const tracked_active=counts(v.tracked_active),tracked_peak=counts(v.tracked_peak);
  if (!kinds.every(k=>tracked_active[k]<=tracked_peak[k])) throw new Error("InvalidSdkTransportPeak");
  let active=null,peak=null;
  if (v.coverage_complete) {
    active=counts(v.active);peak=counts(v.peak);
    if (v.saturated || v.omitted_socket_observations!==0 ||
        !kinds.every(k=>active[k]===tracked_active[k] && peak[k]===tracked_peak[k]))
      throw new Error("InvalidSdkTransportCoverage");
  } else if (v.active!==null || v.peak!==null || (!v.saturated && v.omitted_socket_observations===0)) {
    throw new Error("InvalidSdkTransportCoverage");
  }
  return {schema:v.schema,enabled:true,scope:v.scope,coverage_complete:v.coverage_complete,
    saturated:v.saturated,omitted_socket_observations:v.omitted_socket_observations,
    active,peak,tracked_active,tracked_peak};
}
export function sdkResourceSample(client, profile=null) {
  if (profile!==null && profile!==TRANSPORT_PROFILE) throw new Error("InvalidSdkResourceProfile");
  const transport_ownership = {status:"unobserved",sockets:null,listeners:null,timers:null};
  const base = {schema:"cigar.sdk-resource-diagnostic.v1",transport_ownership};
  if (typeof client?.diagnostics !== "function") {
    if (profile!==null) throw new Error("SdkLifecycleDiagnosticsRequired");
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
  const result={...base,status:"observed",pending:value.pending,max_pending:value.max_pending,
    cleanup_failures:value.cleanup_failures};
  if (profile===TRANSPORT_PROFILE) {
    result.schema="cigar.sdk-resource-diagnostic.v2";
    result.transport_ownership=transportResourceSample(client);
  }
  return result;
}

export function nodeResourceDiagnostic(client, retained, profile=null) {
  return {status:"ok",resources:resourceSample(retained),sdk:sdkResourceSample(client,profile)};
}
