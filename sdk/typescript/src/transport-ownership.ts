import type { Socket } from "node:net";

type Kind = "sockets" | "timers" | "abort_listeners" | "event_handlers" | "write_callbacks";
type Counts = Record<Kind, number>;
const empty = (): Counts => ({sockets:0,timers:0,abort_listeners:0,event_handlers:0,write_callbacks:0});

/** Per-client scalar accounting. Tokens capture only this ledger; no resource history is retained. */
export class TransportOwnership {
  readonly #active = empty();
  readonly #peak = empty();
  #omitted = 0;
  #complete = true;
  #saturated = false;
  constructor(readonly limit = 128) {
    if (!Number.isInteger(limit) || limit < 1 || limit > 128) throw new RangeError("InvalidInput");
  }
  token(kind: Kind): () => void {
    if (this.#active[kind] === Number.MAX_SAFE_INTEGER) {
      this.#saturated = true;
      this.#complete = false;
      return () => undefined;
    }
    this.#active[kind]++;
    this.#peak[kind] = Math.max(this.#peak[kind],this.#active[kind]);
    let active = true;
    return () => {if (active) {active=false;this.#active[kind]--;}};
  }
  observe(socket: Socket): boolean {
    if (this.#active.sockets >= this.limit) {
      this.#complete = false;
      if (this.#omitted < Number.MAX_SAFE_INTEGER) this.#omitted++;
      else this.#saturated = true;
      return false;
    }
    const releaseSocket = this.token("sockets");
    const releaseHandler = this.token("event_handlers");
    socket.once("close",() => {releaseHandler();releaseSocket();});
    return true;
  }
  snapshot(): Readonly<{schema:"cigar.client-transport-ownership.v1";enabled:true;
    scope:"individual_client_registered_resources";coverage_complete:boolean;saturated:boolean;
    omitted_socket_observations:number;active:Counts|null;peak:Counts|null;tracked_active:Counts;tracked_peak:Counts}> {
    return {schema:"cigar.client-transport-ownership.v1",enabled:true,
      scope:"individual_client_registered_resources",coverage_complete:this.#complete,saturated:this.#saturated,
      omitted_socket_observations:this.#omitted,active:this.#complete?{...this.#active}:null,
      peak:this.#complete?{...this.#peak}:null,tracked_active:{...this.#active},tracked_peak:{...this.#peak}};
  }
}
