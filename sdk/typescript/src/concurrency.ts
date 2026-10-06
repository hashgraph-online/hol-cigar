import {LocalBrokerError} from "./broker.js";

/** Ordered lazy mapping with at most `concurrency` running/retained jobs.
 * One in-flight job is the starting recommendation. Tasks own their deadlines
 * and cancellation; the helper never retries and drains started jobs on exit. */
export async function* boundedMap<T, R>(items: Iterable<T> | AsyncIterable<T>,
  task: (item: T) => R | Promise<R>, concurrency = 1): AsyncGenerator<R> {
  if (!Number.isInteger(concurrency) || concurrency < 1 || concurrency > 128) {
    throw new LocalBrokerError("InvalidInput");
  }
  type Outcome = {ok: true; value: R} | {ok: false; error: unknown};
  const pending: Promise<Outcome>[] = [];
  const next = async (): Promise<R> => {
    const result = await pending.shift()!;
    if (!result.ok) throw result.error;
    return result.value;
  };
  try {
    for await (const item of items) {
      pending.push(Promise.resolve().then(() => task(item)).then(
        value => ({ok: true, value} as const), error => ({ok: false, error} as const)));
      if (pending.length === concurrency) yield await next();
    }
    while (pending.length) yield await next();
  } finally {
    // Started jobs may have unknown external outcomes. Do not abandon/retry them.
    await Promise.all(pending);
  }
}
