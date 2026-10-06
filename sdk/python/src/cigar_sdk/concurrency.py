"""Lazy bounded application work. No retries or unbounded executor admission."""

from collections import deque
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import Future, ThreadPoolExecutor

from cigar_sdk.broker import LocalBrokerError


def bounded_map[T, R](items: Iterable[T], task: Callable[[T], R], concurrency: int = 1) -> Iterator[R]:
    """Yield ordered results with at most concurrency started/retained jobs.

    Tasks own deadlines/cancellation. Closing the iterator waits for started jobs;
    it does not prove a mutation was undone. Start with one in-flight job per agent.
    """
    if type(concurrency) is not int or not 1 <= concurrency <= 128:
        raise LocalBrokerError("InvalidInput")
    pending: deque[Future[R]] = deque()
    with ThreadPoolExecutor(max_workers=concurrency) as executor:
        try:
            for item in items:
                pending.append(executor.submit(task, item))
                if len(pending) == concurrency:
                    yield pending.popleft().result()
            while pending:
                yield pending.popleft().result()
        finally:
            # Executor shutdown waits for already started work; never retry it.
            for future in pending:
                future.cancel()
