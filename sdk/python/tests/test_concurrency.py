import threading

import pytest

from cigar_sdk.concurrency import bounded_map


def test_bounded_map_preserves_order_and_lazy_admission():
    pulled = []
    barrier = threading.Barrier(4)

    def source():
        for value in range(100):
            pulled.append(value)
            yield value

    def task(value):
        if value < 4:
            barrier.wait(timeout=5)
        return value * 2

    results = bounded_map(source(), task, 4)
    assert next(results) == 0
    assert len(pulled) == 4
    assert list(results) == list(range(2, 200, 2))


def test_failure_stops_admission_and_drains_started_work():
    pulled = []
    completed = []
    barrier = threading.Barrier(4)
    primary = RuntimeError("task failure")

    def source():
        for value in range(100):
            pulled.append(value)
            yield value

    def task(value):
        barrier.wait(timeout=5)
        completed.append(value)
        if value == 0:
            raise primary
        return value

    with pytest.raises(RuntimeError) as caught:
        next(bounded_map(source(), task, 4))
    assert caught.value is primary
    assert len(pulled) == 4 and sorted(completed) == list(range(4))
