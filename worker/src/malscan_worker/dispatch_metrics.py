"""Dispatch-local observations shared by the runner and concurrent stages."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from time import perf_counter_ns

Operations = dict[str, dict[str, int]]
_operations: ContextVar[Operations | None] = ContextVar("dispatch_operations", default=None)


@contextmanager
def collect() -> Iterator[Operations]:
    """Start fresh for every dispatch, including a password resume."""
    operations: Operations = {}
    token = _operations.set(operations)
    try:
        yield operations
    finally:
        _operations.reset(token)


def collecting() -> bool:
    return _operations.get() is not None


def record_duration(name: str, elapsed_ns: int) -> None:
    operations = _operations.get()
    if operations is not None:
        row = operations.setdefault(name, {"count": 0, "total_us": 0})
        row["count"] += 1
        row["total_us"] += elapsed_ns // 1000


@contextmanager
def measure(name: str) -> Iterator[None]:
    """Count attempts, including time spent in failed or cancelled operations."""
    if not collecting():
        yield
        return
    start = perf_counter_ns()
    try:
        yield
    finally:
        record_duration(name, perf_counter_ns() - start)
