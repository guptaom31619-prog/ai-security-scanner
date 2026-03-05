from __future__ import annotations

import os

import redis

_QUEUE_KEY = "scan_queue"

_client: redis.Redis = redis.Redis(
    host=os.environ.get("REDIS_HOST", "localhost"),
    port=int(os.environ.get("REDIS_PORT", 6379)),
    decode_responses=True,
)


def enqueue_endpoint(endpoint: str) -> None:
    """Push an endpoint onto the right end of the scan queue."""
    _client.rpush(_QUEUE_KEY, endpoint)


def dequeue_endpoint() -> str | None:
    """
    Pop an endpoint from the left end of the scan queue.
    Returns None if the queue is empty.
    """
    return _client.lpop(_QUEUE_KEY)


def queue_length() -> int:
    """Return the current number of items in the scan queue."""
    return _client.llen(_QUEUE_KEY)


def clear_queue() -> None:
    """Flush all pending endpoints from the scan queue."""
    _client.delete(_QUEUE_KEY)
