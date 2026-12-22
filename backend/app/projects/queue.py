"""Redis-backed reliable FIFO job queue for FlagLens Cloud Milestone 2."""

from __future__ import annotations

import logging
import os
from typing import Any

import redis
from redis.exceptions import RedisError

logger = logging.getLogger(__name__)

DEFAULT_REDIS_URL = "redis://127.0.0.1:6379/0"
PENDING_QUEUE_KEY = "flaglens:queue:analyze"
PROCESSING_QUEUE_KEY = "flaglens:queue:processing"


class QueueUnavailableError(RuntimeError):
    """Raised when Redis cannot be reached or durable queue submission fails."""


def default_redis_url() -> str:
    configured = os.environ.get("FLAGLENS_REDIS_URL", "").strip()
    return configured or DEFAULT_REDIS_URL


class RedisAnalysisQueue:
    """Thin durable Redis queue wrapper using RPUSH + BLMOVE/LREM."""

    def __init__(
        self,
        redis_url: str | None = None,
        *,
        client: Any = None,
        pending_key: str = PENDING_QUEUE_KEY,
        processing_key: str = PROCESSING_QUEUE_KEY,
        socket_timeout: float = 5.0,
    ) -> None:
        self.redis_url = redis_url or default_redis_url()
        self.pending_key = pending_key
        self.processing_key = processing_key
        self.socket_timeout = float(socket_timeout)
        self._client = client

    @property
    def client(self) -> Any:
        if self._client is None:
            self._client = redis.Redis.from_url(
                self.redis_url,
                decode_responses=True,
                socket_connect_timeout=self.socket_timeout,
                socket_timeout=self.socket_timeout,
            )
        return self._client

    def ping(self) -> bool:
        try:
            return bool(self.client.ping())
        except (RedisError, OSError, TimeoutError) as exc:
            raise QueueUnavailableError("Analysis queue is currently unavailable.") from exc

    def enqueue(self, job_id: str) -> int:
        try:
            if not self.client.ping():
                raise QueueUnavailableError("Analysis queue ping failed.")
            depth = int(self.client.rpush(self.pending_key, job_id))
            return depth
        except QueueUnavailableError:
            raise
        except (RedisError, OSError, TimeoutError) as exc:
            raise QueueUnavailableError("Failed to enqueue job in Redis.") from exc

    def dequeue(self, *, timeout_seconds: float = 1.0) -> str | None:
        try:
            # Move atomically from pending head to processing tail so worker crashes don't drop messages.
            item = self.client.blmove(
                self.pending_key,
                self.processing_key,
                timeout=max(0.1, float(timeout_seconds)),
                src="LEFT",
                dest="RIGHT",
            )
            return str(item) if item else None
        except (RedisError, OSError, TimeoutError) as exc:
            raise QueueUnavailableError("Failed to dequeue job from Redis.") from exc

    def ack(self, job_id: str) -> int:
        try:
            return int(self.client.lrem(self.processing_key, 0, job_id))
        except (RedisError, OSError, TimeoutError) as exc:
            raise QueueUnavailableError("Failed to acknowledge processed job in Redis.") from exc

    def list_processing(self) -> list[str]:
        try:
            return [str(x) for x in self.client.lrange(self.processing_key, 0, -1)]
        except (RedisError, OSError, TimeoutError) as exc:
            raise QueueUnavailableError("Failed to inspect processing queue in Redis.") from exc
