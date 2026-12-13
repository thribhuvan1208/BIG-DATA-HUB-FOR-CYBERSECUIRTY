from collections import deque
from hashlib import sha256
import hmac
import json
from time import monotonic
from typing import Any


class EndpointCollector:
    """Small endpoint-side buffer; heavy normalization remains central."""

    def __init__(self, endpoint_id: str, secret: bytes, max_queue: int = 1000):
        self.endpoint_id = endpoint_id
        self.secret = secret
        self.queue: deque[dict[str, Any]] = deque(maxlen=max_queue)
        self.started = monotonic()
        self.accepted = 0
        self.dropped = 0

    def sign(self, payload: dict[str, Any]) -> str:
        body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hmac.new(self.secret, body, sha256).hexdigest()

    def enqueue(self, payload: dict[str, Any], signature: str) -> bool:
        if not hmac.compare_digest(self.sign(payload), signature):
            return False
        if len(self.queue) == self.queue.maxlen:
            self.dropped += 1
        self.queue.append(payload)
        self.accepted += 1
        return True

    def drain(self, limit: int = 100) -> list[dict[str, Any]]:
        events = []
        for _ in range(min(limit, len(self.queue))):
            events.append(self.queue.popleft())
        return events

    def heartbeat(self) -> dict[str, Any]:
        return {"endpoint": self.endpoint_id, "status": "HEALTHY", "queue_depth": len(self.queue), "accepted": self.accepted, "dropped": self.dropped, "uptime_seconds": round(monotonic() - self.started, 3)}
