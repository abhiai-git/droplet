"""CEP: sliding/tumbling window aggregates over event streams."""
import time
from collections import deque
from .engine import _get

class Window:
    def __init__(self, seconds=300, maxlen=10000):
        self.seconds, self.events = seconds, deque(maxlen=maxlen)
    def add(self, event, ts=None):
        t=ts or time.time(); self.events.append((t, event)); self._prune(t)
    def _prune(self, now=None):
        cutoff = (now or time.time()) - self.seconds
        while self.events and self.events[0][0] < cutoff:
            self.events.popleft()
    def aggregate(self, field=None, now=None):
        self._prune(now)
        vals = [v for _, e in self.events if (v := _get(e, field)) is not None] if field else []
        return {"count": len(self.events), "sum": sum(vals) if vals else 0,
                "avg": (sum(vals)/len(vals)) if vals else 0,
                "min": min(vals) if vals else None, "max": max(vals) if vals else None}

_windows = {}
def ingest(name, event, seconds=300):
    w = _windows.setdefault(name, Window(seconds)); w.add(event)
    return w.aggregate(event.get("_agg_field") if isinstance(event, dict) else None)
def stats(name, field=None):
    w = _windows.get(name)
    return w.aggregate(field) if w else {"count": 0, "sum": 0, "avg": 0, "min": None, "max": None}
