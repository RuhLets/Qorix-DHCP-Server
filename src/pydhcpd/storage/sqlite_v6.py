"""SQLite tabanlı DHCPv6 kira deposu (IPv4 ile aynı veritabanında ayrı 'leases_v6' tablosu)."""
from __future__ import annotations

import sqlite3
import threading
import time
from dataclasses import asdict, dataclass, fields
from ipaddress import IPv6Address
from pathlib import Path

from .models import LeaseState
from .sqlite import harden_connection

_SCHEMA_V6 = """
CREATE TABLE IF NOT EXISTS leases_v6 (
    ip        TEXT PRIMARY KEY,
    scope     TEXT NOT NULL,
    duid      TEXT NOT NULL,
    iaid      INTEGER NOT NULL,
    hostname  TEXT,
    state     TEXT NOT NULL,
    starts    REAL NOT NULL,
    preferred REAL NOT NULL,
    expires   REAL NOT NULL,
    updated   REAL NOT NULL,
    owner     TEXT
);
CREATE INDEX IF NOT EXISTS idx_leases_v6_duid ON leases_v6(scope, duid, iaid);
"""


@dataclass
class LeaseV6:
    ip: str
    scope: str
    duid: str
    iaid: int
    hostname: str | None
    state: str
    starts: float
    preferred: float
    expires: float
    updated: float
    owner: str | None = None

    def is_holding(self, now: float) -> bool:
        return self.state in (LeaseState.ACTIVE, LeaseState.OFFERED, LeaseState.DECLINED) and self.expires > now

    @property
    def ip_int(self) -> int:
        return int(IPv6Address(self.ip))

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "LeaseV6":
        names = {f.name for f in fields(cls)}
        return cls(**{k: v for k, v in d.items() if k in names})


class LeaseV6Store:
    def __init__(self, path: str, db: sqlite3.Connection | None = None, lock: threading.RLock | None = None):
        self._owns_db = db is None
        if db is not None:
            self._db = db
            self._lock = lock or threading.RLock()
        else:
            if path != ":memory:":
                Path(path).parent.mkdir(parents=True, exist_ok=True)
            self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None, timeout=10.0)
            self._db.row_factory = sqlite3.Row
            harden_connection(self._db)
            self._lock = threading.RLock()
        with self._lock:
            self._db.executescript(_SCHEMA_V6)
            self._by_ip: dict[str, LeaseV6] = {}
            self._by_scope: dict[str, dict[int, LeaseV6]] = {}
            self._by_duid: dict[tuple[str, str, int], dict[str, LeaseV6]] = {}
            for r in self._db.execute("SELECT * FROM leases_v6").fetchall():
                self._cache_put(LeaseV6(**dict(r)))

    def _cache_put(self, lease: LeaseV6) -> None:
        old = self._by_ip.get(lease.ip)
        if old is not None:
            self._cache_remove(old)
        self._by_ip[lease.ip] = lease
        self._by_scope.setdefault(lease.scope, {})[lease.ip_int] = lease
        self._by_duid.setdefault((lease.scope, lease.duid, lease.iaid), {})[lease.ip] = lease

    def _cache_remove(self, lease: LeaseV6) -> None:
        self._by_ip.pop(lease.ip, None)
        sc_map = self._by_scope.get(lease.scope)
        if sc_map is not None:
            sc_map.pop(lease.ip_int, None)
        dk = (lease.scope, lease.duid, lease.iaid)
        d_map = self._by_duid.get(dk)
        if d_map is not None:
            d_map.pop(lease.ip, None)
            if not d_map:
                self._by_duid.pop(dk, None)

    def get(self, ip: str) -> LeaseV6 | None:
        with self._lock:
            return self._by_ip.get(ip)

    def find_by_duid(self, scope: str, duid: str, iaid: int) -> list[LeaseV6]:
        with self._lock:
            d_map = self._by_duid.get((scope, duid, iaid))
            if not d_map:
                return []
            return sorted(d_map.values(), key=lambda l: l.updated, reverse=True)

    def scope_leases(self, scope: str) -> dict[int, LeaseV6]:
        with self._lock:
            return self._by_scope.get(scope, {})

    def all(self, scope: str | None = None, state: str | None = None) -> list[LeaseV6]:
        with self._lock:
            items = list(self._by_scope.get(scope, {}).values()) if scope else list(self._by_ip.values())
            if state:
                items = [l for l in items if l.state == state]
            items.sort(key=lambda l: (l.scope, l.ip))
            return items

    def _upsert(self, lease: LeaseV6) -> None:
        d = lease.to_dict()
        cols = ",".join(d)
        self._db.execute(f"INSERT OR REPLACE INTO leases_v6 ({cols}) VALUES ({','.join('?' * len(d))})",
                         tuple(d.values()))
        self._cache_put(lease)

    def save(self, lease: LeaseV6, touch: bool = True) -> LeaseV6:
        if touch:
            lease.updated = time.time()
        with self._lock:
            self._upsert(lease)
        return lease

    def merge(self, lease: LeaseV6) -> bool:
        return self.merge_many([lease]) == 1

    def merge_many(self, leases: list[LeaseV6]) -> int:
        n = 0
        with self._lock:
            self._db.execute("BEGIN")
            try:
                for lease in leases:
                    cur = self._by_ip.get(lease.ip)
                    if cur is None or cur.updated < lease.updated:
                        self._upsert(lease)
                        n += 1
                self._db.execute("COMMIT")
            except Exception:
                self._db.execute("ROLLBACK")
                raise
        return n

    def delete(self, ip: str) -> bool:
        with self._lock:
            n = self._db.execute("DELETE FROM leases_v6 WHERE ip=?", (ip,)).rowcount
            old = self._by_ip.get(ip)
            if old is not None:
                self._cache_remove(old)
            return n > 0

    def delete_by_scope(self, scope: str) -> int:
        with self._lock:
            n = self._db.execute("DELETE FROM leases_v6 WHERE scope=?", (scope,)).rowcount
            for old in list(self._by_scope.get(scope, {}).values()):
                self._cache_remove(old)
            self._by_scope.pop(scope, None)
            return n

    def expire(self, now: float) -> int:
        with self._lock:
            n = self._db.execute(
                "UPDATE leases_v6 SET state=? WHERE state IN (?,?) AND expires<=?",
                (LeaseState.EXPIRED, LeaseState.ACTIVE, LeaseState.OFFERED, now)).rowcount
            if n:
                for l in self._by_ip.values():
                    if l.state in (LeaseState.ACTIVE, LeaseState.OFFERED) and l.expires <= now:
                        l.state = LeaseState.EXPIRED
            return n

    def close(self) -> None:
        if self._owns_db:
            with self._lock:
                self._db.close()
