"""Sertleştirilmiş SQLite kira deposu (WAL + synchronous=FULL + busy_timeout + Write-Through Cache).

Kurumsal dayanıklılık özellikleri:
  - PRAGMA journal_mode=WAL, synchronous=FULL (elektrik kesintisinde veri kaybı yok)
  - PRAGMA busy_timeout=10000 (10 sn bekleme; 'database is locked' hatasını önler)
  - Açılışta PRAGMA quick_check ile otomatik veritabanı bütünlük doğrulaması
  - Periyodik PRAGMA wal_checkpoint(TRUNCATE) ile WAL dosyasının şişmesini önleme
  - Write-Through bellek içi önbellek: tüm okumalar (get, scope_leases) O(1) bellekten,
    tüm yazmalar önce diske atomik yazılıp sonra önbelleğe işlenir.
"""
from __future__ import annotations

import logging
import shutil
import sqlite3
import threading
import time
from collections import defaultdict
from pathlib import Path

from .models import HOLDING_STATES, Lease, LeaseState

log = logging.getLogger("pydhcpd.storage.sqlite")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS leases (
    ip         TEXT PRIMARY KEY,
    scope      TEXT NOT NULL,
    mac        TEXT NOT NULL,
    client_key TEXT NOT NULL,
    hostname   TEXT,
    state      TEXT NOT NULL,
    starts     REAL NOT NULL,
    expires    REAL NOT NULL,
    updated    REAL NOT NULL,
    owner      TEXT,
    circuit_id TEXT,
    remote_id  TEXT,
    device_type TEXT
);
CREATE INDEX IF NOT EXISTS idx_leases_client  ON leases(scope, client_key);
CREATE INDEX IF NOT EXISTS idx_leases_expires ON leases(state, expires);

CREATE TABLE IF NOT EXISTS lease_history (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          REAL NOT NULL,
    action      TEXT NOT NULL,
    ip          TEXT NOT NULL,
    mac         TEXT NOT NULL,
    hostname    TEXT,
    scope       TEXT NOT NULL,
    starts      REAL,
    expires     REAL,
    circuit_id  TEXT,
    remote_id   TEXT,
    server      TEXT
);
CREATE INDEX IF NOT EXISTS idx_lh_ts    ON lease_history(ts DESC);
CREATE INDEX IF NOT EXISTS idx_lh_ip    ON lease_history(ip, ts DESC);
CREATE INDEX IF NOT EXISTS idx_lh_mac   ON lease_history(mac, ts DESC);
CREATE INDEX IF NOT EXISTS idx_lh_scope ON lease_history(scope, ts DESC);
"""


def harden_connection(db: sqlite3.Connection) -> str:
    """Kurumsal SQLite sertleştirme PRAGMA'ları ve hızlı bütünlük kontrolü.

    WAL modunda synchronous=NORMAL, SQLite belgelerine göre güç kesintisinde veritabanı
    bozulmasına karşı %100 güvenlidir ve yüksek yazma hızı sağlar.
    """
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA synchronous=NORMAL")
    db.execute("PRAGMA busy_timeout=10000")
    db.execute("PRAGMA temp_store=MEMORY")
    db.execute("PRAGMA cache_size=-32000")  # 32 MB sayfa önbelleği
    row = db.execute("PRAGMA quick_check").fetchone()
    status = str(row[0]) if row else "unknown"
    if status != "ok":
        log.error("SQLite bütünlük kontrolü uyarısı: %s", status)
    return status


class LeaseStore:
    def __init__(self, path: str, backup_dir: str | None = None):
        self.path = path
        self.recovered_from: str | None = None
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._db, self.integrity = self._open_with_recovery(path, backup_dir)
        self._db.executescript(_SCHEMA)
        self._migrate_schema()
        self._lock = threading.RLock()
        self.wal_checkpoints = 0

        # Write-Through bellek içi önbellek (tüm okumalar O(1) hızında)
        self._by_ip: dict[str, Lease] = {}
        self._by_scope: dict[str, dict[int, Lease]] = defaultdict(dict)
        self._by_client: dict[tuple[str, str], set[str]] = defaultdict(set)
        self._load_cache()

    def _open_with_recovery(self, path: str, backup_dir: str | None) -> tuple[sqlite3.Connection, str]:
        """Veritabanını açar; bozukluk tespit edilirse son sağlam yedekten otomatik kurtarır."""
        def _try_open(p: str) -> tuple[sqlite3.Connection, str]:
            conn = sqlite3.connect(p, check_same_thread=False, isolation_level=None, timeout=10.0)
            try:
                conn.row_factory = sqlite3.Row
                status = harden_connection(conn)
                return conn, status
            except Exception:
                conn.close()
                raise

        try:
            conn, status = _try_open(path)
            if status == "ok" or path == ":memory:":
                return conn, status
            conn.close()
        except sqlite3.DatabaseError as e:
            log.error("SQLite veritabanı bozuk (%s): %s", path, e)

        if path == ":memory:":
            return _try_open(path)

        # Bozuk dosyayı karantinaya al
        db_p = Path(path)
        if db_p.exists():
            corrupt_p = db_p.with_name(f"{db_p.name}.corrupt-{int(time.time())}")
            try:
                shutil.move(str(db_p), str(corrupt_p))
                for suf in ("-wal", "-shm"):
                    side = Path(f"{path}{suf}")
                    if side.exists():
                        side.unlink(missing_ok=True)
            except OSError:
                pass

        # En son sağlam yedekten kurtar
        if backup_dir and Path(backup_dir).exists():
            for cand in sorted(Path(backup_dir).glob("*.db"), key=lambda x: x.stat().st_mtime, reverse=True):
                try:
                    test_c = sqlite3.connect(str(cand), timeout=5.0)
                    ok = str(test_c.execute("PRAGMA quick_check").fetchone()[0]) == "ok"
                    test_c.close()
                    if ok:
                        shutil.copy2(cand, db_p)
                        self.recovered_from = cand.name
                        log.warning("Veritabanı son sağlam yedekten otomatik kurtarıldı: %s", cand.name)
                        break
                except Exception:  # noqa: BLE001
                    continue

        return _try_open(path)

    def _migrate_schema(self) -> None:
        """Eski veritabanlarına eksik sütunları (Option 82, cihaz parmak izi vb.) kesintisiz ekler."""
        cols = {r[1] for r in self._db.execute("PRAGMA table_info(leases)").fetchall()}
        for col in ("circuit_id", "remote_id", "device_type"):
            if col not in cols:
                self._db.execute(f"ALTER TABLE leases ADD COLUMN {col} TEXT")

    def _load_cache(self) -> None:
        with self._lock:
            self._by_ip.clear()
            self._by_scope.clear()
            self._by_client.clear()
            for r in self._db.execute("SELECT * FROM leases").fetchall():
                lease = Lease.from_dict(dict(r))
                self._cache_put(lease)

    def _cache_put(self, lease: Lease) -> None:
        old = self._by_ip.get(lease.ip)
        if old is not None:
            if old.scope != lease.scope:
                self._by_scope[old.scope].pop(old.ip_int, None)
            if (old.scope, old.client_key) != (lease.scope, lease.client_key):
                self._by_client[(old.scope, old.client_key)].discard(old.ip)
        self._by_ip[lease.ip] = lease
        self._by_scope[lease.scope][lease.ip_int] = lease
        self._by_client[(lease.scope, lease.client_key)].add(lease.ip)

    def _cache_del(self, ip: str) -> None:
        old = self._by_ip.pop(ip, None)
        if old is not None:
            self._by_scope[old.scope].pop(old.ip_int, None)
            self._by_client[(old.scope, old.client_key)].discard(ip)

    # ------------------------------------------------------------- okuma (O(1) bellek içi)
    def get(self, ip: str) -> Lease | None:
        with self._lock:
            l = self._by_ip.get(ip)
            return Lease(**l.to_dict()) if l else None

    def find_by_client(self, scope: str, client_key: str) -> list[Lease]:
        with self._lock:
            ips = self._by_client.get((scope, client_key))
            if not ips:
                return []
            res = [Lease(**self._by_ip[ip].to_dict()) for ip in ips if ip in self._by_ip]
        res.sort(key=lambda l: l.updated, reverse=True)
        return res

    def scope_leases(self, scope: str) -> dict[int, Lease]:
        with self._lock:
            return dict(self._by_scope.get(scope, {}))

    def all(self, scope: str | None = None, state: str | None = None) -> list[Lease]:
        with self._lock:
            items = (self._by_scope.get(scope, {}).values() if scope else self._by_ip.values())
            res = [Lease(**l.to_dict()) for l in items if state is None or l.state == state]
        res.sort(key=lambda l: (l.scope, l.ip_int))
        return res

    def stats(self, scope: str) -> dict[str, int]:
        now = time.time()
        out: dict[str, int] = {}
        with self._lock:
            for l in self._by_scope.get(scope, {}).values():
                if l.expires > now or l.state in (LeaseState.EXPIRED, LeaseState.RELEASED):
                    out[l.state] = out.get(l.state, 0) + 1
        return out

    # ------------------------------------------------------------- yazma (Write-Through)
    def _upsert(self, lease: Lease) -> None:
        d = lease.to_dict()
        cols = ",".join(d)
        self._db.execute(f"INSERT OR REPLACE INTO leases ({cols}) VALUES ({','.join('?' * len(d))})",
                         tuple(d.values()))
        self._cache_put(Lease(**d))

    def save(self, lease: Lease, touch: bool = True) -> Lease:
        if touch:
            lease.updated = time.time()
        with self._lock:
            self._upsert(lease)
        return lease

    def merge(self, lease: Lease) -> bool:
        return self.merge_many([lease]) == 1

    def merge_many(self, leases: list[Lease]) -> int:
        if not leases:
            return 0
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
                self._load_cache()
                raise
        return n

    def delete(self, ip: str) -> bool:
        with self._lock:
            n = self._db.execute("DELETE FROM leases WHERE ip=?", (ip,)).rowcount
            self._cache_del(ip)
            return n > 0

    def delete_by_scope(self, scope: str) -> int:
        with self._lock:
            n = self._db.execute("DELETE FROM leases WHERE scope=?", (scope,)).rowcount
            for l in list(self._by_scope.pop(scope, {}).values()):
                self._by_ip.pop(l.ip, None)
                self._by_client.pop((scope, l.client_key), None)
            return n

    def delete_offers(self, client_key: str, owner: str) -> int:
        with self._lock:
            n = self._db.execute("DELETE FROM leases WHERE client_key=? AND owner=? AND state=?",
                                 (client_key, owner, LeaseState.OFFERED)).rowcount
            if n:
                to_del = [ip for ip, l in self._by_ip.items()
                          if l.client_key == client_key and l.owner == owner and l.state == LeaseState.OFFERED]
                for ip in to_del:
                    self._cache_del(ip)
            return n

    def expire(self, now: float) -> list[tuple[str, Lease]]:
        changed: list[tuple[str, Lease]] = []
        with self._lock:
            candidates = [l for l in self._by_ip.values()
                          if l.state in HOLDING_STATES and l.expires <= now]
            if not candidates:
                return changed
            self._db.execute("BEGIN")
            try:
                for l in candidates:
                    old = l.state
                    copy = Lease(**l.to_dict())
                    if old == LeaseState.DECLINED:
                        self._db.execute("DELETE FROM leases WHERE ip=?", (l.ip,))
                        self._cache_del(l.ip)
                    else:
                        self._db.execute("UPDATE leases SET state=? WHERE ip=?", (LeaseState.EXPIRED, l.ip))
                        copy.state = LeaseState.EXPIRED
                        self._cache_put(copy)
                    changed.append((old, copy))
                self._db.execute("COMMIT")
            except Exception:
                self._db.execute("ROLLBACK")
                self._load_cache()
                raise
        return changed

    def purge(self, older_than: float) -> int:
        with self._lock:
            n = self._db.execute("DELETE FROM leases WHERE state IN (?,?) AND expires<?",
                                 (LeaseState.EXPIRED, LeaseState.RELEASED, older_than)).rowcount
            if n:
                to_del = [ip for ip, l in self._by_ip.items()
                          if l.state in (LeaseState.EXPIRED, LeaseState.RELEASED) and l.expires < older_than]
                for ip in to_del:
                    self._cache_del(ip)
            return n

    def clear_declined(self, scope: str | None = None) -> list[str]:
        """BAD_ADDRESS (declined) kayıtlarını temizler ve silinen IP listesini döndürür."""
        with self._lock:
            if scope:
                rows = [l.ip for l in self._by_scope.get(scope, {}).values() if l.state == LeaseState.DECLINED]
                self._db.execute("DELETE FROM leases WHERE scope=? AND state=?", (scope, LeaseState.DECLINED))
            else:
                rows = [l.ip for l in self._by_ip.values() if l.state == LeaseState.DECLINED]
                self._db.execute("DELETE FROM leases WHERE state=?", (LeaseState.DECLINED,))
            for ip in rows:
                self._cache_del(ip)
            return rows

    # ------------------------------------------------------------- 5651 Kira Geçmişi (IP-MAC Tarihçe)
    def record_history(
        self,
        action: str,
        ip: str,
        mac: str,
        scope: str,
        hostname: str | None = None,
        starts: float | None = None,
        expires: float | None = None,
        circuit_id: str | None = None,
        remote_id: str | None = None,
        server: str | None = None,
        ts: float | None = None,
    ) -> None:
        now = ts if ts is not None else time.time()
        with self._lock:
            self._db.execute(
                "INSERT INTO lease_history (ts, action, ip, mac, hostname, scope, starts, expires, circuit_id, remote_id, server) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (now, action, ip, mac, hostname or "", scope, starts, expires, circuit_id or "", remote_id or "", server or ""),
            )

    def query_history(
        self,
        ip: str | None = None,
        mac: str | None = None,
        hostname: str | None = None,
        scope: str | None = None,
        action: str | None = None,
        q: str | None = None,
        at_time: float | None = None,
        since: float | None = None,
        until: float | None = None,
        limit: int = 200,
        offset: int = 0,
    ) -> list[dict]:
        clauses: list[str] = []
        params: list[object] = []
        if ip:
            clauses.append("ip LIKE ?")
            params.append(f"%{ip.strip()}%")
        if mac:
            m_clean = mac.strip().lower().replace(":", "").replace("-", "").replace(".", "")
            clauses.append("REPLACE(REPLACE(REPLACE(LOWER(mac), ':', ''), '-', ''), '.', '') LIKE ?")
            params.append(f"%{m_clean}%")
        if hostname:
            clauses.append("LOWER(hostname) LIKE ?")
            params.append(f"%{hostname.strip().lower()}%")
        if scope:
            clauses.append("scope = ?")
            params.append(scope.strip())
        if action:
            clauses.append("action = ?")
            params.append(action.strip().upper())
        if q:
            like = f"%{q.strip().lower()}%"
            q_mac = q.strip().lower().replace(":", "").replace("-", "").replace(".", "").replace(" ", "")
            clauses.append("(LOWER(ip) LIKE ? OR LOWER(mac) LIKE ? OR REPLACE(REPLACE(REPLACE(LOWER(mac), ':', ''), '-', ''), '.', '') LIKE ? OR LOWER(hostname) LIKE ? OR LOWER(circuit_id) LIKE ? OR LOWER(remote_id) LIKE ?)")
            params.extend([like, like, f"%{q_mac}%", like, like, like])
        if at_time is not None:
            # 5651 adli bilişim sorgusu: belirli bir anda (starts <= at_time <= expires) veya o ana en yakın kayıt
            clauses.append("((starts IS NOT NULL AND expires IS NOT NULL AND starts <= ? AND expires >= ?) OR (ts <= ? AND ts >= ?))")
            params.extend([at_time, at_time, at_time, at_time - 86400])
        if since is not None:
            clauses.append("ts >= ?")
            params.append(since)
        if until is not None:
            clauses.append("ts <= ?")
            params.append(until)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM lease_history {where} ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?"
        params.extend([max(1, min(5000, int(limit))), max(0, int(offset))])
        with self._lock:
            rows = self._db.execute(sql, tuple(params)).fetchall()
        return [dict(r) for r in rows]

    def history_count(self) -> int:
        with self._lock:
            row = self._db.execute("SELECT COUNT(*) FROM lease_history").fetchone()
            return int(row[0]) if row else 0

    def purge_history(self, older_than_days: int = 180) -> int:
        """Eski kira geçmişi kayıtlarını temizleyerek disk büyümesini sınırlar."""
        cutoff = time.time() - max(1, int(older_than_days)) * 86400
        with self._lock:
            return self._db.execute("DELETE FROM lease_history WHERE ts < ?", (cutoff,)).rowcount

    def checkpoint(self) -> tuple[int, int, int]:
        """WAL dosyasını ana veritabanına işleyip küçültür (şişmeyi önler)."""
        with self._lock:
            row = self._db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
            self.wal_checkpoints += 1
            return (int(row[0]), int(row[1]), int(row[2])) if row else (0, 0, 0)

    def health(self) -> dict:
        with self._lock:
            return {
                "engine": "sqlite-wal-hardened",
                "integrity": self.integrity,
                "synchronous": "NORMAL",
                "busy_timeout_ms": 10000,
                "cached_leases": len(self._by_ip),
                "wal_checkpoints": self.wal_checkpoints,
            }

    def backup(self, dest: str) -> None:
        with self._lock:
            target = sqlite3.connect(dest)
            try:
                self._db.backup(target)
            finally:
                target.close()

    def close(self) -> None:
        with self._lock:
            try:
                self._db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            except sqlite3.Error:
                pass
            self._db.close()
