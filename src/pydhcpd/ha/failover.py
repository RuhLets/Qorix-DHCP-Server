"""DHCP Failover / Yüksek Erişilebilirlik (Windows Server 2012+ modeline benzer).

Modlar
------
* load_balance : İki sunucu da aktif. İstemciler RFC 3074 hash'i ile paylaştırılır
  (load_balance_percent). Boş adres havuzu da iki sunucu arasında bölünür, böylece
  iletişim kesilse bile aynı adres iki farklı istemciye verilmez.
* hot_standby  : primary aktif, secondary yedek. Secondary, iletişim kesildiğinde
  yeni istemcilere yalnızca kendine ayrılmış rezerv havuzdan (reserve_percent) adres verir.

Durumlar: STARTUP -> NORMAL <-> COMMUNICATION_INTERRUPTED -> PARTNER_DOWN
PARTNER_DOWN'a manuel (API) veya auto_partner_down süresi dolunca geçilir.
PARTNER_DOWN'a geçtikten MCLT kadar sonra partner'ın boş adresleri de kullanılır.

Protokol: TCP üzerinde satır bazlı JSON, her mesaj HMAC-SHA256 ile imzalı.
Primary bağlanır, secondary dinler. Kira değişiklikleri anında partner'a aktarılır;
çakışmada 'updated' zaman damgası yeni olan kazanır (sunucu saatleri NTP ile senkron olmalı!).
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import socket
import time
from enum import Enum
from typing import Callable

from ..config.schema import FailoverSettings
from ..storage import Lease, LeaseRepository
from ..storage.sqlite_v6 import LeaseV6, LeaseV6Store

log = logging.getLogger("pydhcpd.failover")

PROTOCOL_VERSION = 1
MAX_LINE = 8 * 1024 * 1024
BULK_CHUNK = 500
MAX_CLOCK_SKEW = 120


class FOState(str, Enum):
    DISABLED = "disabled"
    STARTUP = "startup"
    NORMAL = "normal"
    COMM_INTERRUPTED = "communication_interrupted"
    PARTNER_DOWN = "partner_down"


# RFC 3074 - Pearson hash tablosu
_HASH_TABLE = [
    251, 175, 119, 215, 81, 14, 79, 191, 103, 49, 181, 143, 186, 157, 0, 232,
    31, 32, 55, 60, 152, 58, 17, 237, 174, 70, 160, 144, 220, 90, 57, 223,
    59, 3, 18, 140, 111, 166, 203, 196, 134, 243, 124, 95, 222, 179, 197, 65,
    180, 48, 36, 15, 107, 46, 233, 130, 165, 30, 123, 161, 209, 23, 97, 16,
    40, 91, 219, 61, 100, 10, 210, 109, 250, 127, 22, 138, 29, 108, 244, 67,
    207, 9, 178, 204, 74, 98, 126, 249, 167, 116, 34, 77, 193, 200, 121, 5,
    20, 113, 71, 35, 128, 13, 182, 94, 25, 226, 227, 199, 75, 27, 41, 245,
    230, 224, 43, 225, 177, 26, 155, 150, 212, 142, 218, 115, 241, 73, 88, 105,
    39, 114, 62, 255, 192, 201, 145, 214, 168, 158, 221, 148, 154, 122, 12, 84,
    82, 163, 44, 139, 228, 236, 205, 242, 217, 11, 187, 146, 159, 64, 86, 239,
    195, 42, 106, 198, 118, 112, 184, 172, 87, 2, 173, 117, 176, 229, 247, 253,
    137, 185, 99, 164, 102, 147, 45, 66, 231, 52, 141, 211, 194, 206, 246, 238,
    56, 110, 78, 248, 63, 240, 189, 93, 92, 51, 53, 183, 19, 171, 72, 50,
    33, 104, 101, 69, 8, 252, 83, 120, 76, 135, 85, 54, 202, 125, 188, 213,
    96, 235, 136, 208, 162, 129, 190, 132, 156, 38, 47, 1, 7, 254, 24, 4,
    216, 131, 89, 21, 28, 133, 37, 153, 149, 80, 170, 68, 6, 169, 234, 151,
]


def lb_hash(key: bytes) -> int:
    """RFC 3074 load-balancing hash (0-255)."""
    h = len(key) & 0xFF
    for b in key:
        h = _HASH_TABLE[h ^ b]
    return h


def ip_slice(ip: int) -> int:
    """Adresi 0-99 arası bir dilime eşler (ardışık adresler dilimlere serpiştirilir)."""
    return (ip * 37) % 100


class _SessionError(Exception):
    pass


class FailoverManager:
    def __init__(self, cfg: FailoverSettings, store: LeaseRepository, server_name: str,
                 on_state_change: Callable[[FOState, FOState], None] | None = None,
                 v6_store: LeaseV6Store | None = None,
                 get_shared_config: Callable[[], dict] | None = None,
                 on_config_sync: Callable[[dict], None] | None = None):
        self.cfg = cfg
        self.store = store
        self.v6_store = v6_store
        self.get_shared_config = get_shared_config
        self.on_config_sync = on_config_sync
        self.name = server_name
        self.on_state_change = on_state_change
        self.state = FOState.STARTUP if cfg.enabled else FOState.DISABLED
        self.peer_name: str | None = None
        self.peer_state: str | None = None
        self._secret = cfg.shared_secret.encode()
        self._split = round(256 * cfg.load_balance_percent / 100)
        self._scopes = set(cfg.scopes)
        self._writer: asyncio.StreamWriter | None = None
        self._send_lock: asyncio.Lock | None = None
        self._server: asyncio.AbstractServer | None = None
        self._peer_ip: str | None = None
        self._tasks: list[asyncio.Task] = []
        self._pending: set[asyncio.Task] = set()
        self._started = 0.0
        self._last_rx = 0.0
        self._interrupted_since: float | None = None
        self._partner_down_since: float | None = None

    # ================================================================ karar mantığı
    @property
    def enabled(self) -> bool:
        return self.cfg.enabled

    def applies_to(self, scope_name: str) -> bool:
        return self.cfg.enabled and (not self._scopes or scope_name in self._scopes)

    def owns_client(self, key: bytes) -> bool:
        primary_owns = lb_hash(key) < self._split
        return primary_owns if self.cfg.role == "primary" else not primary_owns

    def should_serve(self, key: bytes, scope_name: str, renewal: bool = False) -> bool:
        """Bu istemciye bu sunucu yanıt vermeli mi?"""
        if not self.applies_to(scope_name) or self.state == FOState.PARTNER_DOWN:
            return True
        if self.cfg.mode == "hot_standby":
            if self.cfg.role == "primary":
                return True
            return self.state == FOState.COMM_INTERRUPTED  # standby yalnızca partner yokken
        if renewal:
            return True
        return self.owns_client(key)

    def can_allocate(self, scope_name: str, ip: int) -> bool:
        """Bu sunucu bu boş adresi yeni bir istemciye verebilir mi? (havuz bölüşümü)"""
        if not self.applies_to(scope_name):
            return True
        if (self.state == FOState.PARTNER_DOWN and self._partner_down_since is not None
                and time.monotonic() - self._partner_down_since >= self.cfg.mclt):
            return True
        sl = ip_slice(ip)
        if self.cfg.mode == "load_balance":
            primary_pool = sl < self.cfg.load_balance_percent
        else:
            primary_pool = sl >= self.cfg.reserve_percent
        return primary_pool if self.cfg.role == "primary" else not primary_pool

    def max_lease_time(self, scope_name: str, lease_time: int) -> int:
        """Partner ile senkron değilken kiralar MCLT ile sınırlanır."""
        if self.applies_to(scope_name) and self.state != FOState.NORMAL:
            return min(lease_time, self.cfg.mclt)
        return lease_time

    # ================================================================ yaşam döngüsü
    async def start(self) -> None:
        if not self.cfg.enabled:
            return
        self._send_lock = asyncio.Lock()
        self._started = time.monotonic()
        loop = asyncio.get_running_loop()
        try:
            infos = await loop.getaddrinfo(self.cfg.peer, None, family=socket.AF_INET)
            self._peer_ip = infos[0][4][0]
        except OSError as e:
            log.error("Failover partner adresi çözümlenemedi (%s): %s", self.cfg.peer, e)
            self._peer_ip = self.cfg.peer
        if self.cfg.role == "secondary":
            self._server = await asyncio.start_server(self._on_inbound, self.cfg.listen, self.cfg.port,
                                                      limit=MAX_LINE)
            log.info("Failover: %s:%d dinleniyor (secondary, mod=%s)", self.cfg.listen, self.cfg.port, self.cfg.mode)
        else:
            self._tasks.append(asyncio.create_task(self._connect_loop()))
            log.info("Failover: partner %s:%d'e bağlanılacak (primary, mod=%s)",
                     self.cfg.peer, self.cfg.port, self.cfg.mode)
        self._tasks.append(asyncio.create_task(self._heartbeat_loop()))
        self._tasks.append(asyncio.create_task(self._watchdog()))

    async def stop(self) -> None:
        for t in self._tasks:
            t.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()
        if self._writer:
            self._writer.close()
        if self._server:
            self._server.close()
            await self._server.wait_closed()

    def force_partner_down(self) -> bool:
        """Windows: 'Change to partner down state'. Partner bağlıyken yapılamaz."""
        if self.state in (FOState.NORMAL, FOState.DISABLED):
            return False
        self._set_state(FOState.PARTNER_DOWN)
        return True

    async def sync_now(self) -> bool:
        """Windows: 'Replicate Relationship' - tüm kiraları (v4+v6) ve yapılandırmayı partner'a senkronize et."""
        if not self.cfg.enabled or self._writer is None:
            return False
        if self.get_shared_config is not None:
            await self._send("config_sync", self.get_shared_config())
        await self._send_bulk()
        return True

    def publish_config(self) -> None:
        """Scope/rezervasyon/option/filtre değiştiğinde partner'a canlı yapılandırma senkronu gönderir."""
        if self.cfg.enabled and self._writer is not None and self.get_shared_config is not None:
            self._spawn(self._send("config_sync", self.get_shared_config()))

    def is_standby_readonly(self) -> bool:
        """Hot Standby modunda aktif birincil bağlıyken ikincil sunucu salt okunurdur."""
        return (
            self.cfg.enabled
            and self.cfg.mode == "hot_standby"
            and self.cfg.role == "secondary"
            and self.state == FOState.NORMAL
        )

    def status(self) -> dict:
        return {
            "enabled": self.cfg.enabled,
            "relationship": self.cfg.name,
            "mode": self.cfg.mode,
            "role": self.cfg.role,
            "state": self.state.value,
            "standby_readonly": self.is_standby_readonly(),
            "peer": self.cfg.peer,
            "port": self.cfg.port,
            "listen": self.cfg.listen,
            "peer_name": self.peer_name,
            "peer_state": self.peer_state,
            "connected": self._writer is not None,
            "heartbeat_interval": self.cfg.heartbeat_interval,
            "has_secret": bool(self.cfg.shared_secret),
            "mclt": self.cfg.mclt,
            "load_balance_percent": self.cfg.load_balance_percent,
            "reserve_percent": self.cfg.reserve_percent,
            "auto_partner_down": self.cfg.auto_partner_down,
            "scopes": sorted(self._scopes) or "all",
        }

    # ================================================================ durum
    def _set_state(self, new: FOState) -> None:
        old = self.state
        if old == new:
            return
        self.state = new
        now = time.monotonic()
        if new == FOState.COMM_INTERRUPTED:
            self._interrupted_since = now
        elif new == FOState.PARTNER_DOWN:
            self._partner_down_since = now
        elif new == FOState.NORMAL:
            self._interrupted_since = None
            self._partner_down_since = None
        log.warning("Failover durumu: %s -> %s", old.value, new.value)
        if self.on_state_change:
            self.on_state_change(old, new)
        self._spawn(self._send("state", {"state": new.value}))

    # ================================================================ ağ
    @staticmethod
    def _enable_tcp_keepalive(writer: asyncio.StreamWriter) -> None:
        """Firewall/switch sessiz TCP düşmelerine karşı SO_KEEPALIVE + TCP_NODELAY açar."""
        sock = writer.get_extra_info("socket")
        if sock is None:
            return
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            if hasattr(socket, "TCP_KEEPIDLE"):
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 15)
            if hasattr(socket, "TCP_KEEPINTVL"):
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 5)
            if hasattr(socket, "TCP_KEEPCNT"):
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 3)
        except OSError:
            pass

    async def _connect_loop(self) -> None:
        backoff = 1.0
        while True:
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(self.cfg.peer, self.cfg.port, limit=MAX_LINE), 10)
                backoff = 1.0
                log.info("Failover: partner'a bağlanıldı")
                await self._run_session(reader, writer)
            except asyncio.CancelledError:
                raise
            except (OSError, asyncio.TimeoutError) as e:
                log.debug("Failover bağlantısı kurulamadı: %s", e)
            except Exception:  # noqa: BLE001
                log.exception("Failover oturum hatası")
            await asyncio.sleep(backoff)
            backoff = min(5.0, backoff * 2.0)

    async def _on_inbound(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        if not peer or peer[0] != self._peer_ip:
            log.warning("Failover: yetkisiz bağlantı reddedildi: %s", peer)
            writer.close()
            return
        if self._writer is not None:
            log.info("Failover: yeni partner bağlantısı, eski oturum kapatılıyor")
            self._writer.close()
        try:
            await self._run_session(reader, writer)
        except Exception:  # noqa: BLE001
            log.exception("Failover oturum hatası")

    async def _run_session(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self._enable_tcp_keepalive(writer)
        self._writer = writer
        self._last_rx = time.monotonic()
        try:
            await self._send("hello", {
                "version": PROTOCOL_VERSION, "relationship": self.cfg.name, "mode": self.cfg.mode,
                "role": self.cfg.role, "state": self.state.value,
            })
            while True:
                line = await reader.readline()
                if not line:
                    break
                msg = self._decode(line)
                if msg is None:
                    raise _SessionError("Kimliği doğrulanamayan mesaj (shared_secret uyuşmuyor olabilir)")
                self._last_rx = time.monotonic()
                await self._dispatch(msg)
        except _SessionError as e:
            log.error("Failover: %s", e)
        except (ConnectionError, asyncio.IncompleteReadError, ValueError) as e:
            log.warning("Failover bağlantısı koptu: %s", e)
        finally:
            if self._writer is writer:
                self._writer = None
                if self.state in (FOState.NORMAL, FOState.STARTUP):
                    self._set_state(FOState.COMM_INTERRUPTED)
            writer.close()

    async def _dispatch(self, msg: dict) -> None:
        t = msg.get("type")
        body = msg.get("body") or {}
        if t == "hello":
            problems = []
            if body.get("version") != PROTOCOL_VERSION:
                problems.append("protokol sürümü")
            if body.get("relationship") != self.cfg.name:
                problems.append("relationship adı")
            if body.get("mode") != self.cfg.mode:
                problems.append("mod")
            if body.get("role") == self.cfg.role:
                problems.append("iki taraf da aynı role sahip")
            if problems:
                raise _SessionError("Partner konfigürasyonu uyumsuz: " + ", ".join(problems))
            self.peer_name = msg.get("from")
            self.peer_state = body.get("state")
            await self._send_bulk()
        elif t == "bulk":
            n = self.store.merge_many([Lease.from_dict(d) for d in body.get("leases", [])])
            log.debug("Failover: toplu IPv4 senkron, %d kira güncellendi", n)
        elif t == "bulk_v6":
            if self.v6_store is not None:
                n = self.v6_store.merge_many([LeaseV6.from_dict(d) for d in body.get("leases", [])])
                log.debug("Failover: toplu IPv6 senkron, %d kira güncellendi", n)
        elif t == "bulk_done":
            log.info("Failover: partner'dan tam senkron alındı (IPv4 + IPv6)")
            self._set_state(FOState.NORMAL)
        elif t == "lease":
            self.store.merge(Lease.from_dict(body))
        elif t == "lease_v6":
            if self.v6_store is not None:
                self.v6_store.merge(LeaseV6.from_dict(body))
        elif t == "lease_delete":
            ip = body.get("ip")
            if ip:
                self.store.delete(str(ip))
        elif t == "lease_v6_delete":
            ip = body.get("ip")
            if ip and self.v6_store is not None:
                self.v6_store.delete(str(ip))
        elif t == "config_sync":
            if self.on_config_sync is not None:
                try:
                    self.on_config_sync(body)
                except Exception as e:  # noqa: BLE001
                    log.error("Failover: partner yapılandırma senkronu uygulanamadı: %s", e)
        elif t in ("heartbeat", "state"):
            self.peer_state = body.get("state")

    async def _send_bulk(self) -> None:
        # Yeniden bağlantıda Primary yapılandırmasını otomatik olarak Secondary'ye senkronize et
        if self.cfg.role == "primary" and self.get_shared_config is not None:
            await self._send("config_sync", self.get_shared_config())
        leases = [l.to_dict() for l in self.store.all()]
        for i in range(0, len(leases), BULK_CHUNK):
            await self._send("bulk", {"leases": leases[i:i + BULK_CHUNK]})
        v6_count = 0
        if self.v6_store is not None:
            leases_v6 = [l.to_dict() for l in self.v6_store.all()]
            v6_count = len(leases_v6)
            for i in range(0, len(leases_v6), BULK_CHUNK):
                await self._send("bulk_v6", {"leases": leases_v6[i:i + BULK_CHUNK]})
        await self._send("bulk_done", {"count": len(leases), "count_v6": v6_count})

    def publish(self, lease: Lease) -> None:
        """IPv4 kira değişikliğini partner'a gönderir."""
        if self.cfg.enabled and self._writer is not None:
            self._spawn(self._send("lease", lease.to_dict()))

    def publish_v6(self, lease: LeaseV6) -> None:
        """IPv6 kira değişikliğini partner'a gönderir."""
        if self.cfg.enabled and self._writer is not None:
            self._spawn(self._send("lease_v6", lease.to_dict()))

    def publish_delete(self, ip: str) -> None:
        """Silinen IPv4 kirasını partner'dan da siler."""
        if self.cfg.enabled and self._writer is not None:
            self._spawn(self._send("lease_delete", {"ip": ip}))

    def publish_v6_delete(self, ip: str) -> None:
        """Silinen IPv6 kirasını partner'dan da siler."""
        if self.cfg.enabled and self._writer is not None:
            self._spawn(self._send("lease_v6_delete", {"ip": ip}))

    def _spawn(self, coro) -> None:
        try:
            task = asyncio.get_running_loop().create_task(coro)
        except RuntimeError:
            coro.close()
            return
        self._pending.add(task)
        task.add_done_callback(self._pending.discard)

    # ================================================================ çerçeveleme
    def _encode(self, msg_type: str, body: dict) -> bytes:
        payload = json.dumps({"v": PROTOCOL_VERSION, "type": msg_type, "from": self.name,
                              "ts": time.time(), "body": body}, separators=(",", ":"))
        sig = hmac.new(self._secret, payload.encode(), hashlib.sha256).hexdigest()
        return (json.dumps({"p": payload, "sig": sig}, separators=(",", ":")) + "\n").encode()

    def _decode(self, line: bytes) -> dict | None:
        try:
            outer = json.loads(line)
            payload = outer["p"]
            expected = hmac.new(self._secret, payload.encode(), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected, str(outer["sig"])):
                return None
            msg = json.loads(payload)
        except (ValueError, KeyError, TypeError):
            return None
        if abs(time.time() - float(msg.get("ts", 0))) > MAX_CLOCK_SKEW:
            log.error("Failover: partner saat farkı %ds'den fazla, NTP'yi kontrol edin", MAX_CLOCK_SKEW)
            return None
        return msg

    async def _send(self, msg_type: str, body: dict) -> bool:
        writer = self._writer
        if writer is None or self._send_lock is None:
            return False
        data = self._encode(msg_type, body)
        try:
            async with self._send_lock:
                writer.write(data)
                await writer.drain()
            return True
        except (ConnectionError, OSError) as e:
            log.debug("Failover gönderim hatası: %s", e)
            return False

    # ================================================================ zamanlayıcılar
    async def _heartbeat_loop(self) -> None:
        while True:
            await asyncio.sleep(self.cfg.heartbeat_interval)
            await self._send("heartbeat", {"state": self.state.value})

    async def _watchdog(self) -> None:
        timeout = self.cfg.heartbeat_interval * 3
        while True:
            await asyncio.sleep(1)
            now = time.monotonic()
            if self._writer is not None and now - self._last_rx > timeout:
                log.warning("Failover: partner'dan %ds'dir mesaj yok, bağlantı kapatılıyor", timeout)
                self._writer.close()
            if self.state == FOState.STARTUP and self._writer is None and now - self._started > timeout:
                self._set_state(FOState.COMM_INTERRUPTED)
            if (self.state == FOState.COMM_INTERRUPTED and self.cfg.auto_partner_down is not None
                    and self._interrupted_since is not None
                    and now - self._interrupted_since >= self.cfg.auto_partner_down):
                self._set_state(FOState.PARTNER_DOWN)
