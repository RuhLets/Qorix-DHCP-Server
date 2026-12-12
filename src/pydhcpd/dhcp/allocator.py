"""Adres tahsisi (allocation) ve çakışma tespiti (conflict detection)."""
from __future__ import annotations

import asyncio
import logging
import math
import os
import select
import socket
import struct
import sys
import time
from ipaddress import IPv4Address
from typing import Callable

from ..config.schema import Policy
from ..storage import BAD_ADDRESS_KEY, Lease, LeaseState, LeaseStore
from .scope import Scope

log = logging.getLogger("pydhcpd.allocator")

MAX_PROBE_FAILURES = 10


def _icmp_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return (~s) & 0xFFFF


def _raw_icmp_echo_sync(ip_str: str, timeout_s: float) -> bool | None:
    """Saf ham ICMP Echo Request (subprocess açmadan); yetki yoksa None döner."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    except OSError:
        return None
    try:
        sock.setblocking(False)
        ident = (os.getpid() ^ id(ip_str)) & 0xFFFF
        seq = 1
        payload = b"PYDHCPD" + struct.pack("!d", time.time())
        header = struct.pack("!BBHHH", 8, 0, 0, ident, seq)
        cksum = _icmp_checksum(header + payload)
        packet = struct.pack("!BBHHH", 8, 0, cksum, ident, seq) + payload
        sock.sendto(packet, (ip_str, 0))
        deadline = time.monotonic() + timeout_s
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                return False
            r, _, _ = select.select([sock], [], [], rem)
            if not r:
                return False
            data, addr = sock.recvfrom(1024)
            if addr[0] != ip_str or len(data) < 28:
                continue
            ihl = (data[0] & 0x0F) * 4
            if len(data) < ihl + 8:
                continue
            icmp_type, _, _, r_id, r_seq = struct.unpack("!BBHHH", data[ihl:ihl + 8])
            if icmp_type == 0 and r_id == ident and r_seq == seq:
                return True
    except OSError:
        return False
    finally:
        sock.close()


class PingChecker:
    """Windows 'Conflict detection attempts' eşdeğeri: önce saf ICMP soketi, yetki yoksa ping komutu."""

    def __init__(self, attempts: int = 1, timeout_ms: int = 500):
        self.attempts = max(1, attempts)
        self.timeout_ms = max(100, int(timeout_ms))
        self.timeout_s = max(1, math.ceil(self.timeout_ms / 1000))
        self._raw_supported: bool | None = None

    def _build_cmd(self, ip: IPv4Address) -> list[str]:
        if sys.platform.startswith("win"):
            return ["ping", "-n", "1", "-w", str(self.timeout_ms), str(ip)]
        return ["ping", "-n", "-q", "-c", "1", "-W", str(self.timeout_s), str(ip)]

    async def in_use(self, ip: IPv4Address) -> bool:
        ip_str = str(ip)
        timeout_f = max(0.15, self.timeout_ms / 1000.0)
        for _ in range(self.attempts):
            if self._raw_supported is not False:
                res = await asyncio.to_thread(_raw_icmp_echo_sync, ip_str, timeout_f)
                if res is not None:
                    self._raw_supported = True
                    if res:
                        return True
                    continue
                self._raw_supported = False
            cmd = self._build_cmd(ip)
            wait_limit = max(1.5, timeout_f + 1.5)
            try:
                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
                rc = await asyncio.wait_for(proc.wait(), wait_limit)
            except (OSError, asyncio.TimeoutError) as e:
                log.warning("Ping çalıştırılamadı (%s): %s", ip, e)
                return False
            if rc == 0:
                return True
        return False


class Allocator:
    def __init__(self, store: LeaseStore, ping: PingChecker | None, decline_time: int,
                 server_name: str = "", on_conflict: Callable[[Scope, IPv4Address], None] | None = None):
        self.store = store
        self.ping = ping
        self.decline_time = decline_time
        self.server_name = server_name
        self.on_conflict = on_conflict
        self._cursors: dict[tuple[str, tuple], int] = {}

    async def _probe_ok(self, scope: Scope, ip: int) -> bool:
        if self.ping is None:
            return True
        addr = IPv4Address(ip)
        if not await self.ping.in_use(addr):
            return True
        now = time.time()
        log.warning("Çakışma: %s ağda yanıt veriyor, BAD_ADDRESS olarak işaretlendi", addr)
        self.store.save(Lease(ip=str(addr), scope=scope.name, mac="", client_key=BAD_ADDRESS_KEY,
                              hostname="BAD_ADDRESS", state=LeaseState.DECLINED, starts=now,
                              expires=now + self.decline_time, updated=now, owner=self.server_name))
        if self.on_conflict:
            self.on_conflict(scope, addr)
        return False

    @staticmethod
    def _iter_from_cursor(ranges: list[tuple[int, int]], start_ip: int | None):
        """O(1) dairesel (round-robin) aday üreteci — büyük /16 havuzlarda O(N^2) taramayı önler."""
        if start_ip is None:
            for s, e in ranges:
                yield from range(s, e + 1)
            return
        # Önce start_ip ve sonrasını tara
        for s, e in ranges:
            if e < start_ip:
                continue
            yield from range(max(s, start_ip), e + 1)
        # Sonra baştan start_ip'ye kadar sar
        for s, e in ranges:
            if s >= start_ip:
                break
            yield from range(s, min(e, start_ip - 1) + 1)

    async def allocate(self, scope: Scope, client_key: str, mac: str, requested: IPv4Address | None,
                       policy: Policy | None, ip_filter: Callable[[int], bool] | None = None
                       ) -> IPv4Address | None:
        """Sıra: rezervasyon > istemcinin önceki adresi > istenen adres > hiç kullanılmamış
        adres > en eski süresi dolmuş adres."""
        res = scope.reservation_for(mac)
        if res is not None:
            return res.ip

        now = time.time()
        leases = self.store.scope_leases(scope.name)
        ranges = scope.allocation_ranges(policy)
        allowed = ip_filter or (lambda _ip: True)

        def free(ip: int) -> bool:
            l = leases.get(ip)
            return l is None or not l.is_holding(now)

        # 1) İstemcinin önceki adresi (O(1) indeks araması; ping yapılmaz)
        own = [l for l in self.store.find_by_client(scope.name, client_key)
               if l.state != LeaseState.DECLINED]
        for l in own:
            if scope.in_ranges(l.ip_int, ranges):
                return IPv4Address(l.ip_int)

        # 2) İstemcinin talep ettiği adres
        if requested is not None and scope.contains(requested):
            ip = int(requested)
            if scope.in_ranges(ip, ranges) and free(ip) and allowed(ip) and await self._probe_ok(scope, ip):
                return requested

        # 3) Hiç kullanılmamış adres (O(1) imleçten başla), 4) en eski süresi dolmuş adres
        ckey = (scope.name, tuple(ranges))
        cursor = self._cursors.get(ckey)
        reusable: list[Lease] = []
        failures = 0
        for ip in self._iter_from_cursor(ranges, cursor):
            if not scope.in_ranges(ip, ranges) or not allowed(ip):
                continue
            l = leases.get(ip)
            if l is None:
                if await self._probe_ok(scope, ip):
                    self._cursors[ckey] = ip + 1
                    return IPv4Address(ip)
                failures += 1
                if failures >= MAX_PROBE_FAILURES:
                    break
            elif not l.is_holding(now):
                reusable.append(l)

        reusable.sort(key=lambda l: l.expires)
        for l in reusable:
            if await self._probe_ok(scope, l.ip_int):
                return IPv4Address(l.ip_int)
        return None
