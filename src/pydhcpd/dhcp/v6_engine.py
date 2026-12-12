"""DHCPv6 sunucu motoru (RFC 8415 — Solicit, Advertise, Request, Renew, Rebind, Release, Decline, Info-Req)."""
from __future__ import annotations

import asyncio
import logging
import re
import socket
import time
from collections import Counter
from ipaddress import IPv6Address
from typing import Callable

from ..config.schema import Config, ReservationV6, ScopeV6Config, _scope_v6 as parse_scope_v6
from ..protocol.packet_v6 import (IANA, OPT6_CLIENTID, OPT6_DNS_SERVERS, OPT6_DOMAIN_SEARCH,
                                  OPT6_IA_NA, OPT6_INTERFACE_ID, OPT6_PREFERENCE, OPT6_RELAY_MSG,
                                  OPT6_SERVERID, OPT6_STATUS_CODE, STATUS_NO_ADDRS_AVAIL,
                                  STATUS_SUCCESS, V6_ADVERTISE, V6_CONFIRM,
                                  V6_DECLINE, V6_INFORMATION_REQUEST, V6_REBIND, V6_RELAY_FORW,
                                  V6_RELAY_REPL, V6_RELEASE, V6_RENEW, V6_REPLY, V6_REQUEST,
                                  V6_SOLICIT, DHCPv6Packet, IAAddr, RelayMessageV6,
                                  encode_domains_v6, encode_status, generate_duid_llt)
from ..storage.models import LeaseState
from ..storage.sqlite_v6 import LeaseV6, LeaseV6Store

log = logging.getLogger("pydhcpd.v6")

CLIENT_PORT_V6 = 546


class _V6Protocol(asyncio.DatagramProtocol):
    def __init__(self, srv: "DHCPv6Server"):
        self.srv = srv

    def datagram_received(self, data: bytes, addr) -> None:
        self.srv._on_datagram(data, addr)


class DHCPv6Server:
    def __init__(self, cfg: Config, on_lease_change: Callable[[LeaseV6], None] | None = None,
                 shared_db=None, shared_lock=None):
        self.cfg = cfg
        self.v6cfg = cfg.dhcpv6
        self.on_lease_change = on_lease_change
        self.duid: bytes = bytes.fromhex(self.v6cfg.duid) if self.v6cfg.duid else generate_duid_llt()
        self.store = LeaseV6Store(cfg.server.database, db=shared_db, lock=shared_lock)
        self.scopes: dict[str, ScopeV6Config] = {s.name: s for s in cfg.scopes_v6}
        self.stats: Counter[str] = Counter()
        self._transport: asyncio.DatagramTransport | None = None
        self._lock = asyncio.Lock()
        self._cursors: dict[str, tuple[int, int]] = {}

    async def start(self) -> None:
        if not self.v6cfg.enabled:
            return
        sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        except OSError:
            pass
        sock.bind((self.v6cfg.listen, self.v6cfg.port))
        if self.v6cfg.listen in ("::", "0:0:0:0:0:0:0:0"):
            try:
                mreq = socket.inet_pton(socket.AF_INET6, "ff02::1:2") + (0).to_bytes(4, "little")
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, mreq)
            except OSError:
                pass
        sock.setblocking(False)
        loop = asyncio.get_running_loop()
        self._transport, _ = await loop.create_datagram_endpoint(lambda: _V6Protocol(self), sock=sock)
        log.info("DHCPv6 dinleniyor: [%s]:%d (DUID=%s, %d scope)",
                 self.v6cfg.listen, self.v6cfg.port, self.duid.hex(), len(self.scopes))

    async def stop(self) -> None:
        if self._transport:
            self._transport.close()
            self._transport = None
        self.store.close()

    def _on_datagram(self, data: bytes, addr) -> None:
        asyncio.get_running_loop().create_task(self._handle(data, addr))

    def _active_scope(self, link_addr: IPv6Address | None = None) -> ScopeV6Config | None:
        if link_addr is not None and link_addr != IPv6Address("::"):
            for s in self.scopes.values():
                if s.active and link_addr in s.prefix:
                    return s
            return None
        for s in self.scopes.values():
            if s.active:
                return s
        return None

    def _allocate(self, scope: ScopeV6Config, duid_hex: str, iaid: int,
                  requested: IPv6Address | None = None) -> IPv6Address | None:
        # 1) DUID rezervasyonu
        for r in scope.reservations:
            if r.duid == duid_hex:
                return r.ip
        now = time.time()
        leases = self.store.scope_leases(scope.name)
        reserved_ips = {int(r.ip) for r in scope.reservations}

        def excluded(ip_int: int) -> bool:
            ip = IPv6Address(ip_int)
            return any(r.start <= ip <= r.end for r in scope.exclusions) or ip_int in reserved_ips

        # 2) Mevcut kira
        existing = self.store.find_by_duid(scope.name, duid_hex, iaid)
        for l in existing:
            if l.state != LeaseState.DECLINED:
                return IPv6Address(l.ip)

        # 3) Talep edilen IP
        if requested is not None and any(r.start <= requested <= r.end for r in scope.ranges):
            ri = int(requested)
            cur = leases.get(ri)
            if not excluded(ri) and (cur is None or not cur.is_holding(now)):
                return requested

        # 4) Havuzdan O(1) imleçli (cursor) ilk boş adres
        if not scope.ranges:
            return None
        ranges_int = [(int(r.start), int(r.end)) for r in scope.ranges]
        excl_int = [(int(e.start), int(e.end)) for e in scope.exclusions]

        def is_excl(ip_int: int) -> bool:
            if ip_int in reserved_ips:
                return True
            for es, ee in excl_int:
                if es <= ip_int <= ee:
                    return True
            return False

        cur_idx, cur_ip = self._cursors.get(scope.name, (0, ranges_int[0][0]))
        if cur_idx >= len(ranges_int):
            cur_idx, cur_ip = 0, ranges_int[0][0]
        # İmleçten başlayarak tüm aralıkları en fazla 1 tur dolaş (sadece dolu/hariç tutulanları atlar)
        max_probes = len(leases) + len(reserved_ips) + 4096
        probed = 0
        for step in range(len(ranges_int) + 1):
            r_idx = (cur_idx + step) % len(ranges_int)
            start_i, end_i = ranges_int[r_idx]
            if step == 0:
                lo = cur_ip if start_i <= cur_ip <= end_i else start_i
                hi = end_i
            elif step == len(ranges_int):
                lo = start_i
                hi = min(cur_ip - 1, end_i) if start_i < cur_ip <= end_i + 1 else start_i - 1
            else:
                lo, hi = start_i, end_i
            ip_int = lo
            while ip_int <= hi and probed < max_probes:
                probed += 1
                if not is_excl(ip_int):
                    cur = leases.get(ip_int)
                    if cur is None or not cur.is_holding(now):
                        nxt_ip = ip_int + 1
                        if nxt_ip > end_i:
                            nxt_idx = (r_idx + 1) % len(ranges_int)
                            self._cursors[scope.name] = (nxt_idx, ranges_int[nxt_idx][0])
                        else:
                            self._cursors[scope.name] = (r_idx, nxt_ip)
                        return IPv6Address(ip_int)
                ip_int += 1
        return None

    def _common_opts(self, scope: ScopeV6Config | None) -> list[tuple[int, bytes]]:
        opts: list[tuple[int, bytes]] = []
        if self.v6cfg.preference:
            opts.append((OPT6_PREFERENCE, bytes([self.v6cfg.preference])))
        if scope:
            if scope.dns_servers:
                opts.append((OPT6_DNS_SERVERS, b"".join(x.packed for x in scope.dns_servers)))
            if scope.domain_search:
                opts.append((OPT6_DOMAIN_SEARCH, encode_domains_v6(scope.domain_search)))
        return opts

    async def _handle(self, data: bytes, addr) -> None:
        if not data:
            return
        # RFC 8415 RELAY-FORW (12) açma ve yanıtı RELAY-REPL (13) olarak sarma
        if data[0] == V6_RELAY_FORW:
            try:
                relay = RelayMessageV6.parse(data)
            except ValueError as e:
                self.stats["v6_malformed"] += 1
                log.debug("Hatalı DHCPv6 relay paketi %s: %s", addr, e)
                return
            inner = relay.get_option(OPT6_RELAY_MSG)
            if not inner:
                return
            self.stats["v6_rx_relay_forw"] += 1
            reply_bytes = await self._process_client_msg(inner, link_addr=relay.link_addr)
            if reply_bytes is None:
                return
            repl_opts: list[tuple[int, bytes]] = []
            iface_id = relay.get_option(OPT6_INTERFACE_ID)
            if iface_id is not None:
                repl_opts.append((OPT6_INTERFACE_ID, iface_id))
            repl_opts.append((OPT6_RELAY_MSG, reply_bytes))
            repl = RelayMessageV6(V6_RELAY_REPL, relay.hop_count, relay.link_addr, relay.peer_addr, repl_opts)
            if self._transport:
                self._transport.sendto(repl.build(), addr)
                self.stats["v6_tx_relay_repl"] += 1
            return

        reply_bytes = await self._process_client_msg(data, link_addr=None)
        if reply_bytes is not None and self._transport:
            dest = addr if self.v6cfg.reply_to_source else (addr[0], CLIENT_PORT_V6)
            self._transport.sendto(reply_bytes, dest)

    async def _process_client_msg(self, data: bytes, link_addr: IPv6Address | None = None) -> bytes | None:
        try:
            pkt = DHCPv6Packet.parse(data)
        except ValueError as e:
            self.stats["v6_malformed"] += 1
            log.debug("Hatalı DHCPv6 paketi: %s", e)
            return None

        cid = pkt.client_id
        if cid is None:
            return None
        duid_hex = cid.hex()
        self.stats[f"v6_rx_{pkt.msg_name.lower()}"] += 1

        if pkt.msg_type in (V6_REQUEST, V6_RENEW, V6_RELEASE, V6_DECLINE):
            if pkt.server_id is not None and pkt.server_id != self.duid:
                return None

        scope = self._active_scope(link_addr)
        reply_opts: list[tuple[int, bytes]] = [(OPT6_CLIENTID, cid), (OPT6_SERVERID, self.duid)]
        reply_type = V6_REPLY

        if pkt.msg_type == V6_INFORMATION_REQUEST:
            reply_opts += self._common_opts(scope)
        elif pkt.msg_type in (V6_SOLICIT, V6_REQUEST, V6_RENEW, V6_REBIND):
            reply_type = V6_ADVERTISE if pkt.msg_type == V6_SOLICIT else V6_REPLY
            commit_state = LeaseState.OFFERED if pkt.msg_type == V6_SOLICIT else LeaseState.ACTIVE
            now = time.time()
            async with self._lock:
                for ia in pkt.ia_nas:
                    if scope is None:
                        reply_opts.append((OPT6_IA_NA, IANA(ia.iaid, status=(STATUS_NO_ADDRS_AVAIL, "no active scope")).build()))
                        continue
                    req_ip = ia.addrs[0].ip if ia.addrs else None
                    ip = self._allocate(scope, duid_hex, ia.iaid, req_ip)
                    if ip is None:
                        self.stats["v6_pool_exhausted"] += 1
                        reply_opts.append((OPT6_IA_NA, IANA(ia.iaid, status=(STATUS_NO_ADDRS_AVAIL, "pool exhausted")).build()))
                        continue
                    pref, valid = scope.preferred_lifetime, scope.valid_lifetime
                    lease = LeaseV6(
                        ip=str(ip), scope=scope.name, duid=duid_hex, iaid=ia.iaid, hostname=None,
                        state=commit_state, starts=now, preferred=now + pref,
                        expires=now + (60 if commit_state == LeaseState.OFFERED else valid),
                        updated=now, owner=self.cfg.server.name,
                    )
                    self.store.save(lease)
                    if self.on_lease_change:
                        self.on_lease_change(lease)
                    out_ia = IANA(
                        iaid=ia.iaid, t1=pref // 2, t2=pref * 4 // 5,
                        addrs=[IAAddr(ip=ip, preferred=pref, valid=valid)],
                    )
                    reply_opts.append((OPT6_IA_NA, out_ia.build()))
            reply_opts += self._common_opts(scope)
        elif pkt.msg_type == V6_CONFIRM:
            reply_opts.append((OPT6_STATUS_CODE, encode_status(STATUS_SUCCESS, "confirmed")))
        elif pkt.msg_type == V6_RELEASE:
            now = time.time()
            async with self._lock:
                for ia in pkt.ia_nas:
                    for a in ia.addrs:
                        l = self.store.get(str(a.ip))
                        if l and l.duid == duid_hex:
                            l.state = LeaseState.RELEASED
                            l.expires = now
                            self.store.save(l)
                            if self.on_lease_change:
                                self.on_lease_change(l)
            reply_opts.append((OPT6_STATUS_CODE, encode_status(STATUS_SUCCESS, "released")))
        elif pkt.msg_type == V6_DECLINE:
            now = time.time()
            async with self._lock:
                for ia in pkt.ia_nas:
                    for a in ia.addrs:
                        l = self.store.get(str(a.ip))
                        if l and l.duid == duid_hex:
                            l.state = LeaseState.DECLINED
                            l.expires = now + self.cfg.server.decline_time
                            self.store.save(l)
                            if self.on_lease_change:
                                self.on_lease_change(l)
            reply_opts.append((OPT6_STATUS_CODE, encode_status(STATUS_SUCCESS, "declined")))
        else:
            return None

        reply = DHCPv6Packet(msg_type=reply_type, txid=pkt.txid, options=reply_opts)
        self.stats[f"v6_tx_{reply.msg_name.lower()}"] += 1
        return reply.build()

    # ---------------------------------------------------------------- yönetim
    def add_reservation(self, scope_name: str, duid: str, ip: str, hostname: str | None = None,
                        description: str = "") -> ReservationV6:
        sc = self.scopes.get(scope_name)
        if sc is None:
            raise KeyError(f"DHCPv6 scope bulunamadı: {scope_name}")
        clean_duid = re.sub(r"[^0-9a-fA-F]", "", duid).lower()
        if len(clean_duid) < 4 or len(clean_duid) % 2 != 0:
            raise ValueError(f"Geçersiz DUID: {duid!r}")
        addr = IPv6Address(ip.strip())
        if addr not in sc.prefix:
            raise ValueError(f"IPv6 {addr} prefix {sc.prefix} dışında")
        if any(r.duid == clean_duid or r.ip == addr for r in sc.reservations):
            raise ValueError(f"Yinelenen IPv6 rezervasyonu: {clean_duid} / {addr}")
        res = ReservationV6(duid=clean_duid, ip=addr, hostname=hostname or None, description=description)
        sc.reservations.append(res)
        return res

    def remove_reservation(self, scope_name: str, duid: str) -> bool:
        sc = self.scopes.get(scope_name)
        if sc is None:
            raise KeyError(f"DHCPv6 scope bulunamadı: {scope_name}")
        clean = re.sub(r"[^0-9a-fA-F]", "", duid).lower()
        before = len(sc.reservations)
        sc.reservations = [r for r in sc.reservations if r.duid != clean]
        return len(sc.reservations) < before
    def add_scope(self, raw: dict) -> ScopeV6Config:
        sc = parse_scope_v6(raw)
        if sc.name in self.scopes:
            raise ValueError(f"DHCPv6 scope zaten mevcut: {sc.name}")
        for ex in self.scopes.values():
            if ex.prefix.overlaps(sc.prefix):
                raise ValueError(f"DHCPv6 prefix çakışıyor: {sc.prefix} / {ex.prefix}")
        self.scopes[sc.name] = sc
        self.cfg.scopes_v6.append(sc)
        return sc

    def delete_scope(self, name: str) -> bool:
        if name not in self.scopes:
            return False
        del self.scopes[name]
        self.cfg.scopes_v6 = [s for s in self.cfg.scopes_v6 if s.name != name]
        return True

    def scope_summary(self, sc: ScopeV6Config) -> dict:
        leases = self.store.all(scope=sc.name, state=LeaseState.ACTIVE)
        return {
            "name": sc.name,
            "prefix": str(sc.prefix),
            "description": sc.description,
            "active": sc.active,
            "ranges": [str(r) for r in sc.ranges],
            "preferred_lifetime": sc.preferred_lifetime,
            "valid_lifetime": sc.valid_lifetime,
            "dns_servers": [str(x) for x in sc.dns_servers],
            "domain_search": list(sc.domain_search),
            "active_leases": len(leases),
            "reservations": [{"duid": r.duid, "ip": str(r.ip), "hostname": r.hostname,
                              "description": r.description} for r in sc.reservations],
        }

    def status(self) -> dict:
        return {
            "enabled": self.v6cfg.enabled,
            "listen": f"[{self.v6cfg.listen}]:{self.v6cfg.port}",
            "duid": self.duid.hex(),
            "stats": dict(self.stats),
            "scopes": [self.scope_summary(s) for s in self.scopes.values()],
        }
