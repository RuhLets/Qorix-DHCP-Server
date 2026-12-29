"""Ana DHCP sunucu motoru (transport'tan bağımsız asyncio motoru)."""
from __future__ import annotations

import asyncio
import logging
import os
import struct
import time
from collections import Counter, defaultdict, deque
from datetime import datetime
from ipaddress import IPv4Address
from pathlib import Path

from .. import __version__
from ..auth.ad import AdAuthenticator
from ..auth.users import UserStore
from ..config.persistence import config_to_dict, save_config
from ..config.schema import (INFINITE, ActiveDirectorySettings, Config, DdnsSettings,
                             FailoverSettings, Policy, Reservation, ScopeConfig,
                             SuperscopeConfig, SyslogSettings, _options as parse_options,
                             _policy as parse_policy, _range as parse_range, _scope as parse_scope,
                             load_config, normalize_mac, parse_config, parse_duration)
from ..ha.failover import FailoverManager, FOState
from ..observability.audit import AuditLog
from ..observability.syslog_fwd import SyslogForwarder
from ..protocol.fingerprint import fingerprint_packet
from ..protocol.options import decode_option, option_name, register_option
from ..protocol.oui import lookup_vendor
from ..tools.win_import import parse_windows_dhcp_xml
from ..protocol.packet import (BOOTREQUEST, BROADCAST_FLAG, DHCPACK, DHCPDECLINE, DHCPDISCOVER,
                               DHCPINFORM, DHCPNAK, DHCPOFFER, DHCPRELEASE, DHCPREQUEST,
                               MSG_TYPE_NAMES, OPT_CLIENT_FQDN, OPT_LEASE_TIME, OPT_MESSAGE,
                               OPT_MSG_TYPE, OPT_REBINDING_TIME, OPT_RELAY_AGENT, OPT_RENEWAL_TIME,
                               OPT_SERVER_ID, OPT_SUBNET_MASK, ZERO_IP, DHCPPacket, PacketError)
from ..storage import BAD_ADDRESS_KEY, Lease, LeaseRepository, LeaseState, LeaseStore
from ..transport import Address, Interface, Transport, create_transport
from .allocator import Allocator, PingChecker
from .ddns import DdnsManager, parse_option81
from .filters import MacFilter
from .policies import ClientInfo, select_policy
from .ratelimit import DhcpRateLimiter
from .scope import Scope, ScopeManager
from .v6_engine import DHCPv6Server

log = logging.getLogger("pydhcpd.engine")

SERVER_PORT = 67
CLIENT_PORT = 68
FAR_FUTURE = 100 * 365 * 86400


def client_key(pkt: DHCPPacket) -> str:
    cid = pkt.client_id
    return cid.hex() if cid else pkt.mac


def hash_key(pkt: DHCPPacket) -> bytes:
    return pkt.client_id or pkt.hwaddr


class DHCPServer:
    def __init__(self, cfg: Config, transport: Transport | None = None,
                 store: LeaseRepository | None = None):
        self.cfg = cfg
        self.started_at = time.time()
        self.running = False
        self.transport: Transport = transport or create_transport(cfg)
        self.store: LeaseRepository = store or LeaseStore(cfg.server.database, backup_dir=cfg.server.backup_dir)
        self.scopes = ScopeManager(cfg)
        self.syslog = SyslogForwarder(cfg.syslog, cfg.server.name)
        self.ad = AdAuthenticator(cfg.active_directory, cfg.api.token)
        self.users = UserStore(self.store._db, self.store._lock, cfg.api.token, cfg.active_directory.session_ttl)
        self.audit = AuditLog(cfg.logging.audit_dir, cfg.logging.audit_enabled, syslog=self.syslog)
        self.filter = MacFilter(cfg.filters)
        self.rate_limiter = DhcpRateLimiter()
        self.rogue_servers: list[dict] = []
        self._last_rogue_scan: int = 0
        pc = cfg.server.ping_check
        self.allocator = Allocator(self.store, PingChecker(pc.attempts, pc.timeout_ms) if pc.enabled else None,
                                   cfg.server.decline_time, cfg.server.name, on_conflict=self._on_conflict)
        self.ddns = DdnsManager(cfg.ddns)
        shared_db = getattr(self.store, "_db", None)
        shared_lock = getattr(self.store, "_lock", None)
        self.v6 = DHCPv6Server(cfg, on_lease_change=lambda l: self.failover.publish_v6(l),
                               shared_db=shared_db, shared_lock=shared_lock)
        self.failover = FailoverManager(cfg.failover, self.store, cfg.server.name,
                                        on_state_change=self._on_failover_state,
                                        v6_store=self.v6.store,
                                        get_shared_config=self.export_shared_config,
                                        on_config_sync=self.apply_shared_config)
        self.stats: Counter[str] = Counter()
        self.packet_log: deque[dict] = deque(maxlen=1000)
        self.interfaces: dict[str, Interface] = {}
        self._locks: defaultdict[str, asyncio.Lock] = defaultdict(asyncio.Lock)
        self._pending: set[asyncio.Task] = set()
        self._bg: list[asyncio.Task] = []
        self.api = None

    # ================================================================ yaşam döngüsü
    async def start(self) -> None:
        ifaces = await self.transport.start(self.on_datagram)
        for iface in ifaces:
            self.interfaces[iface.name] = iface
        await self.failover.start()
        await self.v6.start()
        if self.cfg.api.enabled:
            from ..api.app import ApiServer
            self.api = ApiServer(self)
            await self.api.start()
        self._bg.append(asyncio.create_task(self._maintenance_loop()))
        self._bg.append(asyncio.create_task(self._auto_backup_loop()))
        self._bg.append(asyncio.create_task(self._rogue_monitor_loop()))
        self.running = True
        self.audit.log(0)
        log.info("Qorix DHCP %s başladı: transport=%s, %d scope, failover=%s",
                 __version__, self.cfg.server.transport, len(self.scopes.scopes),
                 self.failover.state.value)

    async def stop(self) -> None:
        log.info("Sunucu durduruluyor...")
        self.running = False
        for t in self._bg:
            t.cancel()
        await asyncio.gather(*self._bg, return_exceptions=True)
        self._bg.clear()
        if self._pending:
            await asyncio.gather(*list(self._pending), return_exceptions=True)
        await self.transport.stop()
        await self.v6.stop()
        if self.api:
            await self.api.stop()
        await self.failover.stop()
        self.audit.log(1)
        self.audit.close()
        self.syslog.close()
        self.store.close()

    async def _auto_backup_loop(self) -> None:
        """Her 6 saatte bir otomatik çevrimiçi yedek alır ve son 14 yedeği saklar."""
        while True:
            await asyncio.sleep(6 * 3600)
            try:
                res = await asyncio.to_thread(self.create_backup)
                self._prune_backups(keep=14)
                log.info("Otomatik zamanlanmış yedek alındı: %s", res["file"])
            except Exception:  # noqa: BLE001
                log.exception("Otomatik yedekleme hatası")

    def _prune_backups(self, keep: int = 14) -> None:
        bdir = Path(self.cfg.server.backup_dir)
        if not bdir.exists():
            return
        files = sorted(bdir.glob("*.db"), key=lambda p: p.stat().st_mtime, reverse=True)
        for old in files[keep:]:
            try:
                old.unlink()
            except OSError:
                pass

    async def _rogue_monitor_loop(self) -> None:
        """Arka planda periyodik (30 dk) yetkisiz (Rogue) DHCP sunucusu taraması yapar."""
        await asyncio.sleep(20)
        while True:
            try:
                await self.scan_rogue_dhcp()
            except Exception:  # noqa: BLE001
                log.debug("Rogue DHCP tarama hatası", exc_info=True)
            await asyncio.sleep(1800)

    async def scan_rogue_dhcp(self) -> dict:
        """Ağda yetkisiz (Rogue) DHCP sunucusu olup olmadığını tarar."""
        from .rogue import probe_dhcp_servers
        found = await asyncio.to_thread(probe_dhcp_servers, 0.9, None)
        trusted = {str(x) for x in self._server_ids()}
        if self.cfg.failover.enabled and self.cfg.failover.peer:
            trusted.add(self.cfg.failover.peer)
        if self.cfg.server.transport == "udp":
            trusted.add("127.0.0.1")
            trusted.add(str(self.cfg.server.udp.interface_address))
        rogues = [s for s in found if s.get("server_id") not in trusted and s.get("source_ip") not in trusted]
        self.rogue_servers = rogues
        self._last_rogue_scan = int(time.time())
        for r in rogues:
            self.audit.log(43, ip=r.get("server_id", ""), description=f"Yetkisiz (Rogue) DHCP tespit edildi: {r.get('server_id')} -> {r.get('offered_ip')}")
            log.warning("KRİTİK: Yetkisiz (Rogue) DHCP sunucusu tespit edildi: %s", r)
        return {"last_scan": self._last_rogue_scan, "detected": rogues, "total_seen": len(found)}

    async def _maintenance_loop(self) -> None:
        ticks = 0
        while True:
            await asyncio.sleep(self.cfg.server.expiry_interval)
            ticks += 1
            try:
                now = time.time()
                for old_state, lease in self.store.expire(now):
                    if old_state == LeaseState.ACTIVE:
                        self.audit.log(17, lease.ip, lease.hostname or "", lease.mac, lease.scope)
                        self._log_history("EXPIRE", lease)
                        log.info("Kira süresi doldu: %s (%s)", lease.ip, lease.mac)
                        if self.ddns.enabled and lease.hostname:
                            self._spawn_bg(self.ddns.delete_async(lease.hostname, IPv4Address(lease.ip)))
                purged = self.store.purge(now - self.cfg.server.expired_retention)
                if purged:
                    log.debug("%d eski kira kaydı temizlendi", purged)
                self.v6.store.expire(now)
                if ticks % 10 == 0 and hasattr(self.store, "checkpoint"):
                    self.store.checkpoint()
                if ticks % 120 == 0 and hasattr(self.store, "purge_history"):
                    ph = self.store.purge_history(180)
                    if ph:
                        log.info("180 günden eski %d kira geçmişi kaydı temizlendi", ph)
            except Exception:  # noqa: BLE001
                log.exception("Bakım döngüsü hatası")

    def _spawn_bg(self, coro) -> None:
        try:
            task = asyncio.get_running_loop().create_task(coro)
        except RuntimeError:
            coro.close()
            return
        self._pending.add(task)
        task.add_done_callback(self._task_done)

    # ================================================================ paket alımı
    def on_datagram(self, data: bytes, addr: Address, iface: Interface) -> None:
        self._spawn_bg(self._handle(data, addr, iface))

    def _task_done(self, task: asyncio.Task) -> None:
        self._pending.discard(task)
        if not task.cancelled() and task.exception():
            log.error("Paket işleme hatası", exc_info=task.exception())

    async def _handle(self, data: bytes, addr: Address | None, iface: Interface) -> None:
        try:
            pkt = DHCPPacket.parse(data)
        except PacketError as e:
            self.stats["malformed"] += 1
            log.debug("Hatalı paket %s: %s", addr, e)
            return
        if pkt.op != BOOTREQUEST:
            return
        mt = pkt.msg_type
        if mt is None:
            await self._on_bootp(pkt, iface, addr)
            return
        self.stats[f"rx_{MSG_TYPE_NAMES.get(mt, str(mt)).lower()}"] += 1
        req_ip_or_ci = pkt.requested_ip or (pkt.ciaddr if pkt.ciaddr != ZERO_IP else None)
        req_scope = self.scopes.find_by_ip(req_ip_or_ci, active_only=True) if req_ip_or_ci else None
        self._record_packet(
            "RX", MSG_TYPE_NAMES.get(mt, str(mt)), pkt.mac,
            str(req_ip_or_ci or ""),
            self._effective_hostname(pkt, req_scope, req_ip_or_ci), str(pkt.giaddr) if pkt.giaddr != ZERO_IP else "",
            iface.name,
            pkt.relay_circuit_id or "", pkt.relay_remote_id or "",
        )
        log.debug("<- %s via %s from %s", pkt.summary(), iface.name, addr)

        ok_rl, rl_reason = self.rate_limiter.allow(pkt.mac, is_discover=(mt == DHCPDISCOVER))
        if not ok_rl:
            self.stats["rate_limited"] += 1
            if "flood" in rl_reason:
                self.audit.log(42, mac=pkt.mac, hostname=pkt.hostname or "",
                               description=f"DHCP DoS/Flood engellendi: {rl_reason}")
                log.warning("DHCP hız limiti aşıldı: mac=%s sebep=%s", pkt.mac, rl_reason)
            return

        if not self.filter.is_allowed(pkt.mac):
            self.stats["filtered"] += 1
            self.audit.log(40, mac=pkt.mac, hostname=pkt.hostname or "")
            log.info("MAC filtresi nedeniyle reddedildi: %s", pkt.mac)
            return

        handler = {
            DHCPDISCOVER: self._on_discover,
            DHCPREQUEST: self._on_request,
            DHCPRELEASE: self._on_release,
            DHCPDECLINE: self._on_decline,
            DHCPINFORM: self._on_inform,
        }.get(mt)
        if handler:
            await handler(pkt, iface, addr)

    # ================================================================ yardımcılar
    def _server_ip(self, iface: Interface) -> IPv4Address:
        return self.cfg.server.server_id or iface.address

    def _server_ids(self) -> set[IPv4Address]:
        ids = {i.address for i in self.interfaces.values()}
        if self.cfg.server.server_id:
            ids.add(self.cfg.server.server_id)
        return ids

    def _candidate_scopes(self, pkt: DHCPPacket, iface: Interface) -> list[Scope]:
        link = pkt.link_selection
        if link is None and pkt.giaddr != ZERO_IP:
            link = pkt.giaddr
        if link is None:
            link = iface.address
        return self.scopes.candidates(link)

    def _lease_time(self, scope: Scope, policy: Policy | None) -> int:
        lt = policy.lease_time if policy and policy.lease_time else scope.cfg.lease_time
        return self.failover.max_lease_time(scope.name, lt)

    def _merged_options(self, scope: Scope | None, policy: Policy | None, info: ClientInfo | None,
                        mac: str) -> dict[int, bytes]:
        """Öncelik (Windows ile aynı): sunucu < sunucu policy < scope < scope policy < rezervasyon."""
        merged = dict(self.cfg.server_options)
        if info is not None:
            sp = select_policy(self.cfg.server_policies, info)
            if sp:
                merged.update(sp.options)
        if scope is not None:
            merged.update(scope.cfg.options)
            if policy:
                merged.update(policy.options)
            res = scope.reservation_for(mac)
            if res:
                merged.update(res.options)
        return merged

    def _log_history(self, action: str, lease: Lease) -> None:
        if hasattr(self.store, "record_history"):
            try:
                self.store.record_history(
                    action=action,
                    ip=lease.ip,
                    mac=lease.mac,
                    scope=lease.scope,
                    hostname=lease.hostname,
                    starts=lease.starts,
                    expires=lease.expires,
                    circuit_id=lease.circuit_id,
                    remote_id=lease.remote_id,
                    server=self.cfg.server.name,
                )
            except Exception:  # noqa: BLE001
                log.debug("Kira geçmişi yazılamadı", exc_info=True)

    @staticmethod
    def _pkt_hostname(pkt: DHCPPacket) -> str | None:
        if pkt.hostname:
            return pkt.hostname
        if OPT_CLIENT_FQDN in pkt.options:
            parsed81 = parse_option81(pkt.options[OPT_CLIENT_FQDN])
            if parsed81 and parsed81.name:
                return parsed81.name.split(".")[0] or parsed81.name
        return None

    def _effective_hostname(self, pkt: DHCPPacket, scope: Scope | None = None, ip: IPv4Address | None = None) -> str:
        h = self._pkt_hostname(pkt)
        if h:
            return h
        if ip is not None and ip != ZERO_IP:
            l = self.store.get(str(ip))
            if l and l.hostname:
                return l.hostname
        if scope is not None:
            r = scope.reservation_for(pkt.mac)
            if r and r.hostname:
                return r.hostname
        return ""

    def _commit(self, scope: Scope, ip: IPv4Address, pkt: DHCPPacket, key: str, state: str,
                duration: int) -> Lease | None:
        now = time.time()
        old = self.store.get(str(ip))
        pkt_host = self._pkt_hostname(pkt)
        res = scope.reservation_for(pkt.mac)
        hostname = pkt_host or (old.hostname if old and old.client_key == key else None) or (res.hostname if res else None)
        circuit_id = pkt.relay_circuit_id or (old.circuit_id if old and old.client_key == key else None)
        remote_id = pkt.relay_remote_id or (old.remote_id if old and old.client_key == key else None)
        fp = fingerprint_packet(pkt)
        prev_fp = old.device_type if (old and old.client_key == key) else None
        # Daha spesifik önceki parmak izini (DISCOVER'da PRL+VendorClass varken RENEW'de yoksa) koru
        device_type = prev_fp if (prev_fp and fp in ("Bilinmeyen Cihaz", "Bilgisayar / İstemci", "Sanal / Özel Cihaz")) else fp
        expires = now + (FAR_FUTURE if duration >= INFINITE else duration)
        lease = Lease(ip=str(ip), scope=scope.name, mac=pkt.mac, client_key=key, hostname=hostname,
                      state=state, starts=now, expires=expires, updated=now, owner=self.cfg.server.name,
                      circuit_id=circuit_id, remote_id=remote_id, device_type=device_type)
        self.store.save(lease)
        self.failover.publish(lease)
        if state == LeaseState.ACTIVE and res is not None and pkt_host and pkt_host != (res.hostname or ""):
            res.hostname = pkt_host
            self.persist_config()
            log.info("Rezervasyon istemci adı güncellendi: %s -> %s (%s)", res.mac, pkt_host, scope.name)
        return old

    def _build_reply(self, req: DHCPPacket, mtype: int, iface: Interface, scope: Scope | None,
                     yiaddr: IPv4Address | None, lease_time: int | None, policy: Policy | None,
                     info: ClientInfo | None) -> DHCPPacket:
        r = DHCPPacket(op=2, htype=req.htype, hlen=req.hlen, xid=req.xid, flags=req.flags,
                       giaddr=req.giaddr, chaddr=req.chaddr)
        if mtype == DHCPACK and req.ciaddr != ZERO_IP:
            r.ciaddr = req.ciaddr
        r.yiaddr = yiaddr or ZERO_IP
        r.options[OPT_MSG_TYPE] = bytes([mtype])
        r.options[OPT_SERVER_ID] = self._server_ip(iface).packed
        if mtype != DHCPNAK:
            if lease_time is not None:
                if lease_time >= INFINITE:
                    t1 = t2 = INFINITE
                else:
                    t1, t2 = lease_time // 2, lease_time * 7 // 8
                r.options[OPT_LEASE_TIME] = struct.pack("!I", min(lease_time, INFINITE))
                r.options[OPT_RENEWAL_TIME] = struct.pack("!I", t1)
                r.options[OPT_REBINDING_TIME] = struct.pack("!I", t2)
            if scope is not None:
                r.options[OPT_SUBNET_MASK] = scope.network.netmask.packed
                if scope.cfg.next_server:
                    r.siaddr = scope.cfg.next_server
                if scope.cfg.boot_file:
                    r.file = scope.cfg.boot_file.encode()
            prl = req.parameter_request_list
            merged = self._merged_options(scope, policy, info, req.mac)
            # PXE (SCCM/WDS) option 60/66/67 PRL'de olmasa bile gönderilmeli ve BOOTP header'a da yazılmalı
            always_send = {60, 66, 67}
            for code, val in merged.items():
                if code not in r.options and (prl is None or code in prl or code in always_send):
                    r.options[code] = val
            if 66 in merged:
                tftp_str = merged[66].decode("ascii", errors="ignore").rstrip("\x00")
                try:
                    r.siaddr = IPv4Address(tftp_str)
                except ValueError:
                    pass
                r.sname = merged[66][:64]
            if 67 in merged:
                r.file = merged[67][:128]
        if OPT_RELAY_AGENT in req.options:  # RFC 3046: aynen geri gönderilir
            r.options[OPT_RELAY_AGENT] = req.options[OPT_RELAY_AGENT]
        return r

    def _send(self, reply: DHCPPacket, req: DHCPPacket, iface: Interface,
              source: Address | None = None) -> None:
        """RFC 2131 4.1 hedef seçimi."""
        if req.giaddr != ZERO_IP:
            dest, port = str(req.giaddr), SERVER_PORT
            if reply.msg_type == DHCPNAK:
                reply.flags |= BROADCAST_FLAG
        elif reply.msg_type == DHCPNAK:
            dest, port = "255.255.255.255", CLIENT_PORT
        elif req.ciaddr != ZERO_IP:
            dest, port = str(req.ciaddr), CLIENT_PORT
        else:
            dest, port = "255.255.255.255", CLIENT_PORT
        try:
            self.transport.send(iface, reply.build(), (dest, port), source=source)
        except OSError as e:
            log.error("Gönderim hatası %s:%d: %s", dest, port, e)
            return
        self.stats[f"tx_{reply.msg_type_name.lower()}"] += 1
        tx_ip = reply.yiaddr if reply.yiaddr != ZERO_IP else (req.ciaddr if req.ciaddr != ZERO_IP else None)
        tx_scope = self.scopes.find_by_ip(tx_ip, active_only=True) if tx_ip else None
        self._record_packet(
            "TX", MSG_TYPE_NAMES.get(reply.msg_type or 0, "BOOTP"), req.mac,
            str(tx_ip or ""),
            self._effective_hostname(req, tx_scope, tx_ip), str(req.giaddr) if req.giaddr != ZERO_IP else "",
            iface.name,
            req.relay_circuit_id or "", req.relay_remote_id or "",
        )
        log.info("-> %s %s mac=%s ip=%s dst=%s", MSG_TYPE_NAMES.get(reply.msg_type or 0), iface.name,
                 req.mac, reply.yiaddr, dest)

    def _record_packet(self, direction: str, msg_type: str, mac: str, ip: str,
                       hostname: str, giaddr: str, iface_name: str,
                       circuit_id: str = "", remote_id: str = "") -> None:
        self.packet_log.appendleft({
            "ts": round(time.time(), 3),
            "time": datetime.now().strftime("%H:%M:%S"),
            "dir": direction,
            "type": msg_type,
            "mac": mac,
            "vendor": lookup_vendor(mac),
            "ip": ip,
            "hostname": hostname,
            "giaddr": giaddr,
            "iface": iface_name,
            "circuit_id": circuit_id,
            "remote_id": remote_id,
        })

    def _nak(self, pkt: DHCPPacket, iface: Interface, reason: str, source: Address | None = None) -> None:
        r = self._build_reply(pkt, DHCPNAK, iface, None, None, None, None, None)
        r.options[OPT_MESSAGE] = reason.encode()[:255]
        self.audit.log(15, str(pkt.requested_ip or pkt.ciaddr), pkt.hostname or "", pkt.mac,
                       description=f"Reddedildi (NAK): {reason}")
        self._send(r, pkt, iface, source)

    def _on_conflict(self, scope: Scope, ip: IPv4Address) -> None:
        self.stats["conflicts"] += 1
        self.audit.log(13, str(ip), "BAD_ADDRESS", "", scope.name, "IP Çakışması (Ping)")
        bad = self.store.get(str(ip))
        if bad is not None:
            self.failover.publish(bad)
            self._log_history("CONFLICT", bad)

    def _on_failover_state(self, old: FOState, new: FOState) -> None:
        self.audit.log(41, description=f"HA Durumu: {old.value} -> {new.value}")

    # ================================================================ DISCOVER
    async def _on_discover(self, pkt: DHCPPacket, iface: Interface, source: Address | None) -> None:
        scopes = self._candidate_scopes(pkt, iface)
        if not scopes:
            self.stats["no_scope"] += 1
            log.info("Uygun scope yok: mac=%s giaddr=%s iface=%s", pkt.mac, pkt.giaddr, iface.name)
            return
        key, hkey, info = client_key(pkt), hash_key(pkt), ClientInfo.from_packet(pkt)
        chosen = None
        for scope in scopes:
            if not self.failover.should_serve(hkey, scope.name):
                self.stats["failover_drop"] += 1
                self.audit.log(36, mac=pkt.mac, scope=scope.name)
                return
            policy = scope.select_policy(info)
            async with self._locks[scope.name]:
                ip = await self.allocator.allocate(
                    scope, key, pkt.mac, pkt.requested_ip, policy,
                    ip_filter=lambda i, s=scope.name: self.failover.can_allocate(s, i))
                if ip is None:
                    continue
                lease_time = self._lease_time(scope, policy)
                cur = self.store.get(str(ip))
                if not (cur and cur.client_key == key and cur.state == LeaseState.ACTIVE
                        and cur.expires > time.time()):
                    self._commit(scope, ip, pkt, key, LeaseState.OFFERED, self.cfg.server.offer_timeout)
            chosen = (scope, ip, policy, lease_time)
            break
        if chosen is None:
            self.stats["pool_exhausted"] += 1
            names = ",".join(s.name for s in scopes)
            self.audit.log(14, mac=pkt.mac, scope=names)
            log.warning("Adres havuzu dolu: %s (istemci %s)", names, pkt.mac)
            return
        scope, ip, policy, lease_time = chosen
        reply = self._build_reply(pkt, DHCPOFFER, iface, scope, ip, lease_time, policy, info)
        if scope.cfg.offer_delay_ms:  # Windows: split-scope gecikmesi
            await asyncio.sleep(scope.cfg.offer_delay_ms / 1000)
        self._send(reply, pkt, iface, source)

    # ================================================================ REQUEST
    async def _on_request(self, pkt: DHCPPacket, iface: Interface, source: Address | None) -> None:
        key, hkey = client_key(pkt), hash_key(pkt)
        sid, req_ip = pkt.server_id, pkt.requested_ip
        authoritative = self.cfg.server.authoritative

        if sid is not None:  # ---- SELECTING
            if sid not in self._server_ids():
                n = self.store.delete_offers(key, self.cfg.server.name)
                if n:
                    log.debug("%s başka sunucuyu seçti (%s), teklif geri alındı", pkt.mac, sid)
                return
            ip = req_ip or (pkt.ciaddr if pkt.ciaddr != ZERO_IP else None)
            if ip is None:
                return
            scope = next((s for s in self._candidate_scopes(pkt, iface) if s.contains(ip)), None)
            if scope is None:
                self._nak(pkt, iface, "requested address not on this network", source)
                return
            await self._ack_if_valid(pkt, iface, scope, ip, key, allow_new=True, nak_on_fail=True,
                                     source=source)
            return

        if req_ip is not None:  # ---- INIT-REBOOT
            candidates = self._candidate_scopes(pkt, iface)
            scope = next((s for s in candidates if s.contains(req_ip)), None)
            if scope is None:
                if candidates and authoritative:
                    self._nak(pkt, iface, "wrong network", source)
                return
            if not self.failover.should_serve(hkey, scope.name):
                return
            await self._ack_if_valid(pkt, iface, scope, req_ip, key,
                                     allow_new=authoritative, nak_on_fail=authoritative, source=source)
            return

        if pkt.ciaddr != ZERO_IP:  # ---- RENEWING / REBINDING
            ip = pkt.ciaddr
            scope = self.scopes.find_by_ip(ip, active_only=True)
            if scope is None:
                return
            lease = self.store.get(str(ip))
            if lease is None:
                return  # RFC 2131 4.3.2: kaydı bilinmiyorsa sessiz kal
            if lease.client_key != key:
                if lease.is_holding(time.time()):
                    self._nak(pkt, iface, "address leased to another client", source)
                return
            if not self.failover.should_serve(hkey, scope.name, renewal=True):
                return
            await self._ack_if_valid(pkt, iface, scope, ip, key, allow_new=False, nak_on_fail=True,
                                     source=source)

    async def _ack_if_valid(self, pkt: DHCPPacket, iface: Interface, scope: Scope, ip: IPv4Address,
                            key: str, allow_new: bool, nak_on_fail: bool,
                            source: Address | None = None) -> None:
        info = ClientInfo.from_packet(pkt)
        async with self._locks[scope.name]:
            now = time.time()
            ip_int = int(ip)
            lease = self.store.get(str(ip))
            reservation = scope.reservation_for(pkt.mac)
            policy = scope.select_policy(info)
            allowed_ranges = scope.allocation_ranges(policy)
            ok, reason = False, ""
            if reservation is not None:
                ok = reservation.ip == ip
                reason = "client has a reservation for another address"
            elif scope.reservation_owner(ip_int) is not None:
                reason = "address reserved for another client"
            elif not scope.in_ranges(ip_int, allowed_ranges):
                reason = "address not in policy/pool range"
            elif lease is not None and lease.client_key == key and lease.state != LeaseState.DECLINED:
                ok = True
            elif lease is not None and lease.is_holding(now):
                reason = "address in use"
            elif allow_new and self.failover.can_allocate(scope.name, ip_int):
                ok = True
            else:
                reason = "no lease record"
            if not ok:
                if nak_on_fail:
                    self._nak(pkt, iface, reason, source)
                else:
                    log.debug("REQUEST yok sayıldı %s %s: %s", pkt.mac, ip, reason)
                return
            lease_time = self._lease_time(scope, policy)
            old = self._commit(scope, ip, pkt, key, LeaseState.ACTIVE, lease_time)

        renewed = (old is not None and old.client_key == key and old.state == LeaseState.ACTIVE
                   and old.expires > now)
        cur_lease = self.store.get(str(ip))
        resolved_host = (cur_lease.hostname if cur_lease else None) or self._pkt_hostname(pkt) or ""
        self.audit.log(11 if renewed else 10, str(ip), resolved_host, pkt.mac, scope.name)
        if cur_lease is not None:
            self._log_history("RENEW" if renewed else "ASSIGN", cur_lease)
        reply = self._build_reply(pkt, DHCPACK, iface, scope, ip, lease_time, policy, info)
        if self.ddns.enabled:
            opt81 = parse_option81(pkt.options[OPT_CLIENT_FQDN]) if OPT_CLIENT_FQDN in pkt.options else None
            do_upd, fqdn, reply_opt81 = self.ddns.decide_update(opt81, pkt.hostname)
            if reply_opt81 is not None:
                reply.options[OPT_CLIENT_FQDN] = reply_opt81
            if do_upd and fqdn:
                self._spawn_bg(self.ddns.update_async(fqdn, ip, hash_key(pkt)))
        self._send(reply, pkt, iface, source)

    # ================================================================ BOOTP / RELEASE / DECLINE / INFORM
    async def _on_bootp(self, pkt: DHCPPacket, iface: Interface, source: Address | None) -> None:
        """Windows Scope 'DHCP / BOOTP / Both' uyumluluğu: izin verilen scope'larda BOOTP yanıtı."""
        ok_rl, rl_reason = self.rate_limiter.allow(pkt.mac, is_discover=True)
        if not ok_rl:
            self.stats["rate_limited"] += 1
            if "flood" in rl_reason:
                self.audit.log(42, mac=pkt.mac, hostname=pkt.hostname or "",
                               description=f"DHCP DoS/Flood engellendi: {rl_reason}")
                log.warning("DHCP hız limiti aşıldı: mac=%s sebep=%s", pkt.mac, rl_reason)
            return

        if not self.filter.is_allowed(pkt.mac):
            self.stats["filtered"] += 1
            return
        scopes = [s for s in self._candidate_scopes(pkt, iface) if s.cfg.allow_bootp]
        if not scopes:
            self.stats["bootp_ignored"] += 1
            return
        key = client_key(pkt)
        for scope in scopes:
            res = scope.reservation_for(pkt.mac)
            ip = res.ip if res else await self.allocator.allocate(scope, key, pkt.mac, None, None)
            if ip is None:
                continue
            self._commit(scope, ip, pkt, key, LeaseState.ACTIVE, scope.cfg.lease_time)
            reply = self._build_reply(pkt, DHCPACK, iface, scope, ip, None, None, ClientInfo.from_packet(pkt))
            reply.options.pop(OPT_MSG_TYPE, None)  # Saf BOOTP paketinde option 53 olmaz
            self.stats["tx_bootp"] += 1
            self.audit.log(10, str(ip), pkt.hostname or "", pkt.mac, scope.name, "BOOTP Kira Atandı")
            self._send(reply, pkt, iface, source)
            return
        self.stats["pool_exhausted"] += 1
    async def _on_release(self, pkt: DHCPPacket, iface: Interface, source: Address | None) -> None:
        if pkt.ciaddr == ZERO_IP:
            return
        lease = self.store.get(str(pkt.ciaddr))
        if not lease or lease.client_key != client_key(pkt) or lease.state != LeaseState.ACTIVE:
            return
        lease.state = LeaseState.RELEASED
        lease.expires = time.time()
        self.store.save(lease)
        self.failover.publish(lease)
        self._log_history("RELEASE", lease)
        if self.ddns.enabled and lease.hostname:
            self._spawn_bg(self.ddns.delete_async(lease.hostname, IPv4Address(lease.ip), hash_key(pkt)))
        self.audit.log(12, lease.ip, lease.hostname or "", lease.mac, lease.scope)
        log.info("Kira bırakıldı: %s (%s)", lease.ip, lease.mac)

    async def _on_decline(self, pkt: DHCPPacket, iface: Interface, source: Address | None) -> None:
        ip = pkt.requested_ip
        if ip is None:
            return
        lease = self.store.get(str(ip))
        if not lease or lease.client_key != client_key(pkt):
            return
        now = time.time()
        bad = Lease(ip=str(ip), scope=lease.scope, mac=lease.mac, client_key=BAD_ADDRESS_KEY,
                    hostname="BAD_ADDRESS", state=LeaseState.DECLINED, starts=now,
                    expires=now + self.cfg.server.decline_time, updated=now, owner=self.cfg.server.name)
        self.store.save(bad)
        self.failover.publish(bad)
        self._log_history("DECLINE", bad)
        if self.ddns.enabled and lease.hostname:
            self._spawn_bg(self.ddns.delete_async(lease.hostname, ip, hash_key(pkt)))
        self.stats["conflicts"] += 1
        self.audit.log(13, str(ip), "BAD_ADDRESS", pkt.mac, lease.scope, "IP Çakışması (İstemci Reddi)")
        log.warning("İstemci adresi reddetti (DECLINE): %s %s", ip, pkt.mac)

    async def _on_inform(self, pkt: DHCPPacket, iface: Interface, source: Address | None) -> None:
        if pkt.ciaddr == ZERO_IP:
            return
        scope = self.scopes.find_by_ip(pkt.ciaddr, active_only=True)
        pkt_host = self._pkt_hostname(pkt)
        if scope and pkt_host:
            lease = self.store.get(str(pkt.ciaddr))
            if lease and (lease.mac or "").lower() == pkt.mac.lower() and lease.hostname != pkt_host:
                lease.hostname = pkt_host
                self.store.save(lease)
                self.failover.publish(lease)
            res = scope.reservation_for(pkt.mac)
            if res is not None and res.hostname != pkt_host:
                res.hostname = pkt_host
                self.persist_config()
        info = ClientInfo.from_packet(pkt)
        policy = scope.select_policy(info) if scope else None
        reply = self._build_reply(pkt, DHCPACK, iface, scope, None, None, policy, info)
        self._send(reply, pkt, iface, source)

    # ================================================================ çalışma anı yönetim (CRUD / Reconcile / Backup / Persistence)
    def export_shared_config(self) -> dict:
        """Partner sunucuyla paylaşılacak ortak yapılandırma (düğüm/port/rol hariç)."""
        full = config_to_dict(self.cfg)
        return {k: full[k] for k in ("option_definitions", "scopes", "scopes_v6", "superscopes",
                                     "server_options", "server_policies", "filters", "ddns",
                                     "syslog", "active_directory")
                if k in full}

    def apply_shared_config(self, shared: dict) -> None:
        """Failover partner'dan gelen ortak yapılandırmayı canlı uygular ve YAML'a kaydeder."""
        merged = config_to_dict(self.cfg)
        for k in ("option_definitions", "scopes", "scopes_v6", "superscopes", "server_options",
                  "server_policies", "filters", "ddns", "syslog", "active_directory"):
            if k in shared:
                merged[k] = shared[k]
            elif k in ("option_definitions", "scopes_v6", "superscopes", "server_policies"):
                merged.pop(k, None)
        new_cfg = parse_config(merged, self.cfg.path)
        old_v4 = set(self.scopes.scopes)
        old_v6 = set(self.v6.scopes)
        self.cfg.scopes = new_cfg.scopes
        self.cfg.scopes_v6 = new_cfg.scopes_v6
        self.cfg.superscopes = new_cfg.superscopes
        self.cfg.server_options = new_cfg.server_options
        self.cfg.server_policies = new_cfg.server_policies
        self.cfg.filters = new_cfg.filters
        self.cfg.ddns = new_cfg.ddns
        self.cfg.syslog = new_cfg.syslog
        self.cfg.active_directory = new_cfg.active_directory
        self.scopes = ScopeManager(self.cfg)
        self.filter = MacFilter(self.cfg.filters)
        self.ddns = DdnsManager(self.cfg.ddns)
        self.syslog.close()
        self.syslog = SyslogForwarder(self.cfg.syslog, self.cfg.server.name)
        self.audit.syslog = self.syslog
        self.ad = AdAuthenticator(self.cfg.active_directory, self.cfg.api.token)
        self.v6.scopes = {s.name: s for s in self.cfg.scopes_v6}
        for removed in old_v4 - set(self.scopes.scopes):
            self.store.delete_by_scope(removed)
        for removed in old_v6 - set(self.v6.scopes):
            self.v6.store.delete_by_scope(removed)
        save_config(self.cfg)
        log.info("Failover: partner'dan yapılandırma senkronize edildi (%d v4, %d v6 scope)",
                 len(self.scopes.scopes), len(self.v6.scopes))

    def persist_config(self, replicate: bool = True) -> str | None:
        """Aktif konfigürasyonu atomik olarak YAML dosyasına geri yazar ve HA partner'a bildirir."""
        saved = save_config(self.cfg)
        if replicate and hasattr(self, "failover"):
            self.failover.publish_config()
        return str(saved) if saved else None

    def reload_config(self) -> dict:
        """Kesintisiz (zero-downtime) konfigürasyon yenileme — soketler ve aktif kiralar kopmaz."""
        if not self.cfg.path:
            raise ValueError("Konfigürasyon dosya yolu tanımlı değil (bellek içi konfig)")
        new_cfg = load_config(self.cfg.path)
        self.cfg.scopes = new_cfg.scopes
        self.cfg.superscopes = new_cfg.superscopes
        self.cfg.server_options = new_cfg.server_options
        self.cfg.server_policies = new_cfg.server_policies
        self.cfg.filters = new_cfg.filters
        self.cfg.ddns = new_cfg.ddns
        self.cfg.syslog = new_cfg.syslog
        self.cfg.active_directory = new_cfg.active_directory
        self.cfg.scopes_v6 = new_cfg.scopes_v6
        self.scopes = ScopeManager(self.cfg)
        self.filter = MacFilter(self.cfg.filters)
        self.ddns = DdnsManager(self.cfg.ddns)
        self.syslog.close()
        self.syslog = SyslogForwarder(self.cfg.syslog, self.cfg.server.name)
        self.audit.syslog = self.syslog
        self.ad = AdAuthenticator(self.cfg.active_directory, self.cfg.api.token)
        self.v6.scopes = {s.name: s for s in self.cfg.scopes_v6}
        log.info("Konfigürasyon kesintisiz yeniden yüklendi: %s (%d v4, %d v6 scope)",
                 self.cfg.path, len(self.scopes.scopes), len(self.v6.scopes))
        return {"reloaded": self.cfg.path, "scopes_v4": len(self.scopes.scopes), "scopes_v6": len(self.v6.scopes)}

    def add_scope(self, raw_scope: dict) -> Scope:
        sc_cfg: ScopeConfig = parse_scope(raw_scope)
        sc = self.scopes.add(sc_cfg)
        self.cfg.scopes.append(sc_cfg)
        self.persist_config()
        log.info("Scope eklendi: %s (%s)", sc.name, sc.network)
        return sc

    def delete_scope(self, name: str) -> bool:
        if not self.scopes.remove(name):
            return False
        self.cfg.scopes = [s for s in self.cfg.scopes if s.name != name]
        self.store.delete_by_scope(name)
        self.persist_config()
        log.info("Scope silindi (yetim kiralar temizlendi): %s", name)
        return True

    def set_scope_active(self, name: str, active: bool) -> Scope:
        sc = self.scopes.get(name)
        if sc is None:
            raise KeyError(f"Scope bulunamadı: {name}")
        sc.cfg.active = active
        self.persist_config()
        log.info("Scope %s -> %s", name, "aktif" if active else "pasif")
        return sc

    def _find_lease_for_reservation(self, scope_name: str, mac: str, ip_str: str) -> Lease | None:
        l = self.store.get(ip_str)
        if l is not None and (l.mac or "").lower() == mac.lower():
            return l
        for cand in self.store.find_by_client(scope_name, f"mac:{mac}"):
            if cand.state != LeaseState.DECLINED:
                return cand
        return None

    def add_reservation(self, scope_name: str, mac: str, ip: str, hostname: str | None = None,
                        description: str = "", raw_options: dict | None = None) -> Reservation:
        sc = self.scopes.get(scope_name)
        if sc is None:
            raise KeyError(f"Scope bulunamadı: {scope_name}")
        norm_mac = normalize_mac(mac)
        ip_obj = IPv4Address(ip)
        clean_host = (hostname or "").strip() or None
        existing_lease = self._find_lease_for_reservation(sc.name, norm_mac, str(ip_obj))
        if clean_host is None and existing_lease and existing_lease.hostname and existing_lease.hostname != BAD_ADDRESS_KEY:
            clean_host = existing_lease.hostname
        res = Reservation(
            mac=norm_mac,
            ip=ip_obj,
            hostname=clean_host,
            description=description,
            options=parse_options(raw_options, f"reservation {mac}") if raw_options else {},
        )
        sc.add_reservation(res)
        if clean_host and existing_lease and not existing_lease.hostname:
            existing_lease.hostname = clean_host
            self.store.save(existing_lease)
            self.failover.publish(existing_lease)
        self.persist_config()
        log.info("Rezervasyon eklendi: %s -> %s (%s)", res.mac, res.ip, scope_name)
        return res

    def update_reservation(self, scope_name: str, old_mac: str, new_mac: str, ip: str,
                           hostname: str | None = None, description: str = "") -> Reservation:
        sc = self.scopes.get(scope_name)
        if sc is None:
            raise KeyError(f"Scope bulunamadı: {scope_name}")
        old_key = normalize_mac(old_mac)
        cur = sc.reservation_for(old_key)
        if cur is None:
            raise KeyError(f"Rezervasyon bulunamadı: {old_mac}")
        norm_new = normalize_mac(new_mac)
        ip_obj = IPv4Address(ip)
        clean_host = (hostname or "").strip() or None
        existing_lease = self._find_lease_for_reservation(sc.name, norm_new, str(ip_obj))
        if clean_host is None and existing_lease and existing_lease.hostname and existing_lease.hostname != BAD_ADDRESS_KEY:
            clean_host = existing_lease.hostname
        updated = Reservation(
            mac=norm_new,
            ip=ip_obj,
            hostname=clean_host,
            description=description,
            options=dict(cur.options),
        )
        # Geçici olarak eskiyi kaldırıp yenisini doğrula; hata olursa eskiyi geri koy
        sc.remove_reservation(old_key)
        try:
            sc.add_reservation(updated)
        except Exception:
            sc.add_reservation(cur)
            raise
        if existing_lease and clean_host and existing_lease.hostname != clean_host:
            existing_lease.hostname = clean_host
            self.store.save(existing_lease)
            self.failover.publish(existing_lease)
        self.persist_config()
        log.info("Rezervasyon güncellendi: %s -> %s (%s)", updated.mac, updated.ip, scope_name)
        return updated

    def remove_reservation(self, scope_name: str, mac: str) -> bool:
        sc = self.scopes.get(scope_name)
        if sc is None:
            raise KeyError(f"Scope bulunamadı: {scope_name}")
        ok = sc.remove_reservation(normalize_mac(mac))
        if ok:
            self.persist_config()
        return ok

    def convert_lease_to_reservation(self, ip: str) -> Reservation:
        """Windows: Address Leases > sağ tık 'Add to Reservation'."""
        lease = self.store.get(str(IPv4Address(ip)))
        if lease is None:
            raise KeyError(f"Kira bulunamadı: {ip}")
        return self.add_reservation(lease.scope, lease.mac, lease.ip,
                                    hostname=lease.hostname, description="Kiradan dönüştürüldü")

    def import_reservations_csv(self, scope_name: str, csv_text: str, dry_run: bool = False) -> dict:
        """Excel / CSV dosyasından toplu sabit IP rezervasyonu içe aktarır.

        Format (noktalı virgül, virgül veya sekme ayraçlı):
          MAC;IP;Hostname;Açıklama
        """
        import csv
        import io
        sc = self.scopes.get(scope_name)
        if sc is None:
            raise KeyError(f"Scope bulunamadı: {scope_name}")
        text = csv_text.lstrip("\ufeff").strip()
        if not text:
            raise ValueError("CSV içeriği boş")
        first_line = text.splitlines()[0]
        delim = ";" if first_line.count(";") >= first_line.count(",") else ("," if "," in first_line else "\t")
        reader = csv.reader(io.StringIO(text), delimiter=delim)

        imported = 0
        skipped = 0
        errors: list[str] = []
        preview: list[dict] = []
        for idx, row in enumerate(reader, 1):
            if not row or all(not c.strip() for c in row):
                continue
            c0 = row[0].strip()
            if idx == 1 and c0.lower() in ("mac", "mac address", "mac_address", "mac adresi"):
                continue
            if len(row) < 2:
                errors.append(f"Satır {idx}: En az MAC ve IP sütunu gerekli")
                skipped += 1
                continue
            raw_mac = c0
            raw_ip = row[1].strip()
            host = row[2].strip() if len(row) > 2 else ""
            desc = row[3].strip() if len(row) > 3 else ""
            try:
                norm_mac = normalize_mac(raw_mac)
                ip_obj = IPv4Address(raw_ip)
                if not sc.contains(ip_obj):
                    raise ValueError(f"{ip_obj} havuz alt ağı ({sc.network}) dışında")
                preview.append({"mac": norm_mac, "ip": str(ip_obj), "hostname": host or None, "description": desc})
                if not dry_run:
                    sc.add_reservation(Reservation(mac=norm_mac, ip=ip_obj, hostname=host or None, description=desc))
                    imported += 1
            except Exception as e:  # noqa: BLE001
                errors.append(f"Satır {idx} ({raw_mac} / {raw_ip}): {e}")
                skipped += 1

        if not dry_run and imported > 0:
            self.persist_config()
            log.info("CSV toplu rezervasyon aktarıldı: scope=%s adet=%d", scope_name, imported)
        return {
            "scope": scope_name,
            "dry_run": dry_run,
            "imported": imported if not dry_run else len(preview),
            "skipped": skipped,
            "errors": errors[:30],
            "preview": preview[:50],
        }

    def reconcile_scope(self, scope_name: str, fix: bool = False) -> dict:
        """Windows: Scope > Reconcile. Veritabanı ile scope havuzu/rezervasyon tutarsızlıklarını bulur."""
        sc = self.scopes.get(scope_name)
        if sc is None:
            raise KeyError(f"Scope bulunamadı: {scope_name}")
        now = time.time()
        issues: list[dict] = []
        fixed = 0
        for lease in self.store.all(scope=sc.name):
            ip_addr = IPv4Address(lease.ip)
            ip_int = int(ip_addr)
            reason = None
            if not sc.contains(ip_addr):
                reason = "out_of_subnet"
            elif lease.state in (LeaseState.ACTIVE, LeaseState.OFFERED) and lease.expires <= now:
                reason = "expired_still_marked_active"
            elif lease.state == LeaseState.ACTIVE and not sc.in_pool(ip_int) and sc.reservation_owner(ip_int) is None:
                reason = "outside_pool_and_not_reserved"
            elif (owner := sc.reservation_owner(ip_int)) is not None and owner.mac != lease.mac:
                reason = f"conflicts_with_reservation({owner.mac})"
            if reason:
                issues.append({"ip": lease.ip, "mac": lease.mac, "state": lease.state, "issue": reason})
                if fix:
                    if reason == "expired_still_marked_active":
                        lease.state = LeaseState.EXPIRED
                        self.store.save(lease)
                        self.failover.publish(lease)
                    else:
                        self.store.delete(lease.ip)
                        self.failover.publish_delete(lease.ip)
                    fixed += 1
        return {"scope": sc.name, "checked": len(self.store.all(scope=sc.name)),
                "issues": issues, "fixed": fixed}

    def update_mac_filters(self, allow_enabled: bool | None = None, allow: list[str] | None = None,
                           deny_enabled: bool | None = None, deny: list[str] | None = None) -> dict:
        if allow_enabled is not None:
            self.cfg.filters.allow_enabled = bool(allow_enabled)
        if allow is not None:
            self.cfg.filters.allow = [normalize_mac(m, allow_wildcard=True) for m in allow]
        if deny_enabled is not None:
            self.cfg.filters.deny_enabled = bool(deny_enabled)
        if deny is not None:
            self.cfg.filters.deny = [normalize_mac(m, allow_wildcard=True) for m in deny]
        self.persist_config()
        return self.filters_status()

    def filters_status(self) -> dict:
        return {
            "allow_enabled": self.cfg.filters.allow_enabled,
            "allow": list(self.cfg.filters.allow),
            "deny_enabled": self.cfg.filters.deny_enabled,
            "deny": list(self.cfg.filters.deny),
        }

    def update_server_options(self, raw_opts: dict) -> dict:
        self.cfg.server_options = parse_options(raw_opts, "server_options")
        self.persist_config()
        return {option_name(c): decode_option(c, v) for c, v in self.cfg.server_options.items()}

    def update_scope_options(self, scope_name: str, raw_opts: dict) -> dict:
        sc = self.scopes.get(scope_name)
        if sc is None:
            raise KeyError(f"Scope bulunamadı: {scope_name}")
        sc.cfg.options = parse_options(raw_opts, f"scope '{scope_name}'")
        self.persist_config()
        return {option_name(c): decode_option(c, v) for c, v in sc.cfg.options.items()}

    def update_reservation_options(self, scope_name: str, mac: str, raw_opts: dict) -> dict:
        """Windows: Reservation > Configure Options (Rezervasyona özel DHCP seçenekleri)."""
        sc = self.scopes.get(scope_name)
        if sc is None:
            raise KeyError(f"Scope bulunamadı: {scope_name}")
        norm = normalize_mac(mac)
        res = sc.reservation_for(norm)
        if res is None:
            raise KeyError(f"Rezervasyon bulunamadı: {norm}")
        res.options = parse_options(raw_opts, f"reservation '{norm}'")
        self.persist_config()
        return {option_name(c): decode_option(c, v) for c, v in res.options.items()}

    def register_custom_option(self, code: int, name: str, typ: str) -> dict:
        """Windows: Set Predefined Options — yeni özel DHCP seçeneği tanımlar."""
        register_option(int(code), str(name).strip(), str(typ).strip().lower())
        self.persist_config()
        return {"code": int(code), "name": str(name).strip(), "type": str(typ).strip().lower()}

    def update_scope(self, scope_name: str, body: dict) -> Scope:
        """Scope aralıkları, hariç tutmalar (exclusions), kira süresi, PXE ve BOOTP canlı güncelleme."""
        sc = self.scopes.get(scope_name)
        if sc is None:
            raise KeyError(f"Scope bulunamadı: {scope_name}")
        c = sc.cfg
        if "description" in body:
            c.description = str(body["description"])
        if "lease_time" in body and body["lease_time"] is not None:
            c.lease_time = parse_duration(body["lease_time"])
        if "allow_bootp" in body:
            c.allow_bootp = bool(body["allow_bootp"])
        if "offer_delay_ms" in body:
            c.offer_delay_ms = max(0, int(body["offer_delay_ms"]))
        if "next_server" in body:
            c.next_server = IPv4Address(body["next_server"]) if body["next_server"] else None
        if "boot_file" in body:
            c.boot_file = str(body["boot_file"]) or None
        if "ranges" in body:
            new_ranges = [parse_range(r, f"scope '{scope_name}'") for r in body["ranges"]]
            if not new_ranges:
                raise ValueError("En az bir dağıtım aralığı gerekli")
            for r in new_ranges:
                if r.start not in c.subnet or r.end not in c.subnet:
                    raise ValueError(f"Aralık {r} alt ağ {c.subnet} dışında")
            c.ranges = new_ranges
        if "exclusions" in body:
            new_excl = [parse_range(r, f"scope '{scope_name}' exclusion") for r in body["exclusions"]]
            for r in new_excl:
                if r.start not in c.subnet or r.end not in c.subnet:
                    raise ValueError(f"Hariç tutma {r} alt ağ {c.subnet} dışında")
            c.exclusions = new_excl
        # Scope ve superscope referanslarını temiz şekilde yenile
        self.scopes = ScopeManager(self.cfg)
        self.persist_config()
        return self.scopes.scopes[scope_name]

    def add_policy(self, scope_name: str, raw_policy: dict) -> dict:
        sc = self.scopes.get(scope_name)
        if sc is None:
            raise KeyError(f"Scope bulunamadı: {scope_name}")
        pol = parse_policy(raw_policy, len(sc.cfg.policies), f"scope '{scope_name}' policy", sc.network)
        if any(p.name == pol.name for p in sc.cfg.policies):
            raise ValueError(f"Bu isimde policy zaten var: {pol.name}")
        sc.cfg.policies.append(pol)
        self.persist_config()
        return {"name": pol.name, "enabled": pol.enabled, "order": pol.order}

    def update_policy(self, scope_name: str, policy_name: str, body: dict) -> dict:
        sc = self.scopes.get(scope_name)
        if sc is None:
            raise KeyError(f"Scope bulunamadı: {scope_name}")
        for p in sc.cfg.policies:
            if p.name == policy_name:
                if "ranges" in body:
                    raw_r = body["ranges"] or []
                    new_ranges = [parse_range(r, f"policy '{policy_name}'") for r in raw_r if str(r).strip()]
                    for nr in new_ranges:
                        if nr.start not in sc.network or nr.end not in sc.network:
                            raise ValueError(f"Politika aralığı {nr} havuz ağı {sc.network} dışında")
                    p.ranges = new_ranges
                if "lease_time" in body:
                    lt = body["lease_time"]
                    p.lease_time = parse_duration(lt) if lt not in (None, "", 0) else None
                if "order" in body and body["order"] not in (None, ""):
                    p.order = int(body["order"])
                self.persist_config()
                return {"name": p.name, "ranges": [str(r) for r in p.ranges], "lease_time": p.lease_time, "order": p.order}
        raise KeyError(f"Policy bulunamadı: {policy_name}")

    def toggle_policy(self, scope_name: str, policy_name: str, enabled: bool) -> dict:
        sc = self.scopes.get(scope_name)
        if sc is None:
            raise KeyError(f"Scope bulunamadı: {scope_name}")
        for p in sc.cfg.policies:
            if p.name == policy_name:
                p.enabled = bool(enabled)
                self.persist_config()
                return {"name": p.name, "enabled": p.enabled}
        raise KeyError(f"Policy bulunamadı: {policy_name}")

    def delete_policy(self, scope_name: str, policy_name: str) -> bool:
        sc = self.scopes.get(scope_name)
        if sc is None:
            raise KeyError(f"Scope bulunamadı: {scope_name}")
        before = len(sc.cfg.policies)
        sc.cfg.policies = [p for p in sc.cfg.policies if p.name != policy_name]
        if len(sc.cfg.policies) < before:
            self.persist_config()
            return True
        return False

    def add_server_policy(self, raw_policy: dict) -> dict:
        """Windows: Server-Level Policies (tüm havuzlara uygulanan genel politika)."""
        pol = parse_policy(raw_policy, len(self.cfg.server_policies), "server_policies", None)
        if any(p.name == pol.name for p in self.cfg.server_policies):
            raise ValueError(f"Bu isimde sunucu politikası zaten var: {pol.name}")
        self.cfg.server_policies.append(pol)
        self.persist_config()
        return {"name": pol.name, "enabled": pol.enabled, "order": pol.order}

    def toggle_server_policy(self, policy_name: str, enabled: bool) -> dict:
        for p in self.cfg.server_policies:
            if p.name == policy_name:
                p.enabled = bool(enabled)
                self.persist_config()
                return {"name": p.name, "enabled": p.enabled}
        raise KeyError(f"Sunucu politikası bulunamadı: {policy_name}")

    def delete_server_policy(self, policy_name: str) -> bool:
        before = len(self.cfg.server_policies)
        self.cfg.server_policies = [p for p in self.cfg.server_policies if p.name != policy_name]
        if len(self.cfg.server_policies) < before:
            self.persist_config()
            return True
        return False

    def configure_sccm_pxe(self, scope_name: str, sccm_server: str,
                           uefi_x64_file: str = r"smsboot\x64\wdsmgfw.efi",
                           bios_file: str = r"smsboot\x64\wdsnbp.com",
                           uefi_arm64_file: str = r"smsboot\arm64\wdsmgfw.efi") -> dict:
        """Tek tıkla SCCM / MECM / WDS karma BIOS + UEFI x64 + UEFI ARM64 PXE politikalarını kurar."""
        sc = self.scopes.get(scope_name)
        if sc is None:
            raise KeyError(f"Scope bulunamadı: {scope_name}")
        sccm_ip = str(IPv4Address(sccm_server.strip()))
        presets = [
            {
                "name": "SCCM-UEFI-x64", "order": 1, "match": "any",
                "conditions": [
                    {"field": "vendor_class", "operator": "equals",
                     "values": ["PXEClient:Arch:00007*", "PXEClient:Arch:00009*"]},
                    {"field": "client_arch", "operator": "equals", "values": ["7", "9"]},
                ],
                "options": {"tftp_server_name": sccm_ip, "bootfile_name": uefi_x64_file},
            },
            {
                "name": "SCCM-BIOS-Legacy", "order": 2, "match": "any",
                "conditions": [
                    {"field": "vendor_class", "operator": "equals", "values": ["PXEClient:Arch:00000*"]},
                    {"field": "client_arch", "operator": "equals", "values": ["0"]},
                ],
                "options": {"tftp_server_name": sccm_ip, "bootfile_name": bios_file},
            },
            {
                "name": "SCCM-UEFI-ARM64", "order": 3, "match": "any",
                "conditions": [
                    {"field": "vendor_class", "operator": "equals", "values": ["PXEClient:Arch:00011*"]},
                    {"field": "client_arch", "operator": "equals", "values": ["11"]},
                ],
                "options": {"tftp_server_name": sccm_ip, "bootfile_name": uefi_arm64_file},
            },
        ]
        names = {p["name"] for p in presets}
        sc.cfg.policies = [p for p in sc.cfg.policies if p.name not in names]
        for idx, raw_p in enumerate(presets):
            sc.cfg.policies.append(parse_policy(raw_p, idx, f"scope '{scope_name}' sccm", sc.network))
        self.persist_config()
        log.info("SCCM/WDS PXE politikaları kuruldu: scope=%s dp=%s", scope_name, sccm_ip)
        return {"scope": scope_name, "sccm_server": sccm_ip, "policies": [p["name"] for p in presets]}

    def add_superscope(self, name: str, scope_names: list[str]) -> dict:
        name = name.strip()
        if not name or not scope_names:
            raise ValueError("Superscope adı ve en az bir scope gerekli")
        if name in self.scopes.superscopes:
            raise ValueError(f"Superscope zaten mevcut: {name}")
        for m in scope_names:
            if m not in self.scopes.scopes:
                raise ValueError(f"Bilinmeyen scope: {m}")
            if m in self.scopes.superscope_of:
                raise ValueError(f"Scope zaten başka superscope'ta: {m}")
        ss = SuperscopeConfig(name=name, scopes=list(scope_names))
        self.cfg.superscopes.append(ss)
        self.scopes.superscopes[name] = [self.scopes.scopes[m] for m in scope_names]
        for m in scope_names:
            self.scopes.superscope_of[m] = name
        self.persist_config()
        return {"name": ss.name, "scopes": ss.scopes}

    def delete_superscope(self, name: str) -> bool:
        if name not in self.scopes.superscopes:
            return False
        del self.scopes.superscopes[name]
        self.scopes.superscope_of = {k: v for k, v in self.scopes.superscope_of.items() if v != name}
        self.cfg.superscopes = [s for s in self.cfg.superscopes if s.name != name]
        self.persist_config()
        return True

    async def configure_failover(self, body: dict) -> dict:
        """Canlı HA Failover yapılandırması / yeniden bağlanma / devre dışı bırakma."""
        enabled = bool(body.get("enabled", True))
        cur = self.cfg.failover
        new_fo = FailoverSettings(
            enabled=enabled,
            name=str(body.get("name", cur.name or "corp-ha")).strip() or "corp-ha",
            mode=str(body.get("mode", cur.mode or "load_balance")),
            role=str(body.get("role", cur.role or "primary")),
            peer=str(body.get("peer", cur.peer or "")).strip() or None,
            port=int(body.get("port", cur.port or 647)),
            listen=str(body.get("listen", cur.listen or "0.0.0.0")).strip() or "0.0.0.0",
            shared_secret=str(body.get("shared_secret") or cur.shared_secret or ""),
            load_balance_percent=int(body.get("load_balance_percent", cur.load_balance_percent)),
            reserve_percent=int(body.get("reserve_percent", cur.reserve_percent)),
            mclt=parse_duration(body.get("mclt", cur.mclt)),
            auto_partner_down=parse_duration(body["auto_partner_down"]) if body.get("auto_partner_down") else None,
            heartbeat_interval=max(1, parse_duration(body.get("heartbeat_interval", cur.heartbeat_interval))),
            scopes=list(body.get("scopes", cur.scopes)),
        )
        if enabled:
            if new_fo.mode not in ("load_balance", "hot_standby"):
                raise ValueError("Mod load_balance veya hot_standby olmalı")
            if new_fo.role not in ("primary", "secondary"):
                raise ValueError("Rol primary veya secondary olmalı")
            if not (1 <= new_fo.port <= 65535):
                raise ValueError("Failover portu 1-65535 arasında olmalı")
            if not (1 <= new_fo.load_balance_percent <= 99) or not (1 <= new_fo.reserve_percent <= 99):
                raise ValueError("Yüzde değerleri 1-99 arasında olmalı")
            if not new_fo.peer:
                raise ValueError("Partner (Eş Sunucu) IP adresi gerekli")
            if len(new_fo.shared_secret) < 8:
                raise ValueError("Ortak gizli anahtar (shared_secret) en az 8 karakter olmalı")
        await self.failover.stop()
        self.cfg.failover = new_fo
        self.failover = FailoverManager(new_fo, self.store, self.cfg.server.name,
                                        on_state_change=self._on_failover_state,
                                        v6_store=self.v6.store,
                                        get_shared_config=self.export_shared_config,
                                        on_config_sync=self.apply_shared_config)
        if enabled:
            await self.failover.start()
        self.persist_config(replicate=False)
        log.info("Failover canlı yeniden yapılandırıldı: enabled=%s mode=%s role=%s peer=%s",
                 enabled, new_fo.mode, new_fo.role, new_fo.peer)
        return self.failover.status()

    def tls_status(self) -> dict:
        """Aktif HTTPS/TLS sertifikasının özet bilgilerini döndürür."""
        import ssl
        from datetime import datetime, timezone
        cert_path = self.cfg.api.tls_cert or ""
        key_path = self.cfg.api.tls_key or ""
        info: dict = {
            "enabled": bool(cert_path and key_path and Path(cert_path).exists() and Path(key_path).exists()),
            "cert_path": cert_path,
            "key_path": key_path,
            "subject": "",
            "issuer": "",
            "not_before": "",
            "not_after": "",
            "days_left": None,
            "san": [],
        }
        if cert_path and Path(cert_path).exists():
            try:
                dec = ssl._ssl._test_decode_cert(cert_path)  # type: ignore[attr-defined]
                subj = dict(x[0] for x in dec.get("subject", ()))
                iss = dict(x[0] for x in dec.get("issuer", ()))
                info["subject"] = subj.get("commonName", "")
                info["issuer"] = iss.get("commonName") or iss.get("organizationName", "")
                nb, na = dec.get("notBefore", ""), dec.get("notAfter", "")
                info["not_before"] = nb
                info["not_after"] = na
                info["san"] = [v for _, v in dec.get("subjectAltName", ())]
                if na:
                    exp_dt = datetime.strptime(na, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    info["days_left"] = int((exp_dt - datetime.now(timezone.utc)).total_seconds() // 86400)
            except Exception as e:  # noqa: BLE001
                info["error"] = str(e)
        return info

    def upload_tls_cert(self, cert_pem: str, key_pem: str) -> dict:
        """PEM sertifika ve özel anahtarı kriptografik olarak doğrular ve atomik olarak kaydeder."""
        import ssl
        import tempfile
        c_txt = (cert_pem or "").strip() + "\n"
        k_txt = (key_pem or "").strip() + "\n"
        if "-----BEGIN CERTIFICATE-----" not in c_txt:
            raise ValueError("Geçersiz sertifika: PEM formatında '-----BEGIN CERTIFICATE-----' içermelidir")
        if "PRIVATE KEY-----" not in k_txt:
            raise ValueError("Geçersiz özel anahtar: PEM formatında 'PRIVATE KEY' içermelidir")

        # Kriptografik doğrulama: sertifika + özel anahtar uyumlu mu?
        with tempfile.TemporaryDirectory() as td:
            tc, tk = Path(td) / "c.pem", Path(td) / "k.pem"
            tc.write_text(c_txt, encoding="utf-8")
            tk.write_text(k_txt, encoding="utf-8")
            try:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(str(tc), str(tk))
            except ssl.SSLError as e:
                raise ValueError(f"Sertifika ve özel anahtar uyuşmuyor veya geçersiz: {e}") from None

        base_dir = Path(self.cfg.path).parent / "tls" if self.cfg.path else Path("tls")
        cert_dst = Path(self.cfg.api.tls_cert) if self.cfg.api.tls_cert else (base_dir / "cert.pem")
        key_dst = Path(self.cfg.api.tls_key) if self.cfg.api.tls_key else (base_dir / "key.pem")
        cert_dst.parent.mkdir(parents=True, exist_ok=True)
        key_dst.parent.mkdir(parents=True, exist_ok=True)

        tmp_c = cert_dst.with_suffix(".pem.tmp")
        tmp_k = key_dst.with_suffix(".pem.tmp")
        tmp_c.write_text(c_txt, encoding="utf-8")
        tmp_k.write_text(k_txt, encoding="utf-8")
        try:
            os.chmod(tmp_k, 0o600)
        except OSError:
            pass
        os.replace(tmp_c, cert_dst)
        os.replace(tmp_k, key_dst)

        self.cfg.api.tls_cert = str(cert_dst)
        self.cfg.api.tls_key = str(key_dst)
        self.persist_config(replicate=False)
        log.warning("TLS sertifikası güncellendi: %s", cert_dst)
        st = self.tls_status()
        st["restart_required"] = True
        return st

    def configure_ddns(self, body: dict) -> dict:
        """Canlı Dinamik DNS (RFC 2136 + Option 81 + DHCID) yapılandırması."""
        cur = self.cfg.ddns
        enabled = bool(body.get("enabled", cur.enabled))
        zone = str(body.get("zone", cur.zone)).strip(".")
        mode = str(body.get("mode", cur.mode))
        if enabled and not zone:
            raise ValueError("DDNS etkinleştirilirken yetkili bölge (zone) boş olamaz")
        if mode not in ("always", "on_request"):
            raise ValueError("DDNS modu always veya on_request olmalı")
        new_cfg = DdnsSettings(
            enabled=enabled,
            server=str(body.get("server", cur.server)).strip() or "127.0.0.1",
            port=int(body.get("port", cur.port)),
            zone=zone,
            reverse_zone=str(body.get("reverse_zone", cur.reverse_zone)).strip("."),
            mode=mode,
            update_non_ddns_clients=bool(body.get("update_non_ddns_clients", cur.update_non_ddns_clients)),
            discard_on_expire=bool(body.get("discard_on_expire", cur.discard_on_expire)),
            name_protection=bool(body.get("name_protection", cur.name_protection)),
            ttl=max(30, int(body.get("ttl", cur.ttl))),
            tsig_key_name=str(body.get("tsig_key_name", cur.tsig_key_name)).strip(),
            tsig_secret=str(body.get("tsig_secret") if body.get("tsig_secret") not in (None, "") else cur.tsig_secret),
            tsig_algorithm=str(body.get("tsig_algorithm", cur.tsig_algorithm)),
        )
        new_mgr = DdnsManager(new_cfg)
        self.cfg.ddns = new_cfg
        self.ddns = new_mgr
        self.persist_config()
        return self.ddns.status()

    def clear_bad_addresses(self, scope_name: str | None = None) -> dict:
        """Çakışmalı (BAD_ADDRESS / declined) IP kayıtlarını temizler ve HA partner'a bildirir."""
        if scope_name and self.scopes.get(scope_name) is None:
            raise KeyError(f"Scope bulunamadı: {scope_name}")
        cleared = self.store.clear_declined(scope_name) if hasattr(self.store, "clear_declined") else []
        for ip in cleared:
            self.failover.publish_delete(ip)
        return {"cleared": len(cleared), "ips": cleared, "scope": scope_name or "all"}

    def configure_syslog(self, body: dict) -> dict:
        """Canlı Syslog (RFC 5424/3164, UDP/TCP) yapılandırması."""
        cur = self.cfg.syslog
        proto = str(body.get("protocol", cur.protocol)).lower()
        fmt = str(body.get("format", cur.format)).lower()
        if proto not in ("udp", "tcp"):
            raise ValueError("Protokol udp veya tcp olmalı")
        if fmt not in ("rfc5424", "rfc3164"):
            raise ValueError("Format rfc5424 veya rfc3164 olmalı")
        self.cfg.syslog = SyslogSettings(
            enabled=bool(body.get("enabled", cur.enabled)),
            server=str(body.get("server", cur.server)).strip() or "127.0.0.1",
            port=int(body.get("port", cur.port)),
            protocol=proto,
            facility=str(body.get("facility", cur.facility)).lower(),
            format=fmt,
            app_name=str(body.get("app_name", cur.app_name)).strip() or "pydhcpd",
        )
        self.syslog.close()
        self.syslog = SyslogForwarder(self.cfg.syslog, self.cfg.server.name)
        self.audit.syslog = self.syslog
        self.persist_config()
        return self.syslog.status()

    def configure_ad(self, body: dict) -> dict:
        """Canlı Active Directory (LDAP / LDAPS) yapılandırması."""
        cur = self.cfg.active_directory
        enabled = bool(body.get("enabled", cur.enabled))
        server = str(body.get("server", cur.server)).strip()
        use_ssl = bool(body.get("use_ssl", cur.use_ssl))
        start_tls = bool(body.get("start_tls", cur.start_tls))
        if enabled and not server:
            raise ValueError("Active Directory etkinleştirilirken DC sunucu adresi gerekli")
        if use_ssl and start_tls:
            raise ValueError("LDAPS (SSL) ve StartTLS aynı anda etkinleştirilemez")
        self.cfg.active_directory = ActiveDirectorySettings(
            enabled=enabled,
            server=server,
            port=int(body.get("port", cur.port)),
            use_ssl=use_ssl,
            start_tls=start_tls,
            domain=str(body.get("domain", cur.domain)).strip(),
            base_dn=str(body.get("base_dn", cur.base_dn)).strip(),
            admin_group=str(body.get("admin_group", cur.admin_group)).strip(),
            bind_user=str(body.get("bind_user", cur.bind_user)).strip(),
            bind_password=str(body.get("bind_password") if body.get("bind_password") not in (None, "") else cur.bind_password),
            session_ttl=max(300, parse_duration(body.get("session_ttl", cur.session_ttl))),
            verify_tls=bool(body.get("verify_tls", cur.verify_tls)),
        )
        self.ad = AdAuthenticator(self.cfg.active_directory, self.cfg.api.token)
        self.persist_config()
        return self.ad.status()

    def server_settings_dict(self) -> dict:
        s = self.cfg.server
        return {
            "name": s.name,
            "authoritative": s.authoritative,
            "offer_timeout": s.offer_timeout,
            "decline_time": s.decline_time,
            "expired_retention": s.expired_retention,
            "ping_check_enabled": s.ping_check.enabled,
            "ping_check_attempts": s.ping_check.attempts,
            "ping_check_timeout_ms": s.ping_check.timeout_ms,
            "audit_enabled": self.cfg.logging.audit_enabled,
            "log_level": self.cfg.logging.level,
        }

    def update_server_settings(self, body: dict) -> dict:
        """Windows Server DHCP > Server Properties canlı güncelleme."""
        s = self.cfg.server
        if "name" in body and str(body["name"]).strip():
            s.name = str(body["name"]).strip()
        if "authoritative" in body:
            s.authoritative = bool(body["authoritative"])
        if "offer_timeout" in body:
            s.offer_timeout = max(5, parse_duration(body["offer_timeout"]))
        if "decline_time" in body:
            s.decline_time = max(60, parse_duration(body["decline_time"]))
        if "expired_retention" in body:
            s.expired_retention = max(60, parse_duration(body["expired_retention"]))
        if "ping_check_enabled" in body:
            s.ping_check.enabled = bool(body["ping_check_enabled"])
        if "ping_check_attempts" in body:
            s.ping_check.attempts = max(1, min(5, int(body["ping_check_attempts"])))
        if "ping_check_timeout_ms" in body:
            s.ping_check.timeout_ms = max(100, int(body["ping_check_timeout_ms"]))
        if "audit_enabled" in body:
            self.cfg.logging.audit_enabled = bool(body["audit_enabled"])
            self.audit.enabled = self.cfg.logging.audit_enabled
        if "log_level" in body:
            lvl = str(body["log_level"]).upper()
            if lvl in ("DEBUG", "INFO", "WARNING", "ERROR"):
                self.cfg.logging.level = lvl
                logging.getLogger().setLevel(getattr(logging, lvl))
        self.allocator.ping = (PingChecker(s.ping_check.attempts, s.ping_check.timeout_ms)
                               if s.ping_check.enabled else None)
        self.allocator.decline_time = s.decline_time
        self.persist_config()
        return self.server_settings_dict()

    def restore_backup(self, filename: str) -> dict:
        """Yedek SQLite dosyasından IPv4 + IPv6 kiralarını geri yükler ve HA partner'a bildirir."""
        import sqlite3
        from ..storage.sqlite_v6 import LeaseV6
        src_path = (Path(self.cfg.server.backup_dir) / Path(filename).name)
        if not src_path.exists():
            raise FileNotFoundError(f"Yedek dosyası bulunamadı: {filename}")
        src = sqlite3.connect(str(src_path))
        src.row_factory = sqlite3.Row
        restored, restored_v6 = 0, 0
        try:
            tables = {r[0] for r in src.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "leases" in tables:
                for r in src.execute("SELECT * FROM leases").fetchall():
                    lease = Lease.from_dict(dict(r))
                    self.store.save(lease, touch=False)
                    self.failover.publish(lease)
                    restored += 1
            if "leases_v6" in tables:
                for r in src.execute("SELECT * FROM leases_v6").fetchall():
                    l6 = LeaseV6(**dict(r))
                    self.v6.store.save(l6, touch=False)
                    self.failover.publish_v6(l6)
                    restored_v6 += 1
        finally:
            src.close()
        log.warning("Yedekten geri yüklendi: %s (%d v4, %d v6 kira)", filename, restored, restored_v6)
        return {"restored_from": filename, "leases_restored": restored, "leases_v6_restored": restored_v6}

    def add_v6_scope(self, raw: dict) -> dict:
        sc = self.v6.add_scope(raw)
        self.persist_config()
        return self.v6.scope_summary(sc)

    def delete_v6_scope(self, name: str) -> bool:
        ok = self.v6.delete_scope(name)
        if ok:
            self.v6.store.delete_by_scope(name)
            self.persist_config()
        return ok

    def add_v6_reservation(self, scope_name: str, duid: str, ip: str,
                           hostname: str | None = None, description: str = "") -> dict:
        r = self.v6.add_reservation(scope_name, duid, ip, hostname=hostname, description=description)
        self.persist_config()
        return {"scope": scope_name, "duid": r.duid, "ip": str(r.ip),
                "hostname": r.hostname, "description": r.description}

    def remove_v6_reservation(self, scope_name: str, duid: str) -> bool:
        ok = self.v6.remove_reservation(scope_name, duid)
        if ok:
            self.persist_config()
        return ok

    def import_windows_xml(self, xml_text: str, dry_run: bool = False) -> dict:
        """Windows Server `Export-DhcpServer` XML dosyasından tek tıkla taşıma."""
        parsed = parse_windows_dhcp_xml(xml_text)
        summary = dict(parsed["summary"])
        warnings = list(parsed.get("warnings", []))
        scope_preview = [
            {
                "name": s["name"], "subnet": s["subnet"], "ranges": s["ranges"],
                "exclusions": len(s.get("exclusions", [])),
                "reservations": len(s.get("reservations", [])),
                "options": len(s.get("options", {})),
                "policies": len(s.get("policies", [])),
                "active": s.get("active", True),
            }
            for s in parsed["scopes"]
        ]
        if dry_run:
            return {
                "dry_run": True,
                "summary": summary,
                "scopes": scope_preview,
                "server_options": parsed["server_options"],
                "server_policies": parsed.get("server_policies", []),
                "filters": parsed["filters"],
                "warnings": warnings,
            }

        imported_scopes = 0
        imported_res = 0
        imported_policies = 0
        skipped_scopes: list[str] = []

        # 1) Sunucu seçeneklerini birleştir
        if parsed["server_options"]:
            merged_srv = {option_name(c): decode_option(c, v) for c, v in self.cfg.server_options.items()}
            for k, v in parsed["server_options"].items():
                try:
                    parse_options({k: v}, "import server_options")
                    merged_srv[k] = v
                except Exception as e:  # noqa: BLE001
                    warnings.append(f"Sunucu seçeneği '{k}' atlandı: {e}")
            self.cfg.server_options = parse_options(merged_srv, "server_options")

        # 1b) Sunucu politikalarını birleştir (SCCM/PXE BIOS+UEFI vb.)
        for idx, raw_pol in enumerate(parsed.get("server_policies", [])):
            try:
                pol = parse_policy(raw_pol, len(self.cfg.server_policies) + idx, "server_policies", None)
                self.cfg.server_policies = [p for p in self.cfg.server_policies if p.name != pol.name]
                self.cfg.server_policies.append(pol)
                imported_policies += 1
            except Exception as e:  # noqa: BLE001
                warnings.append(f"Sunucu politikası '{raw_pol.get('name', idx)}' aktarılamadı: {e}")

        # 2) Scope'ları ekle (çakışan ad/alt ağ varsa atla ve uyar)
        for raw_sc in parsed["scopes"]:
            try:
                sc_cfg = parse_scope(raw_sc)
                self.scopes.add(sc_cfg)
                self.cfg.scopes.append(sc_cfg)
                imported_scopes += 1
                imported_res += len(sc_cfg.reservations)
                imported_policies += len(sc_cfg.policies)
            except Exception as e:  # noqa: BLE001
                skipped_scopes.append(raw_sc["name"])
                warnings.append(f"Havuz '{raw_sc['name']}' aktarılamadı: {e}")

        # 3) MAC filtrelerini birleştir
        flt = parsed["filters"]
        if flt.get("allow_enabled"):
            self.cfg.filters.allow_enabled = True
        if flt.get("deny_enabled"):
            self.cfg.filters.deny_enabled = True
        existing_allow = set(self.cfg.filters.allow)
        for m in flt.get("allow", []):
            if m not in existing_allow:
                self.cfg.filters.allow.append(m)
                existing_allow.add(m)
        existing_deny = set(self.cfg.filters.deny)
        for m in flt.get("deny", []):
            if m not in existing_deny:
                self.cfg.filters.deny.append(m)
                existing_deny.add(m)

        self.persist_config()
        log.info("Windows DHCP XML içe aktarıldı: %d havuz, %d rezervasyon, %d politika",
                 imported_scopes, imported_res, imported_policies)
        return {
            "dry_run": False,
            "imported_scopes": imported_scopes,
            "imported_reservations": imported_res,
            "imported_policies": imported_policies,
            "skipped_scopes": skipped_scopes,
            "summary": summary,
            "warnings": warnings,
        }

    def create_backup(self) -> dict:
        """Windows: Server > Backup (SQLite online yedek)."""
        bdir = Path(self.cfg.server.backup_dir)
        bdir.mkdir(parents=True, exist_ok=True)
        ts = datetime.now().strftime("%Y%m%d-%H%M%S")
        dest = bdir / f"pydhcpd-{self.cfg.server.name}-{ts}.db"
        self.store.backup(str(dest))
        return {"file": dest.name, "path": str(dest), "size_bytes": dest.stat().st_size, "created": ts}

    def list_backups(self) -> list[dict]:
        bdir = Path(self.cfg.server.backup_dir)
        if not bdir.exists():
            return []
        files = sorted(bdir.glob("*.db"), key=lambda p: p.stat().st_mtime, reverse=True)
        return [{"file": p.name, "size_bytes": p.stat().st_size,
                 "mtime": int(p.stat().st_mtime)} for p in files]

    # ================================================================ sağlık ve yönetim
    def is_ready(self) -> bool:
        if not self.running or not self.interfaces:
            return False
        if self.failover.enabled and self.failover.state == FOState.STARTUP:
            return False
        return True

    def scope_summary(self, scope: Scope) -> dict:
        st = self.store.stats(scope.name)
        in_use = st.get(LeaseState.ACTIVE, 0) + st.get(LeaseState.OFFERED, 0)
        return {
            "name": scope.name,
            "subnet": str(scope.network),
            "description": scope.cfg.description,
            "active": scope.active,
            "allow_bootp": scope.cfg.allow_bootp,
            "offer_delay_ms": scope.cfg.offer_delay_ms,
            "next_server": str(scope.cfg.next_server) if scope.cfg.next_server else None,
            "boot_file": scope.cfg.boot_file,
            "superscope": self.scopes.superscope_of.get(scope.name),
            "ranges": [str(r) for r in scope.cfg.ranges],
            "exclusions": [str(r) for r in scope.cfg.exclusions],
            "lease_time": scope.cfg.lease_time,
            "size": scope.size,
            "in_use": in_use,
            "declined": st.get(LeaseState.DECLINED, 0),
            "reservations": len(scope.cfg.reservations),
            "utilization_percent": round(100 * in_use / scope.size, 1) if scope.size else 0.0,
            "options": {option_name(c): decode_option(c, v) for c, v in scope.cfg.options.items()},
            "policies": [{"name": p.name, "enabled": p.enabled, "order": p.order,
                          "match": p.match, "ranges": [str(r) for r in p.ranges],
                          "lease_time": p.lease_time} for p in scope.cfg.policies],
            "failover": self.failover.applies_to(scope.name),
        }

    def compute_alerts(self) -> list[dict]:
        """Proaktif sağlık ve kapasite uyarıları üretir."""
        alerts: list[dict] = []
        for sc in self.scopes.scopes.values():
            st = self.store.stats(sc.name)
            in_use = st.get(LeaseState.ACTIVE, 0) + st.get(LeaseState.OFFERED, 0)
            declined = st.get(LeaseState.DECLINED, 0)
            pct = round(100 * in_use / sc.size, 1) if sc.size else 0.0
            if sc.active and pct >= 95.0:
                alerts.append({"level": "error", "code": "POOL_CRITICAL", "target": sc.name, "sec": "scopes",
                               "message": f"'{sc.name}' havuzu kritik dolulukta (%{pct} — {in_use}/{sc.size})"})
            elif sc.active and pct >= 80.0:
                alerts.append({"level": "warn", "code": "POOL_HIGH", "target": sc.name, "sec": "scopes",
                               "message": f"'{sc.name}' havuzu %80 eşiğini aştı (%{pct} — {in_use}/{sc.size})"})
            if declined > 0:
                alerts.append({"level": "warn", "code": "CONFLICTS", "target": sc.name, "sec": "leases",
                               "message": f"'{sc.name}' havuzunda {declined} adet çakışmalı IP (BAD_ADDRESS) var"})
        if self.failover.enabled and self.failover.state != FOState.NORMAL:
            fo_tr = {
                FOState.COMM_INTERRUPTED: "Eş sunucu ile bağlantı kesildi — bu sunucu dağıtımı devraldı",
                FOState.PARTNER_DOWN: "Eş sunucu devre dışı — bu sunucu tek başına dağıtım yapıyor",
                FOState.STARTUP: "Eş sunucu bağlantısı bekleniyor",
            }.get(self.failover.state, str(self.failover.state.value))
            alerts.append({"level": "error" if self.failover.state == FOState.PARTNER_DOWN else "warn",
                           "code": "HA_DEGRADED", "target": self.failover.cfg.name, "sec": "failover",
                           "message": f"Yüksek Erişilebilirlik: {fo_tr}"})
        if self.rogue_servers:
            ips = ", ".join(r.get("server_id", "?") for r in self.rogue_servers)
            alerts.append({"level": "error", "code": "ROGUE_DHCP", "target": ips, "sec": "settings",
                           "message": f"Ağda yetkisiz (Rogue) DHCP sunucusu tespit edildi: {ips}"})
        if self.rate_limiter.active_bans():
            alerts.append({"level": "warn", "code": "DOS_FLOOD", "target": "rate_limit", "sec": "audit",
                           "message": f"DHCP DoS/Flood koruması {len(self.rate_limiter.active_bans())} MAC adresini karantinaya aldı"})
        if hasattr(self.store, "health") and self.store.health().get("integrity") != "ok":
            alerts.append({"level": "error", "code": "DB_HEALTH", "target": "database", "sec": "settings",
                           "message": "Veritabanı bütünlük kontrolünde sorun tespit edildi"})
        if self.users.has_default_admin_password():
            alerts.append({"level": "warn", "code": "DEFAULT_PASSWORD", "target": "admin", "sec": "users",
                           "message": "Varsayılan 'admin' parolası değiştirilmedi — Kullanıcılar & Roller ekranından güncelleyin"})
        return alerts

    def scope_ip_map(self, scope_name: str, limit: int = 65536, offset: int = 0) -> dict:
        """Görsel IP Adres Haritası (IPAM Grid) için havuzdaki tüm IP durumlarını döndürür."""
        sc = self.scopes.get(scope_name)
        if sc is None:
            raise KeyError(f"Scope bulunamadı: {scope_name}")
        leases_by_ip = {l.ip: l for l in self.store.all(scope=sc.name)}
        res_by_ip = {str(r.ip): r for r in sc.cfg.reservations}

        all_ips: list[int] = []
        seen: set[int] = set()
        pool_ips: set[int] = set()
        for r in sc.cfg.ranges:
            for ip_int in range(int(r.start), int(r.end) + 1):
                pool_ips.add(ip_int)
                if ip_int not in seen:
                    seen.add(ip_int)
                    all_ips.append(ip_int)
        # Dağıtım aralığı dışında sabitlenmiş veya kiralanmış IP varsa, ait olduğu /24 bloğun tamamını (.1-.254) ekle
        extra_slash24s: set[int] = set()
        for r in sc.cfg.reservations:
            extra_slash24s.add(int(r.ip) & ~0xFF)
        for l in leases_by_ip.values():
            if l.state in (LeaseState.ACTIVE, LeaseState.OFFERED, LeaseState.DECLINED):
                extra_slash24s.add(l.ip_int & ~0xFF)
        net_start, net_end = int(sc.network.network_address), int(sc.network.broadcast_address)
        for base24 in sorted(extra_slash24s):
            lo = max(base24 + 1, net_start + 1)
            hi = min(base24 + 254, net_end - 1)
            for ip_int in range(lo, hi + 1):
                if ip_int not in seen:
                    seen.add(ip_int)
                    all_ips.append(ip_int)
        all_ips.sort()
        total_ips = len(all_ips)
        offset = max(0, min(offset, max(0, total_ips - 1))) if total_ips else 0
        ip_ints = all_ips[offset:offset + limit]

        cells: list[dict] = []
        counts = Counter()
        for ip_int in ip_ints:
            ip_obj = IPv4Address(ip_int)
            ip_s = str(ip_obj)
            res = res_by_ip.get(ip_s)
            lease = leases_by_ip.get(ip_s)
            excluded = any(ex.start <= ip_obj <= ex.end for ex in sc.cfg.exclusions)

            if lease and lease.state == LeaseState.DECLINED:
                st = "declined"
            elif excluded and not res:
                st = "excluded"
            elif res and lease and lease.state == LeaseState.ACTIVE:
                st = "reserved_active"
            elif res:
                st = "reserved"
            elif lease and lease.state == LeaseState.ACTIVE:
                st = "active"
            elif lease and lease.state == LeaseState.OFFERED:
                st = "offered"
            else:
                st = "free"
            counts[st] += 1
            mac = (lease.mac if lease else None) or (res.mac if res else "")
            host = (lease.hostname if lease else None) or (res.hostname if res else "")
            cells.append({
                "ip": ip_s,
                "last_octet": ip_s.rsplit(".", 1)[-1],
                "state": st,
                "mac": mac,
                "vendor": lookup_vendor(mac) if mac else "",
                "hostname": host or "",
                "description": res.description if res else "",
                "device_type": (lease.device_type or "") if lease else "",
                "in_pool": ip_int in pool_ips,
            })
        return {
            "scope": sc.name,
            "subnet": str(sc.network),
            "total_ips": total_ips,
            "offset": offset,
            "limit": limit,
            "total_shown": len(cells),
            "truncated": (offset + len(cells)) < total_ips,
            "counts": dict(counts),
            "cells": cells,
        }

    def status(self) -> dict:
        return {
            "version": __version__,
            "server": self.cfg.server.name,
            "transport": self.cfg.server.transport,
            "ready": self.is_ready(),
            "uptime": int(time.time() - self.started_at),
            "interfaces": {n: str(i.address) for n, i in self.interfaces.items()},
            "authoritative": self.cfg.server.authoritative,
            "stats": dict(self.stats),
            "alerts": self.compute_alerts(),
            "rate_limit": self.rate_limiter.status(),
            "rogue_dhcp": {"last_scan": self._last_rogue_scan, "detected": self.rogue_servers},
            "failover": self.failover.status(),
            "ddns": self.ddns.status(),
            "syslog": self.syslog.status(),
            "history_count": self.store.history_count() if hasattr(self.store, "history_count") else 0,
            "default_password_active": self.users.has_default_admin_password(),
            "active_directory": self.ad.status(),
            "db_health": self.store.health() if hasattr(self.store, "health") else {},
            "dhcpv6": self.v6.status(),
            "config_path": self.cfg.path,
            "filters": self.filters_status(),
            "settings": self.server_settings_dict(),
            "superscopes": [{"name": ss.name, "scopes": list(ss.scopes)} for ss in self.cfg.superscopes],
            "server_options": {option_name(c): decode_option(c, v) for c, v in self.cfg.server_options.items()},
            "server_policies": [{"name": p.name, "enabled": p.enabled, "order": p.order,
                                 "match": p.match, "lease_time": p.lease_time,
                                 "options": {option_name(c): decode_option(c, v) for c, v in p.options.items()}}
                                for p in self.cfg.server_policies],
            "scopes": [self.scope_summary(s) for s in self.scopes.scopes.values()],
        }
