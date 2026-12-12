"""Dinamik DNS güncellemesi (RFC 2136 + Option 81 RFC 4702 + Name Protection DHCID RFC 4701).

Windows Server DHCP > DNS sekmesindeki tüm temel davranışları destekler:
  - Always / On-request güncelleme modları
  - Option 81 (Client FQDN) bayrakları (S, O, E, N)
  - Name Protection (RFC 4701 DHCID) ile isim gaspını önleme
  - Kira süresi dolunca / bırakılınca A + PTR + DHCID kayıtlarını silme
  - TSIG kimlik doğrulaması (BIND9 / PowerDNS / Windows DNS)
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import logging
import re
from dataclasses import dataclass
from ipaddress import IPv4Address

import dns.name
import dns.query
import dns.rcode
import dns.rdatatype
import dns.reversename
import dns.tsigkeyring
import dns.update

from ..config.schema import DdnsSettings

log = logging.getLogger("pydhcpd.ddns")

FLAG_S = 0x01   # Sunucu A kaydını güncellesin
FLAG_O = 0x02   # Sunucu istemcinin S bayrağını ezdi (override)
FLAG_E = 0x04   # RFC 1035 wire encoding
FLAG_N = 0x08   # Sunucu hiçbir DNS güncellemesi yapmasın

_HOST_CLEAN = re.compile(r"[^a-zA-Z0-9-]")


@dataclass
class ClientFqdn:
    flags: int
    rcode1: int
    rcode2: int
    name: str

    @property
    def flag_s(self) -> bool:
        return bool(self.flags & FLAG_S)

    @property
    def flag_e(self) -> bool:
        return bool(self.flags & FLAG_E)

    @property
    def flag_n(self) -> bool:
        return bool(self.flags & FLAG_N)


def parse_option81(raw: bytes) -> ClientFqdn | None:
    if len(raw) < 3:
        return None
    flags, r1, r2 = raw[0], raw[1], raw[2]
    body = raw[3:]
    if flags & FLAG_E:
        labels = []
        i = 0
        while i < len(body):
            ln = body[i]
            if ln == 0:
                break
            if ln > 63 or i + 1 + ln > len(body):
                return None
            labels.append(body[i + 1:i + 1 + ln].decode("ascii", errors="replace"))
            i += 1 + ln
        name = ".".join(labels)
    else:
        name = body.decode("ascii", errors="replace").rstrip("\x00.")
    return ClientFqdn(flags=flags, rcode1=r1, rcode2=r2, name=name)


def build_option81(fqdn: str, server_updated: bool, override: bool = False,
                   wire_encode: bool = True) -> bytes:
    flags = (FLAG_S if server_updated else 0) | (FLAG_O if override else 0) | (FLAG_E if wire_encode else 0)
    if not server_updated:
        flags |= FLAG_N
    clean = fqdn.strip(".")
    if wire_encode:
        body = bytearray()
        for label in clean.split("."):
            if label:
                b = label.encode("ascii", errors="ignore")[:63]
                body.append(len(b))
                body += b
        body.append(0)
        encoded = bytes(body)
    else:
        encoded = clean.encode("ascii", errors="ignore")
    return bytes([flags, 255, 255]) + encoded


def compute_dhcid(client_id: bytes, fqdn: str) -> str:
    """RFC 4701 DHCID RDATA (base64): id_type=0x0001 (client-id) + digest_type=0x01 (SHA-256)."""
    wire = dns.name.from_text(fqdn.rstrip(".") + ".").canonicalize().to_wire()
    digest = hashlib.sha256(client_id + wire).digest()
    rdata = b"\x00\x01\x01" + digest
    return base64.b64encode(rdata).decode("ascii")


def sanitize_hostname(name: str) -> str:
    label = name.strip().split(".")[0]
    label = _HOST_CLEAN.sub("-", label).strip("-")
    return label[:63]


class DdnsManager:
    def __init__(self, cfg: DdnsSettings):
        self.cfg = cfg
        self.stats = {"updates_ok": 0, "updates_fail": 0, "deletes_ok": 0, "deletes_fail": 0}
        self._keyring = None
        if cfg.tsig_key_name and cfg.tsig_secret:
            try:
                base64.b64decode(cfg.tsig_secret.strip(), validate=True)
            except Exception as e:
                raise ValueError("TSIG gizli anahtarı geçerli Base64 formatında olmalıdır") from e
            self._keyring = dns.tsigkeyring.from_text({cfg.tsig_key_name: cfg.tsig_secret.strip()})

    @property
    def enabled(self) -> bool:
        return self.cfg.enabled

    def build_fqdn(self, hostname: str) -> str:
        clean = sanitize_hostname(hostname)
        zone = self.cfg.zone.strip(".")
        if not clean or not zone:
            return ""
        return f"{clean}.{zone}."

    def decide_update(self, opt81: ClientFqdn | None, hostname: str | None) -> tuple[bool, str, bytes | None]:
        """Döner: (güncellenecek_mi, fqdn, cevap_option81_bytes)."""
        if not self.cfg.enabled:
            return False, "", None
        raw_name = (opt81.name if opt81 and opt81.name else hostname) or ""
        fqdn = self.build_fqdn(raw_name)
        if not fqdn:
            return False, "", None

        if opt81 is None:
            if self.cfg.mode == "always" or self.cfg.update_non_ddns_clients:
                return True, fqdn, None
            return False, "", None

        if self.cfg.mode == "always":
            override = not opt81.flag_s or opt81.flag_n
            return True, fqdn, build_option81(fqdn, True, override=override, wire_encode=opt81.flag_e)

        # on_request
        if opt81.flag_n:
            return False, fqdn, build_option81(fqdn, False, override=False, wire_encode=opt81.flag_e)
        if opt81.flag_s:
            return True, fqdn, build_option81(fqdn, True, override=False, wire_encode=opt81.flag_e)
        return False, fqdn, build_option81(fqdn, False, override=False, wire_encode=opt81.flag_e)

    def _new_update(self, zone: str) -> dns.update.UpdateMessage:
        if self._keyring:
            return dns.update.UpdateMessage(zone, keyring=self._keyring,
                                            keyalgorithm=self.cfg.tsig_algorithm)
        return dns.update.UpdateMessage(zone)

    def _send_sync(self, msg: dns.update.UpdateMessage) -> int:
        resp = dns.query.tcp(msg, self.cfg.server, port=self.cfg.port, timeout=3.0)
        return resp.rcode()

    def _reverse_zone_for(self, ip: IPv4Address) -> str:
        if self.cfg.reverse_zone:
            return self.cfg.reverse_zone.rstrip(".") + "."
        parts = str(ip).split(".")
        return f"{parts[2]}.{parts[1]}.{parts[0]}.in-addr.arpa."

    def _update_sync(self, fqdn: str, ip: IPv4Address, client_id: bytes) -> bool:
        try:
            # 1) Forward A (+ RFC 4701 DHCID Name Protection)
            zone = self.cfg.zone.strip(".") + "."
            owner = dns.name.from_text(fqdn)
            dhcid = compute_dhcid(client_id, fqdn)
            if self.cfg.name_protection:
                # RFC 4701 Adım 1: İsim henüz hiç yoksa A + DHCID ekle
                fwd = self._new_update(zone)
                fwd.absent(owner)
                fwd.add(owner, self.cfg.ttl, dns.rdatatype.A, str(ip))
                fwd.add(owner, self.cfg.ttl, dns.rdatatype.DHCID, dhcid)
                rc = self._send_sync(fwd)
                if rc == dns.rcode.YXDOMAIN:
                    # RFC 4701 Adım 2: İsim var; yalnızca DHCID bize aitse A kaydını güncelle
                    fwd2 = self._new_update(zone)
                    fwd2.present(owner, dns.rdatatype.DHCID, dhcid)
                    fwd2.replace(owner, self.cfg.ttl, dns.rdatatype.A, str(ip))
                    rc = self._send_sync(fwd2)
            else:
                fwd = self._new_update(zone)
                fwd.replace(owner, self.cfg.ttl, dns.rdatatype.A, str(ip))
                rc = self._send_sync(fwd)
            if rc != dns.rcode.NOERROR:
                log.warning("DDNS A güncellemesi reddedildi (%s -> %s): rcode=%s",
                            fqdn, ip, dns.rcode.to_text(rc))
                self.stats["updates_fail"] += 1
                return False

            # 2) Reverse PTR
            rev_zone = self._reverse_zone_for(ip)
            rev = self._new_update(rev_zone)
            ptr_name = dns.reversename.from_address(str(ip))
            rev.replace(ptr_name, self.cfg.ttl, dns.rdatatype.PTR, fqdn)
            rc_ptr = self._send_sync(rev)
            if rc_ptr != dns.rcode.NOERROR:
                log.warning("DDNS PTR güncellemesi reddedildi (%s -> %s): rcode=%s",
                            ip, fqdn, dns.rcode.to_text(rc_ptr))
            self.stats["updates_ok"] += 1
            log.info("DDNS güncellendi: %s <-> %s", fqdn, ip)
            return True
        except Exception as e:  # noqa: BLE001
            self.stats["updates_fail"] += 1
            log.warning("DDNS güncelleme hatası (%s -> %s): %s", fqdn, ip, e)
            return False

    def _delete_sync(self, hostname: str, ip: IPv4Address, client_id: bytes | None = None) -> bool:
        fqdn = self.build_fqdn(hostname)
        if not fqdn:
            return False
        try:
            fwd = self._new_update(self.cfg.zone.strip(".") + ".")
            owner = dns.name.from_text(fqdn)
            # Sadece bu IP'ye ait kaydı sil; başka istemcinin aynı isimli kaydına dokunma
            fwd.present(owner, dns.rdatatype.A, str(ip))
            if self.cfg.name_protection and client_id:
                dhcid = compute_dhcid(client_id, fqdn)
                fwd.present(owner, dns.rdatatype.DHCID, dhcid)
            fwd.delete(owner, dns.rdatatype.A, str(ip))
            if self.cfg.name_protection:
                fwd.delete(owner, dns.rdatatype.DHCID)
            rc_fwd = self._send_sync(fwd)
            if rc_fwd != dns.rcode.NOERROR:
                log.warning("DDNS A silme reddedildi (%s): rcode=%s", fqdn, dns.rcode.to_text(rc_fwd))
                self.stats["deletes_fail"] += 1
                return False

            rev = self._new_update(self._reverse_zone_for(ip))
            rev.delete(dns.reversename.from_address(str(ip)), dns.rdatatype.PTR, fqdn)
            rc_rev = self._send_sync(rev)
            if rc_rev != dns.rcode.NOERROR:
                log.warning("DDNS PTR silme reddedildi (%s -> %s): rcode=%s",
                            ip, fqdn, dns.rcode.to_text(rc_rev))
            self.stats["deletes_ok"] += 1
            log.info("DDNS kaydı silindi: %s (%s)", fqdn, ip)
            return True
        except Exception as e:  # noqa: BLE001
            self.stats["deletes_fail"] += 1
            log.warning("DDNS silme hatası (%s): %s", fqdn, e)
            return False

    async def update_async(self, fqdn: str, ip: IPv4Address, client_id: bytes) -> bool:
        return await asyncio.to_thread(self._update_sync, fqdn, ip, client_id)

    async def delete_async(self, hostname: str, ip: IPv4Address, client_id: bytes | None = None) -> bool:
        if not self.cfg.enabled or not self.cfg.discard_on_expire or not hostname:
            return False
        return await asyncio.to_thread(self._delete_sync, hostname, ip, client_id)

    def status(self) -> dict:
        return {
            "enabled": self.cfg.enabled,
            "server": f"{self.cfg.server}:{self.cfg.port}",
            "zone": self.cfg.zone,
            "mode": self.cfg.mode,
            "name_protection": self.cfg.name_protection,
            "discard_on_expire": self.cfg.discard_on_expire,
            "ttl": self.cfg.ttl,
            "tsig": bool(self._keyring),
            "tsig_key_name": self.cfg.tsig_key_name,
            "stats": dict(self.stats),
        }
