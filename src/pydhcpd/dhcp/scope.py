"""Scope / Superscope çalışma zamanı modelleri."""
from __future__ import annotations

from ipaddress import IPv4Address
from typing import Iterator

from ..config.schema import Config, Policy, Reservation, ScopeConfig
from .policies import ClientInfo, select_policy

Range = tuple[int, int]


def subtract_ranges(ranges: list[Range], blocks: list[Range]) -> list[Range]:
    result: list[Range] = []
    for s, e in ranges:
        segs = [(s, e)]
        for bs, be in blocks:
            new = []
            for a, b in segs:
                if be < a or bs > b:
                    new.append((a, b))
                    continue
                if a < bs:
                    new.append((a, bs - 1))
                if be < b:
                    new.append((be + 1, b))
            segs = new
        result.extend(segs)
    return result


class Scope:
    def __init__(self, cfg: ScopeConfig):
        self.cfg = cfg
        self.name = cfg.name
        self.network = cfg.subnet
        self._net = int(cfg.subnet.network_address)
        self._bcast = int(cfg.subnet.broadcast_address)
        self._ranges: list[Range] = sorted((int(r.start), int(r.end)) for r in cfg.ranges)
        self._excl: list[Range] = [(int(r.start), int(r.end)) for r in cfg.exclusions]
        self.res_by_mac: dict[str, Reservation] = {r.mac: r for r in cfg.reservations}
        self.res_by_ip: dict[int, Reservation] = {int(r.ip): r for r in cfg.reservations}
        self._size: int | None = None

    @property
    def active(self) -> bool:
        return self.cfg.active

    def contains(self, ip: IPv4Address) -> bool:
        return ip in self.network

    def _usable(self, ip: int) -> bool:
        if self.network.prefixlen >= 31:
            return True
        return ip != self._net and ip != self._bcast

    def is_excluded(self, ip: int) -> bool:
        return any(s <= ip <= e for s, e in self._excl)

    @staticmethod
    def _in(ip: int, ranges: list[Range]) -> bool:
        return any(s <= ip <= e for s, e in ranges)

    def in_pool(self, ip: int | IPv4Address) -> bool:
        ip = int(ip)
        return self._usable(ip) and self._in(ip, self._ranges) and not self.is_excluded(ip)

    def reservation_for(self, mac: str) -> Reservation | None:
        return self.res_by_mac.get(mac)

    def reservation_owner(self, ip: int | IPv4Address) -> Reservation | None:
        return self.res_by_ip.get(int(ip))

    def select_policy(self, info: ClientInfo) -> Policy | None:
        return select_policy(self.cfg.policies, info)

    def allocation_ranges(self, policy: Policy | None) -> list[Range]:
        """Policy range'i varsa onu; yoksa scope aralığından policy aralıkları çıkarılmış hali."""
        if policy and policy.ranges:
            return [(int(r.start), int(r.end)) for r in policy.ranges]
        blocked = [(int(r.start), int(r.end)) for p in self.cfg.policies if p.enabled for r in p.ranges]
        return subtract_ranges(self._ranges, blocked) if blocked else list(self._ranges)

    def iter_candidates(self, ranges: list[Range]) -> Iterator[int]:
        for s, e in ranges:
            for ip in range(s, e + 1):
                if self._usable(ip) and not self.is_excluded(ip) and ip not in self.res_by_ip:
                    yield ip

    def in_ranges(self, ip: int, ranges: list[Range]) -> bool:
        return (self._usable(ip) and self._in(ip, ranges)
                and not self.is_excluded(ip) and ip not in self.res_by_ip)

    def add_reservation(self, res: Reservation) -> None:
        if res.ip not in self.network:
            raise ValueError(f"IP {res.ip} ağ {self.network} dışında")
        if res.mac in self.res_by_mac or int(res.ip) in self.res_by_ip:
            raise ValueError(f"Yinelenen rezervasyon: {res.mac} / {res.ip}")
        self.cfg.reservations.append(res)
        self.res_by_mac[res.mac] = res
        self.res_by_ip[int(res.ip)] = res

    def remove_reservation(self, mac: str) -> bool:
        res = self.res_by_mac.pop(mac, None)
        if res is None:
            return False
        self.res_by_ip.pop(int(res.ip), None)
        self.cfg.reservations = [r for r in self.cfg.reservations if r.mac != mac]
        return True

    @property
    def size(self) -> int:
        """Dağıtılabilir adres sayısı (exclusion'lar hariç, rezervasyonlar dahil)."""
        if self._size is None:
            self._size = sum(1 for s, e in self._ranges for ip in range(s, e + 1)
                             if self._usable(ip) and not self.is_excluded(ip))
        return self._size


class ScopeManager:
    def __init__(self, cfg: Config):
        self.scopes: dict[str, Scope] = {s.name: Scope(s) for s in cfg.scopes}
        self.superscopes: dict[str, list[Scope]] = {}
        self.superscope_of: dict[str, str] = {}
        for ss in cfg.superscopes:
            self.superscopes[ss.name] = [self.scopes[n] for n in ss.scopes]
            for n in ss.scopes:
                self.superscope_of[n] = ss.name

    def add(self, sc_cfg: ScopeConfig) -> Scope:
        if sc_cfg.name in self.scopes:
            raise ValueError(f"Scope zaten mevcut: {sc_cfg.name}")
        for existing in self.scopes.values():
            if existing.network.overlaps(sc_cfg.subnet):
                raise ValueError(f"Ağ çakışması: {sc_cfg.subnet} <-> {existing.network}")
        sc = Scope(sc_cfg)
        self.scopes[sc.name] = sc
        return sc

    def remove(self, name: str) -> bool:
        sc = self.scopes.pop(name, None)
        if sc is None:
            return False
        ss = self.superscope_of.pop(name, None)
        if ss and ss in self.superscopes:
            self.superscopes[ss] = [m for m in self.superscopes[ss] if m.name != name]
        return True

    def get(self, name: str) -> Scope | None:
        return self.scopes.get(name)

    def find_by_ip(self, ip: IPv4Address, active_only: bool = False) -> Scope | None:
        for s in self.scopes.values():
            if s.contains(ip) and (s.active or not active_only):
                return s
        return None

    def candidates(self, link_addr: IPv4Address) -> list[Scope]:
        """Bağlantı adresine göre aday scope'lar (superscope üyeleri dahil)."""
        sc = self.find_by_ip(link_addr)
        if sc is None:
            return []
        ss = self.superscope_of.get(sc.name)
        members = [sc] + ([m for m in self.superscopes[ss] if m is not sc] if ss else [])
        return [m for m in members if m.active]
