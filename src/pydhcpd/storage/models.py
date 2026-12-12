"""Kira (lease) domain modeli."""
from __future__ import annotations

from dataclasses import asdict, dataclass, fields
from ipaddress import IPv4Address


class LeaseState:
    OFFERED = "offered"
    ACTIVE = "active"
    EXPIRED = "expired"
    RELEASED = "released"
    DECLINED = "declined"   # Windows: BAD_ADDRESS


HOLDING_STATES = (LeaseState.OFFERED, LeaseState.ACTIVE, LeaseState.DECLINED)
BAD_ADDRESS_KEY = "BAD_ADDRESS"


@dataclass
class Lease:
    ip: str
    scope: str
    mac: str
    client_key: str
    hostname: str | None
    state: str
    starts: float
    expires: float
    updated: float
    owner: str | None = None
    circuit_id: str | None = None   # Option 82 Sub-Opt 1 (Switch Port / VLAN)
    remote_id: str | None = None    # Option 82 Sub-Opt 2 (Switch MAC / Adı)
    device_type: str | None = None  # DHCP Parmak İzi (Windows / Linux / Cisco / VoIP / Yazıcı vb.)

    def is_holding(self, now: float) -> bool:
        """Adres şu anda kullanımda mı (başka istemciye verilemez)?"""
        return self.state in HOLDING_STATES and self.expires > now

    @property
    def ip_int(self) -> int:
        return int(IPv4Address(self.ip))

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Lease":
        names = {f.name for f in fields(cls)}
        return cls(**{k: v for k, v in d.items() if k in names})
