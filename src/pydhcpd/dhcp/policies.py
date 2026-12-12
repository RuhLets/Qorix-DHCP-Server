"""Policy eşleştirme (Windows Server 2012+ DHCP Policies).

Koşul alanları: mac, vendor_class, user_class, client_id, hostname,
relay_circuit_id, relay_remote_id. Değerlerde '*' joker karakteri kullanılabilir.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass
from fnmatch import fnmatchcase

from ..config.schema import Condition, Policy
from ..protocol.packet import RAI_CIRCUIT_ID, RAI_REMOTE_ID, DHCPPacket


@dataclass
class ClientInfo:
    mac: str = ""
    client_id: str = ""
    vendor_class: str = ""
    user_class: str = ""
    hostname: str = ""
    relay_circuit_id: str = ""
    relay_remote_id: str = ""
    client_arch: str = ""              # RFC 4578 Option 93 (örn: "0", "7", "9", "11")

    @classmethod
    def from_packet(cls, pkt: DHCPPacket) -> "ClientInfo":
        rai = pkt.relay_agent_info
        raw_arch = pkt.options.get(93)
        arch = str(struct.unpack("!H", raw_arch[:2])[0]) if raw_arch and len(raw_arch) >= 2 else ""
        return cls(
            mac=pkt.mac,
            client_id=(pkt.client_id or b"").hex(),
            vendor_class=pkt.vendor_class or "",
            user_class=pkt.user_class or "",
            hostname=pkt.hostname or "",
            relay_circuit_id=rai.get(RAI_CIRCUIT_ID, b"").hex(),
            relay_remote_id=rai.get(RAI_REMOTE_ID, b"").hex(),
            client_arch=arch,
        )


def condition_matches(cond: Condition, info: ClientInfo) -> bool:
    value = str(getattr(info, cond.field, "")).lower()
    hit = any(fnmatchcase(value, pattern.lower()) for pattern in cond.values)
    return hit if cond.operator == "equals" else not hit


def policy_matches(policy: Policy, info: ClientInfo) -> bool:
    results = (condition_matches(c, info) for c in policy.conditions)
    return all(results) if policy.match == "all" else any(results)


def select_policy(policies: list[Policy], info: ClientInfo) -> Policy | None:
    """Processing order'a göre ilk eşleşen etkin policy (Windows davranışı)."""
    for p in sorted((p for p in policies if p.enabled), key=lambda p: p.order):
        if policy_matches(p, info):
            return p
    return None
