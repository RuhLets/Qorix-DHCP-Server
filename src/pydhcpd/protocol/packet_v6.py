"""DHCPv6 paket ayrıştırma / oluşturma (RFC 8415)."""
from __future__ import annotations

import os
import struct
import time
from dataclasses import dataclass, field
from ipaddress import IPv6Address

# Mesaj tipleri (RFC 8415 Section 7.3)
V6_SOLICIT = 1
V6_ADVERTISE = 2
V6_REQUEST = 3
V6_CONFIRM = 4
V6_RENEW = 5
V6_REBIND = 6
V6_REPLY = 7
V6_RELEASE = 8
V6_DECLINE = 9
V6_INFORMATION_REQUEST = 11
V6_RELAY_FORW = 12
V6_RELAY_REPL = 13

V6_MSG_NAMES = {
    V6_SOLICIT: "SOLICIT",
    V6_ADVERTISE: "ADVERTISE",
    V6_REQUEST: "REQUEST",
    V6_CONFIRM: "CONFIRM",
    V6_RENEW: "RENEW",
    V6_REBIND: "REBIND",
    V6_REPLY: "REPLY",
    V6_RELEASE: "RELEASE",
    V6_DECLINE: "DECLINE",
    V6_INFORMATION_REQUEST: "INFO-REQ",
    V6_RELAY_FORW: "RELAY-FORW",
    V6_RELAY_REPL: "RELAY-REPL",
}

# Option kodları
OPT6_CLIENTID = 1
OPT6_SERVERID = 2
OPT6_IA_NA = 3
OPT6_IAADDR = 5
OPT6_ORO = 6
OPT6_PREFERENCE = 7
OPT6_ELAPSED_TIME = 8
OPT6_RELAY_MSG = 9
OPT6_STATUS_CODE = 13
OPT6_INTERFACE_ID = 18
OPT6_DNS_SERVERS = 23
OPT6_DOMAIN_SEARCH = 24

# Status kodları
STATUS_SUCCESS = 0
STATUS_NO_ADDRS_AVAIL = 2
STATUS_NO_BINDING = 3
STATUS_NOT_ON_LINK = 4

DUID_EPOCH = 946684800  # 2000-01-01T00:00:00Z


def generate_duid_llt() -> bytes:
    """RFC 8415 DUID-LLT (type=1, hwtype=1 Ethernet, 32-bit time, 6-byte random MAC)."""
    t = max(0, int(time.time()) - DUID_EPOCH) & 0xFFFFFFFF
    mac = bytes([0x02]) + os.urandom(5)
    return struct.pack("!HHI", 1, 1, t) + mac


def encode_domains_v6(names: list[str]) -> bytes:
    out = bytearray()
    for name in names:
        for label in name.strip(".").split("."):
            if not label:
                continue
            raw = label.encode("ascii", errors="ignore")[:63]
            out.append(len(raw))
            out += raw
        out.append(0)
    return bytes(out)


def encode_status(code: int, message: str = "") -> bytes:
    return struct.pack("!H", code) + message.encode("utf-8")


@dataclass
class IAAddr:
    ip: IPv6Address
    preferred: int
    valid: int

    def build(self) -> bytes:
        return self.ip.packed + struct.pack("!II", self.preferred, self.valid)

    @classmethod
    def parse(cls, data: bytes) -> "IAAddr":
        if len(data) < 24:
            raise ValueError("IAADDR çok kısa")
        ip = IPv6Address(data[:16])
        pref, valid = struct.unpack("!II", data[16:24])
        return cls(ip=ip, preferred=pref, valid=valid)


@dataclass
class IANA:
    iaid: int
    t1: int = 0
    t2: int = 0
    addrs: list[IAAddr] = field(default_factory=list)
    status: tuple[int, str] | None = None

    def build(self) -> bytes:
        body = bytearray(struct.pack("!III", self.iaid & 0xFFFFFFFF, self.t1, self.t2))
        for addr in self.addrs:
            raw = addr.build()
            body += struct.pack("!HH", OPT6_IAADDR, len(raw)) + raw
        if self.status is not None:
            raw = encode_status(self.status[0], self.status[1])
            body += struct.pack("!HH", OPT6_STATUS_CODE, len(raw)) + raw
        return bytes(body)

    @classmethod
    def parse(cls, data: bytes) -> "IANA":
        if len(data) < 12:
            raise ValueError("IA_NA çok kısa")
        iaid, t1, t2 = struct.unpack("!III", data[:12])
        addrs: list[IAAddr] = []
        i = 12
        while i + 4 <= len(data):
            code, ln = struct.unpack("!HH", data[i:i + 4])
            val = data[i + 4:i + 4 + ln]
            if code == OPT6_IAADDR and len(val) >= 24:
                addrs.append(IAAddr.parse(val))
            i += 4 + ln
        return cls(iaid=iaid, t1=t1, t2=t2, addrs=addrs)


@dataclass
class DHCPv6Packet:
    msg_type: int
    txid: int
    options: list[tuple[int, bytes]] = field(default_factory=list)

    @classmethod
    def parse(cls, data: bytes) -> "DHCPv6Packet":
        if len(data) < 4:
            raise ValueError("DHCPv6 paketi çok kısa")
        mtype = data[0]
        txid = (data[1] << 16) | (data[2] << 8) | data[3]
        opts: list[tuple[int, bytes]] = []
        i = 4
        while i + 4 <= len(data):
            code, ln = struct.unpack("!HH", data[i:i + 4])
            if i + 4 + ln > len(data):
                raise ValueError(f"DHCPv6 option {code} paket sınırını aşıyor")
            opts.append((code, data[i + 4:i + 4 + ln]))
            i += 4 + ln
        return cls(msg_type=mtype, txid=txid, options=opts)

    def build(self) -> bytes:
        hdr = bytes([self.msg_type, (self.txid >> 16) & 0xFF, (self.txid >> 8) & 0xFF, self.txid & 0xFF])
        out = bytearray(hdr)
        for code, val in self.options:
            out += struct.pack("!HH", code, len(val)) + val
        return bytes(out)

    def get_option(self, code: int) -> bytes | None:
        for c, v in self.options:
            if c == code:
                return v
        return None

    def get_options(self, code: int) -> list[bytes]:
        return [v for c, v in self.options if c == code]

    @property
    def client_id(self) -> bytes | None:
        return self.get_option(OPT6_CLIENTID)

    @property
    def server_id(self) -> bytes | None:
        return self.get_option(OPT6_SERVERID)

    @property
    def ia_nas(self) -> list[IANA]:
        return [IANA.parse(raw) for raw in self.get_options(OPT6_IA_NA)]

    @property
    def msg_name(self) -> str:
        return V6_MSG_NAMES.get(self.msg_type, f"V6({self.msg_type})")


@dataclass
class RelayMessageV6:
    """RFC 8415 RELAY-FORW (12) / RELAY-REPL (13) çerçevesi."""
    msg_type: int
    hop_count: int
    link_addr: IPv6Address
    peer_addr: IPv6Address
    options: list[tuple[int, bytes]] = field(default_factory=list)

    @classmethod
    def parse(cls, data: bytes) -> "RelayMessageV6":
        if len(data) < 34:
            raise ValueError("DHCPv6 relay paketi çok kısa")
        mtype, hop = data[0], data[1]
        link_addr = IPv6Address(data[2:18])
        peer_addr = IPv6Address(data[18:34])
        opts: list[tuple[int, bytes]] = []
        i = 34
        while i + 4 <= len(data):
            code, ln = struct.unpack("!HH", data[i:i + 4])
            if i + 4 + ln > len(data):
                raise ValueError(f"DHCPv6 relay option {code} sınır aşımı")
            opts.append((code, data[i + 4:i + 4 + ln]))
            i += 4 + ln
        return cls(msg_type=mtype, hop_count=hop, link_addr=link_addr, peer_addr=peer_addr, options=opts)

    def build(self) -> bytes:
        out = bytearray(bytes([self.msg_type, self.hop_count & 0xFF]) + self.link_addr.packed + self.peer_addr.packed)
        for code, val in self.options:
            out += struct.pack("!HH", code, len(val)) + val
        return bytes(out)

    def get_option(self, code: int) -> bytes | None:
        for c, v in self.options:
            if c == code:
                return v
        return None
