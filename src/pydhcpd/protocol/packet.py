"""DHCPv4 paket ayrıştırma / oluşturma (RFC 2131, 2132, 3046, 3396, 3527)."""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from ipaddress import IPv4Address

BOOTREQUEST = 1
BOOTREPLY = 2

DHCPDISCOVER = 1
DHCPOFFER = 2
DHCPREQUEST = 3
DHCPDECLINE = 4
DHCPACK = 5
DHCPNAK = 6
DHCPRELEASE = 7
DHCPINFORM = 8

MSG_TYPE_NAMES = {
    DHCPDISCOVER: "DISCOVER",
    DHCPOFFER: "OFFER",
    DHCPREQUEST: "REQUEST",
    DHCPDECLINE: "DECLINE",
    DHCPACK: "ACK",
    DHCPNAK: "NAK",
    DHCPRELEASE: "RELEASE",
    DHCPINFORM: "INFORM",
}

OPT_PAD = 0
OPT_SUBNET_MASK = 1
OPT_HOSTNAME = 12
OPT_REQUESTED_IP = 50
OPT_LEASE_TIME = 51
OPT_OVERLOAD = 52
OPT_MSG_TYPE = 53
OPT_SERVER_ID = 54
OPT_PRL = 55
OPT_MESSAGE = 56
OPT_MAX_MSG_SIZE = 57
OPT_RENEWAL_TIME = 58
OPT_REBINDING_TIME = 59
OPT_VENDOR_CLASS = 60
OPT_CLIENT_ID = 61
OPT_USER_CLASS = 77
OPT_CLIENT_FQDN = 81
OPT_RELAY_AGENT = 82
OPT_SUBNET_SELECTION = 118
OPT_END = 255

# Option 82 alt-option'ları
RAI_CIRCUIT_ID = 1
RAI_REMOTE_ID = 2
RAI_LINK_SELECTION = 5

MAGIC_COOKIE = b"\x63\x82\x53\x63"
BROADCAST_FLAG = 0x8000
ZERO_IP = IPv4Address(0)
MIN_PACKET_SIZE = 300

_HEADER = struct.Struct("!BBBBIHH4s4s4s4s16s64s128s")  # 236 byte


class PacketError(ValueError):
    pass


def _parse_options(buf: bytes, into: dict[int, bytes]) -> None:
    i, n = 0, len(buf)
    while i < n:
        code = buf[i]
        if code == OPT_PAD:
            i += 1
            continue
        if code == OPT_END:
            break
        if i + 1 >= n:
            raise PacketError("Option uzunluk alanı eksik")
        length = buf[i + 1]
        start, end = i + 2, i + 2 + length
        if end > n:
            raise PacketError(f"Option {code} paket sınırını aşıyor")
        # RFC 3396: aynı option birden fazla gelirse birleştirilir
        into[code] = into.get(code, b"") + buf[start:end]
        i = end


def _encode_options(options: dict[int, bytes]) -> bytes:
    first = [c for c in (OPT_MSG_TYPE, OPT_SERVER_ID) if c in options]
    middle = [c for c in options if c not in (OPT_MSG_TYPE, OPT_SERVER_ID, OPT_RELAY_AGENT)]
    last = [OPT_RELAY_AGENT] if OPT_RELAY_AGENT in options else []  # RFC 3046: 82 en sonda
    out = bytearray()
    for code in first + middle + last:
        val = options[code]
        if not val:
            out += bytes([code, 0])
            continue
        for i in range(0, len(val), 255):  # RFC 3396: uzun option bölünür
            chunk = val[i:i + 255]
            out += bytes([code, len(chunk)]) + chunk
    out.append(OPT_END)
    return bytes(out)


def _parse_suboptions(raw: bytes) -> dict[int, bytes]:
    out: dict[int, bytes] = {}
    i = 0
    while i + 2 <= len(raw):
        code, length = raw[i], raw[i + 1]
        if i + 2 + length > len(raw):
            break
        out[code] = raw[i + 2:i + 2 + length]
        i += 2 + length
    return out


def format_relay_subopt(raw: bytes | None) -> str | None:
    """Option 82 alt alanını (Circuit-ID / Remote-ID) insan okunabilir biçime çevirir.

    - Tamamı yazdırılabilir ASCII ise doğrudan metin (örn: 'Gi1/0/24', 'SW-KAT2:VLAN10')
    - Cisco ASCII ön ekli Remote-ID / Circuit-ID (0x01 + uzunluk + ASCII) ise metin (örn: 'SW-CORE-01')
    - Cisco ikili Circuit-ID (0x00 0x04 + 2-bayt VLAN + Modül + Port) ise 'VLAN 110 · 4/38'
    - Cisco/Aruba 2-bayt ön ek + 6-bayt MAC (8 bayt) ise son 6 bayt MAC olarak biçimlenir
    - 6 bayt ikili değer ise MAC formatı (örn: 'aa:bb:cc:dd:ee:ff')
    - Diğer ikili değerler hex olarak gösterilir.
    """
    if not raw:
        return None
    if all(32 <= b <= 126 for b in raw):
        txt = raw.decode("ascii").strip()
        if txt:
            return txt
    if len(raw) >= 3 and raw[0] in (0, 1) and raw[1] == len(raw) - 2 and all(32 <= b <= 126 for b in raw[2:]):
        txt = raw[2:].decode("ascii").strip()
        if txt:
            return txt
    if len(raw) == 6 and raw[0] == 0 and raw[1] == 4:
        vlan = (raw[2] << 8) | raw[3]
        return f"VLAN {vlan} · {raw[4]}/{raw[5]}"
    if len(raw) == 8 and raw[0] in (0, 1) and raw[1] == 6:
        return ":".join(f"{b:02x}" for b in raw[2:8])
    if len(raw) == 6:
        return ":".join(f"{b:02x}" for b in raw)
    return raw.hex()


@dataclass
class DHCPPacket:
    op: int = BOOTREQUEST
    htype: int = 1
    hlen: int = 6
    hops: int = 0
    xid: int = 0
    secs: int = 0
    flags: int = 0
    ciaddr: IPv4Address = ZERO_IP
    yiaddr: IPv4Address = ZERO_IP
    siaddr: IPv4Address = ZERO_IP
    giaddr: IPv4Address = ZERO_IP
    chaddr: bytes = b"\x00" * 16
    sname: bytes = b""
    file: bytes = b""
    options: dict[int, bytes] = field(default_factory=dict)

    # ------------------------------------------------------------ parse/build
    @classmethod
    def parse(cls, data: bytes) -> "DHCPPacket":
        if len(data) < _HEADER.size + 4:
            raise PacketError("Paket çok kısa")
        (op, htype, hlen, hops, xid, secs, flags, ciaddr, yiaddr, siaddr, giaddr,
         chaddr, sname, file_) = _HEADER.unpack_from(data)
        if data[_HEADER.size:_HEADER.size + 4] != MAGIC_COOKIE:
            raise PacketError("Magic cookie geçersiz")
        if hlen > 16:
            raise PacketError(f"Geçersiz hlen: {hlen}")
        options: dict[int, bytes] = {}
        _parse_options(data[_HEADER.size + 4:], options)
        overload = options.pop(OPT_OVERLOAD, b"")
        if overload:
            if overload[0] & 1:
                _parse_options(file_, options)
                file_ = b""
            if overload[0] & 2:
                _parse_options(sname, options)
                sname = b""
        return cls(
            op=op, htype=htype, hlen=hlen, hops=hops, xid=xid, secs=secs, flags=flags,
            ciaddr=IPv4Address(ciaddr), yiaddr=IPv4Address(yiaddr),
            siaddr=IPv4Address(siaddr), giaddr=IPv4Address(giaddr),
            chaddr=chaddr, sname=sname.rstrip(b"\x00"), file=file_.rstrip(b"\x00"),
            options=options,
        )

    def build(self) -> bytes:
        header = _HEADER.pack(
            self.op, self.htype, self.hlen, self.hops, self.xid & 0xFFFFFFFF,
            self.secs, self.flags,
            self.ciaddr.packed, self.yiaddr.packed, self.siaddr.packed, self.giaddr.packed,
            self.chaddr.ljust(16, b"\x00")[:16], self.sname[:64], self.file[:128],
        )
        pkt = header + MAGIC_COOKIE + _encode_options(self.options)
        if len(pkt) < MIN_PACKET_SIZE:
            pkt += b"\x00" * (MIN_PACKET_SIZE - len(pkt))
        return pkt

    # ------------------------------------------------------------ yardımcılar
    def _ip_opt(self, code: int) -> IPv4Address | None:
        v = self.options.get(code)
        return IPv4Address(v[:4]) if v and len(v) >= 4 else None

    def _str_opt(self, code: int) -> str | None:
        v = self.options.get(code)
        if not v:
            return None
        return v.decode("utf-8", errors="replace").rstrip("\x00")

    @property
    def msg_type(self) -> int | None:
        v = self.options.get(OPT_MSG_TYPE)
        return v[0] if v else None

    @property
    def msg_type_name(self) -> str:
        mt = self.msg_type
        return "BOOTP" if mt is None else MSG_TYPE_NAMES.get(mt, f"UNKNOWN({mt})")

    @property
    def hwaddr(self) -> bytes:
        return self.chaddr[: self.hlen]

    @property
    def mac(self) -> str:
        return ":".join(f"{b:02x}" for b in self.hwaddr)

    @property
    def client_id(self) -> bytes | None:
        return self.options.get(OPT_CLIENT_ID) or None

    @property
    def requested_ip(self) -> IPv4Address | None:
        return self._ip_opt(OPT_REQUESTED_IP)

    @property
    def server_id(self) -> IPv4Address | None:
        return self._ip_opt(OPT_SERVER_ID)

    @property
    def hostname(self) -> str | None:
        h = self._str_opt(OPT_HOSTNAME)
        if h:
            return h
        # Option 12 yoksa Option 81 (Client FQDN, RFC 4702) üzerinden istemci adını çek
        fqdn_raw = self.options.get(OPT_CLIENT_FQDN)
        if fqdn_raw and len(fqdn_raw) > 3:
            flags = fqdn_raw[0]
            name_bytes = fqdn_raw[3:]
            if flags & 0x04:  # E=1: RFC 1035 label formatı
                labels: list[str] = []
                i = 0
                while i < len(name_bytes) and name_bytes[i]:
                    ln = name_bytes[i]
                    i += 1
                    labels.append(name_bytes[i:i + ln].decode("utf-8", errors="replace"))
                    i += ln
                if labels:
                    return labels[0]
            else:  # E=0: düz ASCII
                txt = name_bytes.decode("utf-8", errors="replace").strip(".\x00 ")
                if txt:
                    return txt.split(".")[0]
        return None

    @property
    def vendor_class(self) -> str | None:
        return self._str_opt(OPT_VENDOR_CLASS)

    @property
    def user_class(self) -> str | None:
        return self._str_opt(OPT_USER_CLASS)

    @property
    def parameter_request_list(self) -> list[int] | None:
        v = self.options.get(OPT_PRL)
        return list(v) if v else None

    @property
    def max_message_size(self) -> int | None:
        v = self.options.get(OPT_MAX_MSG_SIZE)
        return struct.unpack("!H", v[:2])[0] if v and len(v) >= 2 else None

    @property
    def is_broadcast(self) -> bool:
        return bool(self.flags & BROADCAST_FLAG)

    @property
    def relay_agent_info(self) -> dict[int, bytes]:
        raw = self.options.get(OPT_RELAY_AGENT)
        return _parse_suboptions(raw) if raw else {}

    @property
    def relay_circuit_id(self) -> str | None:
        """Option 82 Sub-Option 1: Switch port / VLAN kimliği (Circuit-ID)."""
        return format_relay_subopt(self.relay_agent_info.get(RAI_CIRCUIT_ID))

    @property
    def relay_remote_id(self) -> str | None:
        """Option 82 Sub-Option 2: Switch MAC / cihaz kimliği (Remote-ID)."""
        return format_relay_subopt(self.relay_agent_info.get(RAI_REMOTE_ID))

    @property
    def link_selection(self) -> IPv4Address | None:
        """RFC 3011 (option 118) veya RFC 3527 (82/5) link-selection adresi."""
        ip = self._ip_opt(OPT_SUBNET_SELECTION)
        if ip is not None:
            return ip
        sub = self.relay_agent_info.get(RAI_LINK_SELECTION)
        return IPv4Address(sub[:4]) if sub and len(sub) >= 4 else None

    def summary(self) -> str:
        return (f"{self.msg_type_name} xid=0x{self.xid:08x} mac={self.mac} "
                f"ciaddr={self.ciaddr} yiaddr={self.yiaddr} giaddr={self.giaddr}")
