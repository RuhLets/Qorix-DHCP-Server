"""DHCP option tanımları ve kodlama/çözme yardımcıları (RFC 2132 ve ekleri).

Windows'taki "Predefined Options" mantığı: her option'ın bir kodu, adı ve veri
tipi vardır. Konfigürasyonda option'lar ada ("router") veya koda ("3") göre
yazılabilir. Özel option'lar `option_definitions` ile eklenebilir.
"""
from __future__ import annotations

import ipaddress
import struct
from typing import Any

# Veri tipleri
IP = "ip"            # tek IPv4
IPS = "ips"          # IPv4 listesi
U8 = "u8"
U16 = "u16"
U32 = "u32"
I32 = "i32"
BOOL = "bool"
STR = "str"
BYTES = "bytes"      # ham veri ("hex:0a0b0c" veya düz metin)
DOMAINS = "domains"  # RFC 1035 domain listesi (option 119)
ROUTES = "routes"    # RFC 3442 classless static routes (option 121/249)

TYPES = {IP, IPS, U8, U16, U32, I32, BOOL, STR, BYTES, DOMAINS, ROUTES}

OPTION_DEFS: dict[int, tuple[str, str]] = {
    1: ("subnet_mask", IP),
    2: ("time_offset", I32),
    3: ("router", IPS),
    4: ("time_servers", IPS),
    6: ("dns_servers", IPS),
    12: ("hostname", STR),
    15: ("domain_name", STR),
    26: ("interface_mtu", U16),
    28: ("broadcast_address", IP),
    42: ("ntp_servers", IPS),
    43: ("vendor_specific", BYTES),
    44: ("netbios_name_servers", IPS),
    46: ("netbios_node_type", U8),
    47: ("netbios_scope", STR),
    50: ("requested_ip", IP),
    51: ("lease_time", U32),
    52: ("option_overload", U8),
    53: ("message_type", U8),
    54: ("server_id", IP),
    55: ("parameter_request_list", BYTES),
    56: ("message", STR),
    57: ("max_message_size", U16),
    58: ("renewal_time", U32),
    59: ("rebinding_time", U32),
    60: ("vendor_class_id", STR),
    61: ("client_id", BYTES),
    66: ("tftp_server_name", STR),
    67: ("bootfile_name", STR),
    77: ("user_class", BYTES),
    81: ("client_fqdn", BYTES),
    82: ("relay_agent_info", BYTES),
    93: ("client_arch", U16),          # RFC 4578 PXE mimarisi: 0=BIOS, 7/9=UEFI x64, 11=ARM64
    94: ("client_ndi", BYTES),
    97: ("client_guid", BYTES),
    118: ("subnet_selection", IP),
    119: ("domain_search", DOMAINS),
    121: ("classless_static_routes", ROUTES),
    150: ("tftp_server_address", IPS),
    249: ("ms_classless_static_routes", ROUTES),
    252: ("wpad_url", STR),
}

BUILTIN_OPTION_DEFS: dict[int, tuple[str, str]] = dict(OPTION_DEFS)
NAME_TO_CODE: dict[str, int] = {}


def _rebuild_index() -> None:
    NAME_TO_CODE.clear()
    for code, (name, _) in OPTION_DEFS.items():
        NAME_TO_CODE[name] = code


_rebuild_index()


def custom_option_definitions() -> list[dict[str, Any]]:
    """Standart dışı (özel tanımlanmış) option tanımlarını döndürür."""
    return [
        {"code": c, "name": n, "type": t}
        for c, (n, t) in sorted(OPTION_DEFS.items())
        if BUILTIN_OPTION_DEFS.get(c) != (n, t)
    ]


def register_option(code: int, name: str, typ: str) -> None:
    """Özel option tanımı ekler (Windows: Set Predefined Options)."""
    if not 1 <= int(code) <= 254:
        raise ValueError(f"Option kodu 1-254 arası olmalı: {code}")
    name = str(name).strip()
    if not name:
        raise ValueError("Option adı boş olamaz")
    if typ not in TYPES:
        raise ValueError(f"Geçersiz option tipi {typ!r}, geçerli: {sorted(TYPES)}")
    OPTION_DEFS[int(code)] = (name, typ)
    _rebuild_index()


def resolve_code(key: Any) -> int:
    if isinstance(key, int):
        code = key
    else:
        s = str(key).strip()
        if s.isdigit():
            code = int(s)
        elif s in NAME_TO_CODE:
            code = NAME_TO_CODE[s]
        else:
            raise ValueError(f"Bilinmeyen DHCP option: {key!r}")
    if not 1 <= code <= 254:
        raise ValueError(f"Option kodu 1-254 arası olmalı: {code}")
    return code


def option_type(code: int) -> str:
    return OPTION_DEFS.get(code, ("", BYTES))[1]


def option_name(code: int) -> str:
    return OPTION_DEFS.get(code, (f"option_{code}", BYTES))[0]


def _as_list(v: Any) -> list:
    return list(v) if isinstance(v, (list, tuple)) else [v]


def _encode_bytes(value: Any) -> bytes:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, str):
        if value.startswith("hex:"):
            return bytes.fromhex(value[4:].replace(":", "").replace(" ", ""))
        return value.encode()
    if isinstance(value, list):
        return bytes(int(x) for x in value)
    raise TypeError(f"bytes olarak kodlanamıyor: {value!r}")


def _encode_domains(names: Any) -> bytes:
    out = bytearray()
    for name in _as_list(names):
        for label in str(name).strip(".").split("."):
            if not label:
                continue
            raw = label.encode("idna") if not label.isascii() else label.encode()
            if len(raw) > 63:
                raise ValueError(f"Domain etiketi çok uzun: {label}")
            out.append(len(raw))
            out += raw
        out.append(0)
    return bytes(out)


def _encode_routes(routes: Any) -> bytes:
    out = bytearray()
    for r in _as_list(routes):
        if isinstance(r, dict):
            net, gw = r["network"], r["gateway"]
        else:
            # "10.0.0.0/8 via 192.168.1.1" veya "10.0.0.0/8,192.168.1.1"
            parts = str(r).replace(" via ", " ").replace(",", " ").split()
            if len(parts) != 2:
                raise ValueError(f"Route formatı 'ağ/prefix via gateway' olmalı: {r!r}")
            net, gw = parts
        n = ipaddress.IPv4Network(net, strict=True)
        out.append(n.prefixlen)
        out += n.network_address.packed[: (n.prefixlen + 7) // 8]
        out += ipaddress.IPv4Address(gw).packed
    return bytes(out)


def encode_option(code: int, value: Any) -> bytes:
    typ = option_type(code)
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if typ == IP:
        return ipaddress.IPv4Address(str(value)).packed
    if typ == IPS:
        return b"".join(ipaddress.IPv4Address(str(v)).packed for v in _as_list(value))
    if typ == U8:
        return struct.pack("!B", int(value))
    if typ == U16:
        return struct.pack("!H", int(value))
    if typ == U32:
        return struct.pack("!I", int(value))
    if typ == I32:
        return struct.pack("!i", int(value))
    if typ == BOOL:
        return b"\x01" if value else b"\x00"
    if typ == STR:
        return str(value).encode()
    if typ == DOMAINS:
        return _encode_domains(value)
    if typ == ROUTES:
        return _encode_routes(value)
    return _encode_bytes(value)


def decode_option(code: int, raw: bytes) -> Any:
    """Görüntüleme / API için option değerini okunur hale getirir."""
    typ = option_type(code)
    try:
        if typ == IP:
            return str(ipaddress.IPv4Address(raw[:4]))
        if typ == IPS:
            return [str(ipaddress.IPv4Address(raw[i:i + 4])) for i in range(0, len(raw) - len(raw) % 4, 4)]
        if typ == U8:
            return raw[0]
        if typ == U16:
            return struct.unpack("!H", raw[:2])[0]
        if typ == U32:
            return struct.unpack("!I", raw[:4])[0]
        if typ == I32:
            return struct.unpack("!i", raw[:4])[0]
        if typ == BOOL:
            return bool(raw[0])
        if typ == STR:
            return raw.decode(errors="replace").rstrip("\x00")
    except (IndexError, struct.error, ValueError):
        pass
    return raw.hex(":")
