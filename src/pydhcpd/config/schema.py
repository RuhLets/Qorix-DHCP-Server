"""YAML konfigürasyon yükleme ve doğrulama."""
from __future__ import annotations

import re
import socket
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network
from pathlib import Path
from typing import Any

import yaml

from ..protocol import options as opt


class ConfigError(ValueError):
    pass


# --------------------------------------------------------------------------- yardımcılar
_DUR_RE = re.compile(r"(\d+)([smhdw]?)")
_UNITS = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
INFINITE = 0xFFFFFFFF


def parse_duration(value: Any) -> int:
    """'8d', '1d12h', '30m', 3600, 'infinite' -> saniye."""
    if isinstance(value, bool):
        raise ConfigError(f"Geçersiz süre: {value!r}")
    if isinstance(value, (int, float)):
        return int(value)
    s = str(value).strip().lower().replace(" ", "")
    if s in ("infinite", "unlimited", "sinirsiz"):
        return INFINITE
    pos, total = 0, 0
    for m in _DUR_RE.finditer(s):
        if m.start() != pos:
            break
        total += int(m.group(1)) * _UNITS[m.group(2)]
        pos = m.end()
    if pos == 0 or pos != len(s):
        raise ConfigError(f"Geçersiz süre: {value!r} (örn: 8d, 12h, 30m, 3600)")
    return total


def normalize_mac(value: Any, allow_wildcard: bool = False) -> str:
    if not isinstance(value, str):
        raise ConfigError(f"MAC adresi metin olmalı (YAML'da tırnak içine alın): {value!r}")
    s = value.strip().lower().replace("-", ":")
    if allow_wildcard and "*" in s:
        return s
    h = re.sub(r"[^0-9a-f]", "", s)
    if len(h) != 12:
        raise ConfigError(f"Geçersiz MAC adresi: {value!r}")
    return ":".join(h[i:i + 2] for i in range(0, 12, 2))


def _ip(v: Any, where: str) -> IPv4Address:
    try:
        return IPv4Address(str(v).strip())
    except ValueError:
        raise ConfigError(f"{where}: geçersiz IP {v!r}") from None


def _list(d: dict, key: str) -> list:
    v = d.get(key)
    if v is None:
        return []
    if not isinstance(v, list):
        raise ConfigError(f"'{key}' liste olmalı")
    return v


def _dict(v: Any, where: str) -> dict:
    if v is None:
        return {}
    if not isinstance(v, dict):
        raise ConfigError(f"{where}: sözlük (key: value) olmalı")
    return v


# --------------------------------------------------------------------------- modeller
@dataclass
class IPRange:
    start: IPv4Address
    end: IPv4Address

    def __contains__(self, ip: IPv4Address) -> bool:
        return self.start <= ip <= self.end

    @property
    def size(self) -> int:
        return int(self.end) - int(self.start) + 1

    def __str__(self) -> str:
        return f"{self.start}-{self.end}"


def _range(v: Any, where: str) -> IPRange:
    if isinstance(v, str):
        raw = v.strip()
        if "-" in raw:
            s, e = raw.split("-", 1)
        else:
            s = e = raw
    elif isinstance(v, dict):
        s, e = v.get("start"), v.get("end", v.get("start"))
    else:
        raise ConfigError(f"{where}: aralık 'başlangıç-bitiş' veya tek IP olmalı: {v!r}")
    r = IPRange(_ip(s, where), _ip(e, where))
    if r.start > r.end:
        raise ConfigError(f"{where}: başlangıç bitişten büyük: {r}")
    return r


# Sunucunun kendisinin yönettiği option'lar (options içinde ayarlanamaz)
RESERVED_OPTION_CODES = {50, 51, 52, 53, 54, 55, 57, 58, 59, 61, 81, 82}

CONDITION_FIELDS = {"mac", "vendor_class", "user_class", "client_id", "hostname",
                    "relay_circuit_id", "relay_remote_id", "client_arch"}


@dataclass
class Condition:
    field: str
    operator: str          # equals | not_equals  (değerlerde * joker karakteri desteklenir)
    values: list[str]


@dataclass
class Policy:
    name: str
    enabled: bool = True
    order: int = 0
    match: str = "all"     # all (AND) | any (OR)
    conditions: list[Condition] = field(default_factory=list)
    ranges: list[IPRange] = field(default_factory=list)
    lease_time: int | None = None
    options: dict[int, bytes] = field(default_factory=dict)


@dataclass
class Reservation:
    mac: str
    ip: IPv4Address
    hostname: str | None = None
    description: str = ""
    options: dict[int, bytes] = field(default_factory=dict)


@dataclass
class ScopeConfig:
    name: str
    subnet: IPv4Network
    ranges: list[IPRange]
    exclusions: list[IPRange] = field(default_factory=list)
    lease_time: int = 8 * 86400
    options: dict[int, bytes] = field(default_factory=dict)
    reservations: list[Reservation] = field(default_factory=list)
    policies: list[Policy] = field(default_factory=list)
    active: bool = True
    allow_bootp: bool = False          # Windows: Scope > Assign IP addresses dynamically to clients of: DHCP / Both
    offer_delay_ms: int = 0
    description: str = ""
    next_server: IPv4Address | None = None
    boot_file: str | None = None


@dataclass
class SuperscopeConfig:
    name: str
    scopes: list[str]


@dataclass
class PingCheck:
    enabled: bool = False
    attempts: int = 1
    timeout_ms: int = 500


@dataclass
class UdpTransportSettings:
    """Geliştirme/test transport'u: tek UDP soketi, her işletim sisteminde çalışır."""
    listen: str = "127.0.0.1"
    port: int = 6767
    interface_name: str = "sim0"
    interface_address: IPv4Address = IPv4Address("192.168.1.1")  # simüle edilen bağlantı adresi
    reply_to_source: bool = True   # yanıtları paketin geldiği adrese gönder (simülatör için)


@dataclass
class ServerSettings:
    name: str
    interfaces: list[str]
    transport: str = "linux"           # linux (üretim) | udp (geliştirme/test)
    udp: UdpTransportSettings = field(default_factory=UdpTransportSettings)
    server_id: IPv4Address | None = None
    database: str = "/var/lib/pydhcpd/leases.db"
    backup_dir: str = "/var/lib/pydhcpd/backups"
    authoritative: bool = True
    offer_timeout: int = 60
    decline_time: int = 3600
    expiry_interval: int = 30
    expired_retention: int = 4 * 3600
    ping_check: PingCheck = field(default_factory=PingCheck)


@dataclass
class LoggingSettings:
    level: str = "INFO"
    format: str = "text"               # text | json (SIEM / ELK / Loki için)
    audit_enabled: bool = True
    audit_dir: str = "/var/log/pydhcpd"


@dataclass
class ApiSettings:
    enabled: bool = False
    listen: str = "127.0.0.1"
    port: int = 8067
    token: str = ""
    tls_cert: str = ""                 # Üretim HTTPS için PEM sertifika yolu (opsiyonel)
    tls_key: str = ""                  # Üretim HTTPS için PEM özel anahtar yolu (opsiyonel)


@dataclass
class MacFilterSettings:
    allow_enabled: bool = False
    allow: list[str] = field(default_factory=list)
    deny_enabled: bool = False
    deny: list[str] = field(default_factory=list)


@dataclass
class FailoverSettings:
    enabled: bool = False
    name: str = "failover1"
    mode: str = "load_balance"         # load_balance | hot_standby
    role: str = "primary"              # primary | secondary
    peer: str | None = None
    port: int = 647
    listen: str = "0.0.0.0"
    shared_secret: str = ""
    load_balance_percent: int = 50
    reserve_percent: int = 5           # hot standby: standby sunucuya ayrılan adres yüzdesi
    mclt: int = 3600
    auto_partner_down: int | None = None  # Windows: State Switchover Interval (None = manuel)
    heartbeat_interval: int = 5
    scopes: list[str] = field(default_factory=list)  # boş = tüm scope'lar


@dataclass
class DdnsSettings:
    """Windows Server DHCP > DNS sekmesi eşdeğeri (RFC 2136 + Option 81 + DHCID)."""
    enabled: bool = False
    server: str = "127.0.0.1"
    port: int = 53
    zone: str = ""                     # ileri bölge, örn: corp.local
    reverse_zone: str = ""             # boşsa IP'den otomatik in-addr.arpa hesaplanır
    mode: str = "always"               # always | on_request
    update_non_ddns_clients: bool = True
    discard_on_expire: bool = True
    name_protection: bool = True       # Windows: Enable Name Protection (RFC 4701 DHCID)
    ttl: int = 900
    tsig_key_name: str = ""
    tsig_secret: str = ""              # base64 TSIG gizli anahtarı
    tsig_algorithm: str = "hmac-sha256"


@dataclass
class IPv6Range:
    start: IPv6Address
    end: IPv6Address

    def __contains__(self, ip: IPv6Address) -> bool:
        return self.start <= ip <= self.end

    @property
    def size(self) -> int:
        return int(self.end) - int(self.start) + 1

    def __str__(self) -> str:
        return f"{self.start}-{self.end}"


@dataclass
class ReservationV6:
    duid: str                          # hex DUID, örn: "000100012a3b4c5d..."
    ip: IPv6Address
    hostname: str | None = None
    description: str = ""


@dataclass
class ScopeV6Config:
    name: str
    prefix: IPv6Network
    ranges: list[IPv6Range]
    exclusions: list[IPv6Range] = field(default_factory=list)
    preferred_lifetime: int = 4 * 86400
    valid_lifetime: int = 8 * 86400
    dns_servers: list[IPv6Address] = field(default_factory=list)
    domain_search: list[str] = field(default_factory=list)
    reservations: list[ReservationV6] = field(default_factory=list)
    active: bool = True
    description: str = ""


@dataclass
class Dhcpv6Settings:
    enabled: bool = False
    listen: str = "::1"                # üretimde "::", geliştirmede "::1"
    port: int = 547                    # üretimde 547, geliştirmede 5470
    preference: int = 0                # RFC 8415 sunucu önceliği (0-255)
    duid: str = ""                     # boşsa otomatik DUID-LLT üretilir
    reply_to_source: bool = True       # geliştirme/simülatör modu için


@dataclass
class SyslogSettings:
    """RFC 5424 / RFC 3164 Syslog iletimi (SIEM / Graylog / QRadar)."""
    enabled: bool = False
    server: str = "127.0.0.1"
    port: int = 514
    protocol: str = "udp"              # udp | tcp
    facility: str = "local0"           # daemon | local0..local7
    format: str = "rfc5424"            # rfc5424 | rfc3164
    app_name: str = "pydhcpd"


@dataclass
class ActiveDirectorySettings:
    """Active Directory (LDAP / LDAPS) kimlik doğrulama ve grup yetkilendirmesi."""
    enabled: bool = False
    server: str = ""                   # DC IP veya FQDN, örn: dc01.kurum.local
    port: int = 389                    # 389 (LDAP/StartTLS) veya 636 (LDAPS)
    use_ssl: bool = False              # True -> LDAPS
    start_tls: bool = False            # True -> LDAP + StartTLS
    domain: str = ""                   # örn: kurum.local (kullanıcı@kurum.local için)
    base_dn: str = ""                  # örn: DC=kurum,DC=local
    admin_group: str = ""              # örn: CN=DHCP Administrators,CN=Users,DC=kurum,DC=local
    bind_user: str = ""                # opsiyonel servis hesabı (grup sorgusu için)
    bind_password: str = ""
    session_ttl: int = 8 * 3600        # oturum geçerlilik süresi (8 saat)
    verify_tls: bool = True


@dataclass
class Config:
    server: ServerSettings
    logging: LoggingSettings
    api: ApiSettings
    filters: MacFilterSettings
    failover: FailoverSettings
    ddns: DdnsSettings
    dhcpv6: Dhcpv6Settings
    syslog: SyslogSettings
    active_directory: ActiveDirectorySettings
    server_options: dict[int, bytes]
    server_policies: list[Policy]
    scopes: list[ScopeConfig]
    scopes_v6: list[ScopeV6Config]
    superscopes: list[SuperscopeConfig]
    path: str | None = None


# --------------------------------------------------------------------------- parse
def _options(d: Any, where: str) -> dict[int, bytes]:
    out: dict[int, bytes] = {}
    for k, v in _dict(d, f"{where}.options").items():
        try:
            code = opt.resolve_code(k)
        except ValueError as e:
            raise ConfigError(f"{where}: {e}") from None
        if code in RESERVED_OPTION_CODES:
            raise ConfigError(f"{where}: option {code} ({opt.option_name(code)}) sunucu tarafından "
                              f"yönetilir; options içinde ayarlanamaz")
        if v is None:
            continue
        try:
            out[code] = opt.encode_option(code, v)
        except Exception as e:  # noqa: BLE001
            raise ConfigError(f"{where}: option {k!r} değeri geçersiz: {e}") from None
    return out


def _conditions(lst: list, where: str) -> list[Condition]:
    out = []
    for c in lst:
        c = _dict(c, where)
        fld = c.get("field")
        operator = c.get("operator", "equals")
        values = c.get("values", c.get("value"))
        values = [str(x) for x in (values if isinstance(values, list) else [values]) if x is not None]
        if fld not in CONDITION_FIELDS:
            raise ConfigError(f"{where}: geçersiz koşul alanı {fld!r}, geçerli: {sorted(CONDITION_FIELDS)}")
        if operator not in ("equals", "not_equals"):
            raise ConfigError(f"{where}: operator equals/not_equals olmalı")
        if not values:
            raise ConfigError(f"{where}: koşul için en az bir değer gerekli")
        if fld == "mac":
            values = [normalize_mac(v, allow_wildcard=True) for v in values]
        out.append(Condition(fld, operator, values))
    return out


def _policy(d: dict, idx: int, where: str, subnet: IPv4Network | None) -> Policy:
    d = _dict(d, where)
    name = d.get("name")
    if not name:
        raise ConfigError(f"{where}: policy 'name' gerekli")
    where = f"{where} '{name}'"
    ranges = [_range(r, where) for r in _list(d, "ranges")]
    if subnet is None and ranges:
        raise ConfigError(f"{where}: sunucu düzeyi policy'de IP aralığı tanımlanamaz")
    for r in ranges:
        if r.start not in subnet or r.end not in subnet:  # type: ignore[operator]
            raise ConfigError(f"{where}: aralık {r} scope ağı {subnet} dışında")
    match = d.get("match", "all")
    if match not in ("all", "any"):
        raise ConfigError(f"{where}: match all/any olmalı")
    conditions = _conditions(_list(d, "conditions"), where)
    if not conditions:
        raise ConfigError(f"{where}: en az bir koşul gerekli")
    return Policy(
        name=str(name), enabled=bool(d.get("enabled", True)), order=int(d.get("order", idx)),
        match=match, conditions=conditions, ranges=ranges,
        lease_time=parse_duration(d["lease_time"]) if d.get("lease_time") is not None else None,
        options=_options(d.get("options"), where),
    )


def _scope(d: dict) -> ScopeConfig:
    d = _dict(d, "scope")
    name = d.get("name")
    if not name:
        raise ConfigError("scope: 'name' gerekli")
    where = f"scope '{name}'"
    try:
        subnet = IPv4Network(str(d.get("subnet")), strict=True)
    except ValueError as e:
        raise ConfigError(f"{where}: geçersiz subnet: {e}") from None

    def in_subnet(r: IPRange, what: str) -> None:
        if r.start not in subnet or r.end not in subnet:
            raise ConfigError(f"{where}: {what} {r} ağ {subnet} dışında")

    ranges = [_range(r, where) for r in _list(d, "ranges")]
    if not ranges:
        raise ConfigError(f"{where}: en az bir 'ranges' girdisi gerekli")
    for r in ranges:
        in_subnet(r, "aralık")
    exclusions = [_range(r, where) for r in _list(d, "exclusions")]
    for r in exclusions:
        in_subnet(r, "exclusion")

    reservations: list[Reservation] = []
    seen_mac, seen_ip = set(), set()
    for rd in _list(d, "reservations"):
        rd = _dict(rd, where)
        mac = normalize_mac(rd.get("mac"))
        ip = _ip(rd.get("ip"), f"{where} reservation")
        if ip not in subnet:
            raise ConfigError(f"{where}: rezervasyon {ip} ağ {subnet} dışında")
        if mac in seen_mac or ip in seen_ip:
            raise ConfigError(f"{where}: yinelenen rezervasyon {mac} / {ip}")
        seen_mac.add(mac)
        seen_ip.add(ip)
        reservations.append(Reservation(
            mac=mac, ip=ip, hostname=rd.get("hostname"), description=str(rd.get("description", "")),
            options=_options(rd.get("options"), f"{where} reservation {mac}"),
        ))

    policies = [_policy(p, i, f"{where} policy", subnet) for i, p in enumerate(_list(d, "policies"))]
    return ScopeConfig(
        name=str(name), subnet=subnet, ranges=ranges, exclusions=exclusions,
        lease_time=parse_duration(d.get("lease_time", "8d")),
        options=_options(d.get("options"), where),
        reservations=reservations, policies=policies,
        active=bool(d.get("active", True)),
        allow_bootp=bool(d.get("allow_bootp", False)),
        offer_delay_ms=int(d.get("offer_delay_ms", 0)),
        description=str(d.get("description", "")),
        next_server=_ip(d["next_server"], where) if d.get("next_server") else None,
        boot_file=d.get("boot_file"),
    )


def _ip6(v: Any, where: str) -> IPv6Address:
    try:
        return IPv6Address(str(v).strip())
    except ValueError:
        raise ConfigError(f"{where}: geçersiz IPv6 {v!r}") from None


def _range6(v: Any, where: str) -> IPv6Range:
    if isinstance(v, str) and "-" in v:
        s, e = v.split("-", 1)
    elif isinstance(v, dict):
        s, e = v.get("start"), v.get("end", v.get("start"))
    else:
        raise ConfigError(f"{where}: IPv6 aralığı 'başlangıç-bitiş' veya {{start, end}} olmalı")
    r = IPv6Range(_ip6(s, where), _ip6(e, where))
    if r.start > r.end:
        raise ConfigError(f"{where}: başlangıç bitişten büyük: {r}")
    return r


def _scope_v6(d: dict) -> ScopeV6Config:
    d = _dict(d, "scope_v6")
    name = d.get("name")
    if not name:
        raise ConfigError("scope_v6: 'name' gerekli")
    where = f"scope_v6 '{name}'"
    try:
        prefix = IPv6Network(str(d.get("prefix")), strict=True)
    except ValueError as e:
        raise ConfigError(f"{where}: geçersiz IPv6 prefix: {e}") from None
    ranges = [_range6(r, where) for r in _list(d, "ranges")]
    if not ranges:
        raise ConfigError(f"{where}: en az bir 'ranges' girdisi gerekli")
    for r in ranges:
        if r.start not in prefix or r.end not in prefix:
            raise ConfigError(f"{where}: aralık {r} prefix {prefix} dışında")
    exclusions = [_range6(r, where) for r in _list(d, "exclusions")]
    res_list: list[ReservationV6] = []
    for rd in _list(d, "reservations"):
        rd = _dict(rd, f"{where} reservation")
        duid = re.sub(r"[^0-9a-fA-F]", "", str(rd.get("duid", ""))).lower()
        if len(duid) < 4 or len(duid) % 2 != 0:
            raise ConfigError(f"{where}: geçersiz DUID {rd.get('duid')!r}")
        ip = _ip6(rd.get("ip"), f"{where} reservation")
        if ip not in prefix:
            raise ConfigError(f"{where}: rezervasyon {ip} prefix {prefix} dışında")
        res_list.append(ReservationV6(duid=duid, ip=ip, hostname=rd.get("hostname"),
                                      description=str(rd.get("description", ""))))
    pref = parse_duration(d.get("preferred_lifetime", "4d"))
    valid = parse_duration(d.get("valid_lifetime", "8d"))
    if pref > valid:
        raise ConfigError(f"{where}: preferred_lifetime valid_lifetime'dan büyük olamaz")
    return ScopeV6Config(
        name=str(name), prefix=prefix, ranges=ranges, exclusions=exclusions,
        preferred_lifetime=pref, valid_lifetime=valid,
        dns_servers=[_ip6(x, f"{where}.dns_servers") for x in _list(d, "dns_servers")],
        domain_search=[str(x) for x in _list(d, "domain_search")],
        reservations=res_list, active=bool(d.get("active", True)),
        description=str(d.get("description", "")),
    )


def parse_config(raw: dict, path: str | None = None) -> Config:
    raw = _dict(raw, "config")

    # Özel option tanımları (diğer her şeyden önce)
    for od in _list(raw, "option_definitions"):
        od = _dict(od, "option_definitions")
        try:
            opt.register_option(int(od["code"]), str(od["name"]), str(od.get("type", "bytes")))
        except (KeyError, ValueError) as e:
            raise ConfigError(f"option_definitions: {e}") from None

    s = _dict(raw.get("server"), "server")
    interfaces = [str(x) for x in _list(s, "interfaces")]
    transport = str(s.get("transport", "linux"))
    if transport not in ("linux", "udp"):
        raise ConfigError("server.transport linux veya udp olmalı")
    if transport == "linux" and not interfaces:
        raise ConfigError("server.interfaces boş olamaz (örn: [eth0])")
    u = _dict(s.get("udp"), "server.udp")
    udp = UdpTransportSettings(
        listen=str(u.get("listen", "127.0.0.1")),
        port=int(u.get("port", 6767)),
        interface_name=str(u.get("interface_name", "sim0")),
        interface_address=_ip(u.get("interface_address", "192.168.1.1"), "server.udp.interface_address"),
        reply_to_source=bool(u.get("reply_to_source", True)),
    )
    pc = _dict(s.get("ping_check"), "server.ping_check")
    server = ServerSettings(
        name=str(s.get("name") or socket.gethostname()),
        interfaces=interfaces,
        transport=transport,
        udp=udp,
        server_id=_ip(s["server_id"], "server.server_id") if s.get("server_id") else None,
        database=str(s.get("database", "/var/lib/pydhcpd/leases.db")),
        backup_dir=str(s.get("backup_dir", "/var/lib/pydhcpd/backups")),
        authoritative=bool(s.get("authoritative", True)),
        offer_timeout=parse_duration(s.get("offer_timeout", 60)),
        decline_time=parse_duration(s.get("decline_time", "1h")),
        expiry_interval=parse_duration(s.get("expiry_interval", 30)),
        expired_retention=parse_duration(s.get("expired_retention", "4h")),
        ping_check=PingCheck(
            enabled=bool(pc.get("enabled", False)),
            attempts=max(1, min(5, int(pc.get("attempts", 1)))),
            timeout_ms=int(pc.get("timeout_ms", 500)),
        ),
    )

    lg = _dict(raw.get("logging"), "logging")
    logging_ = LoggingSettings(
        level=str(lg.get("level", "INFO")).upper(),
        format=str(lg.get("format", "text")).lower(),
        audit_enabled=bool(lg.get("audit_enabled", True)),
        audit_dir=str(lg.get("audit_dir", "/var/log/pydhcpd")),
    )

    a = _dict(raw.get("api"), "api")
    api = ApiSettings(
        enabled=bool(a.get("enabled", False)), listen=str(a.get("listen", "127.0.0.1")),
        port=int(a.get("port", 8067)), token=str(a.get("token", "")),
        tls_cert=str(a.get("tls_cert", "")).strip(),
        tls_key=str(a.get("tls_key", "")).strip(),
    )
    if api.enabled and len(api.token) < 16:
        raise ConfigError("api.token en az 16 karakter olmalı")

    f = _dict(raw.get("filters"), "filters")
    allow = _dict(f.get("allow"), "filters.allow")
    deny = _dict(f.get("deny"), "filters.deny")
    filters = MacFilterSettings(
        allow_enabled=bool(allow.get("enabled", False)),
        allow=[normalize_mac(m, allow_wildcard=True) for m in _list(allow, "macs")],
        deny_enabled=bool(deny.get("enabled", False)),
        deny=[normalize_mac(m, allow_wildcard=True) for m in _list(deny, "macs")],
    )

    scopes = [_scope(sd) for sd in _list(raw, "scopes")]
    names = [sc.name for sc in scopes]
    if len(names) != len(set(names)):
        raise ConfigError("Scope isimleri benzersiz olmalı")
    for i, a_ in enumerate(scopes):
        for b_ in scopes[i + 1:]:
            if a_.subnet.overlaps(b_.subnet):
                raise ConfigError(f"Scope ağları çakışıyor: {a_.name} ({a_.subnet}) / {b_.name} ({b_.subnet})")

    superscopes: list[SuperscopeConfig] = []
    used: set[str] = set()
    for sd in _list(raw, "superscopes"):
        sd = _dict(sd, "superscope")
        members = [str(x) for x in _list(sd, "scopes")]
        for m in members:
            if m not in names:
                raise ConfigError(f"superscope '{sd.get('name')}': bilinmeyen scope {m!r}")
            if m in used:
                raise ConfigError(f"scope {m!r} birden fazla superscope'ta")
            used.add(m)
        superscopes.append(SuperscopeConfig(name=str(sd.get("name")), scopes=members))

    fo = _dict(raw.get("failover"), "failover")
    failover = FailoverSettings(
        enabled=bool(fo.get("enabled", False)),
        name=str(fo.get("name", "failover1")),
        mode=str(fo.get("mode", "load_balance")),
        role=str(fo.get("role", "primary")),
        peer=str(fo["peer"]) if fo.get("peer") else None,
        port=int(fo.get("port", 647)),
        listen=str(fo.get("listen", "0.0.0.0")),
        shared_secret=str(fo.get("shared_secret", "")),
        load_balance_percent=int(fo.get("load_balance_percent", 50)),
        reserve_percent=int(fo.get("reserve_percent", 5)),
        mclt=parse_duration(fo.get("mclt", "1h")),
        auto_partner_down=parse_duration(fo["auto_partner_down"]) if fo.get("auto_partner_down") else None,
        heartbeat_interval=max(1, parse_duration(fo.get("heartbeat_interval", 5))),
        scopes=[str(x) for x in _list(fo, "scopes")],
    )
    if failover.enabled:
        if failover.mode not in ("load_balance", "hot_standby"):
            raise ConfigError("failover.mode load_balance veya hot_standby olmalı")
        if failover.role not in ("primary", "secondary"):
            raise ConfigError("failover.role primary veya secondary olmalı")
        if not failover.peer:
            raise ConfigError("failover.peer gerekli")
        if len(failover.shared_secret) < 8:
            raise ConfigError("failover.shared_secret en az 8 karakter olmalı")
        if not 0 <= failover.load_balance_percent <= 100 or not 0 <= failover.reserve_percent <= 100:
            raise ConfigError("failover yüzde değerleri 0-100 arası olmalı")
        for m in failover.scopes:
            if m not in names:
                raise ConfigError(f"failover.scopes: bilinmeyen scope {m!r}")

    dd = _dict(raw.get("ddns"), "ddns")
    ddns = DdnsSettings(
        enabled=bool(dd.get("enabled", False)),
        server=str(dd.get("server", "127.0.0.1")),
        port=int(dd.get("port", 53)),
        zone=str(dd.get("zone", "")).strip("."),
        reverse_zone=str(dd.get("reverse_zone", "")).strip("."),
        mode=str(dd.get("mode", "always")),
        update_non_ddns_clients=bool(dd.get("update_non_ddns_clients", True)),
        discard_on_expire=bool(dd.get("discard_on_expire", True)),
        name_protection=bool(dd.get("name_protection", True)),
        ttl=int(dd.get("ttl", 900)),
        tsig_key_name=str(dd.get("tsig_key_name", "")),
        tsig_secret=str(dd.get("tsig_secret", "")),
        tsig_algorithm=str(dd.get("tsig_algorithm", "hmac-sha256")),
    )
    if ddns.enabled:
        if ddns.mode not in ("always", "on_request"):
            raise ConfigError("ddns.mode always veya on_request olmalı")
        if not ddns.zone:
            raise ConfigError("ddns.zone boş olamaz (örn: corp.local)")

    v6 = _dict(raw.get("dhcpv6"), "dhcpv6")
    dhcpv6 = Dhcpv6Settings(
        enabled=bool(v6.get("enabled", False)),
        listen=str(v6.get("listen", "::1")),
        port=int(v6.get("port", 547)),
        preference=max(0, min(255, int(v6.get("preference", 0)))),
        duid=re.sub(r"[^0-9a-fA-F]", "", str(v6.get("duid", ""))).lower(),
        reply_to_source=bool(v6.get("reply_to_source", True)),
    )
    scopes_v6 = [_scope_v6(sd) for sd in _list(raw, "scopes_v6")]
    names_v6 = [s.name for s in scopes_v6]
    if len(names_v6) != len(set(names_v6)):
        raise ConfigError("DHCPv6 scope isimleri benzersiz olmalı")
    for i, a_ in enumerate(scopes_v6):
        for b_ in scopes_v6[i + 1:]:
            if a_.prefix.overlaps(b_.prefix):
                raise ConfigError(f"DHCPv6 prefix çakışıyor: {a_.name} / {b_.name}")

    sl = _dict(raw.get("syslog"), "syslog")
    syslog = SyslogSettings(
        enabled=bool(sl.get("enabled", False)),
        server=str(sl.get("server", "127.0.0.1")).strip() or "127.0.0.1",
        port=int(sl.get("port", 514)),
        protocol=str(sl.get("protocol", "udp")).lower(),
        facility=str(sl.get("facility", "local0")).lower(),
        format=str(sl.get("format", "rfc5424")).lower(),
        app_name=str(sl.get("app_name", "pydhcpd")).strip() or "pydhcpd",
    )
    if syslog.protocol not in ("udp", "tcp"):
        raise ConfigError("syslog.protocol udp veya tcp olmalı")
    if syslog.format not in ("rfc5424", "rfc3164"):
        raise ConfigError("syslog.format rfc5424 veya rfc3164 olmalı")

    ad_raw = _dict(raw.get("active_directory"), "active_directory")
    ad = ActiveDirectorySettings(
        enabled=bool(ad_raw.get("enabled", False)),
        server=str(ad_raw.get("server", "")).strip(),
        port=int(ad_raw.get("port", 636 if ad_raw.get("use_ssl") else 389)),
        use_ssl=bool(ad_raw.get("use_ssl", False)),
        start_tls=bool(ad_raw.get("start_tls", False)),
        domain=str(ad_raw.get("domain", "")).strip(),
        base_dn=str(ad_raw.get("base_dn", "")).strip(),
        admin_group=str(ad_raw.get("admin_group", "")).strip(),
        bind_user=str(ad_raw.get("bind_user", "")).strip(),
        bind_password=str(ad_raw.get("bind_password", "")),
        session_ttl=max(300, parse_duration(ad_raw.get("session_ttl", "8h"))),
        verify_tls=bool(ad_raw.get("verify_tls", True)),
    )
    if ad.enabled and not ad.server:
        raise ConfigError("active_directory.server (DC adresi) gerekli")

    return Config(
        server=server, logging=logging_, api=api, filters=filters, failover=failover, ddns=ddns,
        dhcpv6=dhcpv6, syslog=syslog, active_directory=ad,
        server_options=_options(raw.get("server_options"), "server_options"),
        server_policies=[_policy(p, i, "server policy", None) for i, p in enumerate(_list(raw, "server_policies"))],
        scopes=scopes, scopes_v6=scopes_v6, superscopes=superscopes, path=path,
    )


def load_config(path: str) -> Config:
    p = Path(path)
    if not p.exists():
        raise ConfigError(f"Konfigürasyon dosyası bulunamadı: {path}")
    try:
        raw = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as e:
        raise ConfigError(f"YAML hatası: {e}") from None
    return parse_config(raw, str(p))
