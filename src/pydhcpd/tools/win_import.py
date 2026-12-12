"""Windows Server DHCP 'Export-DhcpServer' XML içe aktarıcı.

PowerShell komutu:
    Export-DhcpServer -ComputerName dhcp1 -File C:\\dhcp.xml -Force

Bu modül XML dosyasını ayrıştırıp PyDHCPd yapılandırma formatına (scopes, exclusions,
reservations, server_options, server_policies, scope policies, vendor/user classes,
filters) dönüştürür. Çift SCCM/PXE (BIOS + UEFI) politikaları ve sınıf bazlı
seçenekler otomatik olarak PyDHCPd politikalarına çevrilir.
"""
from __future__ import annotations

import ipaddress
import re
import xml.etree.ElementTree as ET
from typing import Any

from ..config.schema import RESERVED_OPTION_CODES, normalize_mac
from ..protocol import options as opt


def _strip_ns(tag: str) -> str:
    return tag.split("}", 1)[-1] if "}" in tag else tag


def _child(el: ET.Element, name: str) -> ET.Element | None:
    for c in el:
        if _strip_ns(c.tag) == name:
            return c
    return None


def _children(el: ET.Element, name: str) -> list[ET.Element]:
    return [c for c in el if _strip_ns(c.tag) == name]


def _text(el: ET.Element, name: str, default: str = "") -> str:
    c = _child(el, name)
    return (c.text or "").strip() if c is not None else default


def parse_win_timespan(s: str) -> int:
    """Windows TimeSpan ('8.00:00:00' veya '08:00:00') -> saniye."""
    s = s.strip()
    if not s:
        return 8 * 86400
    m = re.match(r"^(?:(\d+)\.)?(\d+):(\d+):(\d+)$", s)
    if not m:
        return 8 * 86400
    days = int(m.group(1) or 0)
    hrs, mins, secs = int(m.group(2)), int(m.group(3)), int(m.group(4))
    return max(60, days * 86400 + hrs * 3600 + mins * 60 + secs)


def _decode_class_data(raw: str) -> str:
    """Windows <Class><Data> alanını (0x505845... hex veya ASCII) okunabilir metne çevirir."""
    s = raw.strip()
    if not s:
        return ""
    hex_str = s[2:] if s.lower().startswith("0x") else s
    if len(hex_str) >= 2 and len(hex_str) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", hex_str):
        try:
            b = bytes.fromhex(hex_str).rstrip(b"\x00")
            if b and all(32 <= x <= 126 for x in b):
                return b.decode("ascii")
        except ValueError:
            pass
    return s


def _parse_classes(ipv4: ET.Element) -> dict[str, tuple[str, str]]:
    """<Classes><Class> -> {class_name_lower: (type_lower, decoded_data)}."""
    classes: dict[str, tuple[str, str]] = {}
    cls_el = _child(ipv4, "Classes")
    if cls_el is None:
        return classes
    for c in _children(cls_el, "Class"):
        name = _text(c, "Name")
        data = _decode_class_data(_text(c, "Data"))
        ctype = _text(c, "Type", "Vendor").lower()
        if name and data:
            classes[name.lower()] = (ctype, data)
    return classes


def _resolve_class_pattern(raw_val: str, field: str, classes: dict[str, tuple[str, str]]) -> str:
    """Windows VendorClass/UserClass adını gerçek ASCII ön ek + joker (*) desenine çevirir."""
    v = raw_val.strip()
    if not v:
        return ""
    has_star = "*" in v
    base = v.rstrip("*")
    if field in ("vendor_class", "user_class") and base.lower() in classes:
        resolved = classes[base.lower()][1]
        return resolved if "*" in resolved else f"{resolved}*"
    if field == "vendor_class" and not has_star:
        # Windows DHCP VendorClass eşleşmesi ön ek bazlıdır (örn: PXEClient:Arch:00007 -> PXEClient:Arch:00007*)
        return f"{v}*"
    if field == "mac":
        try:
            return normalize_mac(v, allow_wildcard=True)
        except ValueError:
            return v.lower().replace("-", ":")
    return v


def _decode_option_value(ov: ET.Element) -> tuple[str, Any] | None:
    oid_str = _text(ov, "OptionId")
    if not oid_str.isdigit():
        return None
    code = int(oid_str)
    if code in RESERVED_OPTION_CODES or not (1 <= code <= 254):
        return None
    vals = [(v.text or "").strip() for v in _children(ov, "Value") if (v.text or "").strip()]
    if not vals:
        return None
    name = opt.option_name(code) if code in opt.OPTION_DEFS else str(code)
    typ = opt.option_type(code)
    if typ in (opt.IPS, opt.DOMAINS, opt.ROUTES):
        return name, vals
    if typ in (opt.U8, opt.U16, opt.U32, opt.I32):
        try:
            return name, int(vals[0], 0)
        except ValueError:
            return None
    if typ == opt.BOOL:
        return name, vals[0].lower() in ("1", "true", "yes")
    return name, vals[0]


def _parse_option_values(container: ET.Element | None,
                         classes: dict[str, tuple[str, str]] | None = None,
                         class_policies_out: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """<OptionValues> ayrıştırır; VendorClass/UserClass bağlı seçenekleri politikaya dönüştürür."""
    out: dict[str, Any] = {}
    if container is None:
        return out
    grouped_cls: dict[tuple[str, str], dict[str, Any]] = {}
    for ov in _children(container, "OptionValue"):
        vc = _text(ov, "VendorClass")
        uc = _text(ov, "UserClass")
        decoded = _decode_option_value(ov)
        if decoded is None:
            continue
        k, v = decoded
        if vc:
            grouped_cls.setdefault(("vendor_class", vc), {})[k] = v
        elif uc:
            grouped_cls.setdefault(("user_class", uc), {})[k] = v
        else:
            out[k] = v

    if class_policies_out is not None and grouped_cls:
        cls_map = classes or {}
        for idx, ((field, cname), opts) in enumerate(grouped_cls.items(), start=1):
            pat = _resolve_class_pattern(cname, field, cls_map)
            if not pat or not opts:
                continue
            class_policies_out.append({
                "name": f"Sinif-{cname}",
                "enabled": True,
                "order": 100 + idx,
                "match": "any",
                "conditions": [{"field": field, "operator": "equals", "values": [pat]}],
                "options": opts,
            })
    return out


_WIN_FIELD_MAP = {
    "vendorclass": "vendor_class",
    "userclass": "user_class",
    "macaddress": "mac",
    "clientid": "client_id",
    "fqdn": "hostname",
    "circuitid": "relay_circuit_id",
    "remoteid": "relay_remote_id",
    "relayagentcircuitid": "relay_circuit_id",
    "relayagentremoteid": "relay_remote_id",
}


def _extract_conditions_from_block(el: ET.Element, field: str,
                                   classes: dict[str, tuple[str, str]]) -> list[dict[str, Any]]:
    """<VendorClass><EQ>...</EQ><NE>...</NE></VendorClass> veya <Value> yapısını koşullara çevirir."""
    eq_vals: list[str] = []
    ne_vals: list[str] = []
    pending_op: str | None = None
    for child in el:
        tag = _strip_ns(child.tag).lower()
        txt = (child.text or "").strip()
        if not txt:
            continue
        if tag == "value" and txt.upper() in ("EQ", "NE"):
            pending_op = txt.upper()
            continue
        pat = _resolve_class_pattern(txt, field, classes)
        if not pat:
            continue
        if tag in ("eq", "equals") or (tag == "value" and pending_op != "NE"):
            eq_vals.append(pat)
        elif tag in ("ne", "not_equals", "notequals") or (tag == "value" and pending_op == "NE"):
            ne_vals.append(pat)
    if not eq_vals and not ne_vals and (el.text or "").strip():
        # Bazı dışa aktarımlarda <VendorClass>EQ,PXEClient...</VendorClass> veya düz metin olabilir
        raw = (el.text or "").strip()
        parts = [p.strip() for p in raw.split(",") if p.strip()]
        if len(parts) >= 2 and parts[0].upper() in ("EQ", "NE"):
            op = parts[0].upper()
            for item in parts[1:]:
                pat = _resolve_class_pattern(item, field, classes)
                if pat:
                    (eq_vals if op == "EQ" else ne_vals).append(pat)
        else:
            pat = _resolve_class_pattern(raw, field, classes)
            if pat:
                eq_vals.append(pat)
    conds: list[dict[str, Any]] = []
    if eq_vals:
        conds.append({"field": field, "operator": "equals", "values": eq_vals})
    if ne_vals:
        conds.append({"field": field, "operator": "not_equals", "values": ne_vals})
    return conds


def _parse_policies(container: ET.Element | None,
                    classes: dict[str, tuple[str, str]]) -> list[dict[str, Any]]:
    """<Policies><Policy> öğelerini PyDHCPd politika listesine çevirir (SCCM/PXE BIOS+UEFI dahil)."""
    out: list[dict[str, Any]] = []
    if container is None:
        return out
    for idx, pol in enumerate(_children(container, "Policy"), start=1):
        name = _text(pol, "Name") or f"Policy-{idx}"
        enabled = _text(pol, "Enabled", "true").lower() in ("true", "1", "yes")
        order_raw = _text(pol, "ProcessingOrder")
        order = int(order_raw) if order_raw.isdigit() else idx
        cond_logic = _text(pol, "Condition", "OR").upper()
        match = "all" if cond_logic == "AND" else "any"

        conditions: list[dict[str, Any]] = []
        # 1) Doğrudan çocuk etiketler (<VendorClass>, <MacAddress>, <UserClass>, <Fqdn>, <ClientId>, <RelayAgent>...)
        for child in pol:
            tag = _strip_ns(child.tag).lower()
            if tag in _WIN_FIELD_MAP:
                conditions.extend(_extract_conditions_from_block(child, _WIN_FIELD_MAP[tag], classes))
            elif tag == "relayagent":
                for rc in child:
                    rtag = _strip_ns(rc.tag).lower()
                    if rtag in _WIN_FIELD_MAP:
                        conditions.extend(_extract_conditions_from_block(rc, _WIN_FIELD_MAP[rtag], classes))
            elif tag == "conditions":
                # Alternatif <Conditions><Condition>...</Condition></Conditions> yapısı
                for c_el in _children(child, "Condition"):
                    f_raw = (_text(c_el, "Field") or _text(c_el, "Type") or "").lower().replace("_", "")
                    field = _WIN_FIELD_MAP.get(f_raw)
                    if field:
                        op_raw = (_text(c_el, "Operator", "EQ")).upper()
                        op = "not_equals" if op_raw in ("NE", "NOT_EQUALS", "NOTEQUALS") else "equals"
                        vals = [_resolve_class_pattern((v.text or "").strip(), field, classes)
                                for v in _children(c_el, "Value") if (v.text or "").strip()]
                        vals = [v for v in vals if v]
                        if vals:
                            conditions.append({"field": field, "operator": op, "values": vals})
                    else:
                        for sub in c_el:
                            stag = _strip_ns(sub.tag).lower()
                            if stag in _WIN_FIELD_MAP:
                                conditions.extend(_extract_conditions_from_block(sub, _WIN_FIELD_MAP[stag], classes))

        if not conditions:
            continue

        opts = _parse_option_values(_child(pol, "OptionValues"), classes=classes)
        ranges: list[str] = []
        ranges_el = _child(pol, "Ranges")
        if ranges_el is not None:
            for rr in _children(ranges_el, "IPRange"):
                rs, re_ = _text(rr, "StartRange"), _text(rr, "EndRange")
                if rs and re_:
                    ranges.append(f"{rs}-{re_}")

        p_dict: dict[str, Any] = {
            "name": name,
            "enabled": enabled,
            "order": order,
            "match": match,
            "conditions": conditions,
            "options": opts,
        }
        if ranges:
            p_dict["ranges"] = ranges
        ld = _text(pol, "LeaseDuration")
        if ld:
            p_dict["lease_time"] = parse_win_timespan(ld)
        out.append(p_dict)
    return out


def parse_windows_dhcp_xml(xml_text: str) -> dict[str, Any]:
    """Windows Export-DhcpServer XML metnini ayrıştırır."""
    low = xml_text[:4096].lower()
    if "<!doctype" in low or "<!entity" in low:
        raise ValueError("Güvenlik nedeniyle DOCTYPE/ENTITY içeren XML reddedildi")
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as e:
        raise ValueError(f"Geçersiz XML dosyası: {e}") from None

    ipv4 = _child(root, "IPv4")
    if ipv4 is None:
        raise ValueError("XML içinde <IPv4> bölümü bulunamadı (Export-DhcpServer çıktısı değil)")

    classes = _parse_classes(ipv4)
    server_policies = _parse_policies(_child(ipv4, "Policies"), classes)
    server_options = _parse_option_values(_child(ipv4, "OptionValues"), classes=classes,
                                          class_policies_out=server_policies)

    scopes: list[dict[str, Any]] = []
    scopes_el = _child(ipv4, "Scopes")
    if scopes_el is not None:
        for sc in _children(scopes_el, "Scope"):
            scope_id = _text(sc, "ScopeId")
            mask = _text(sc, "SubnetMask")
            start_r = _text(sc, "StartRange")
            end_r = _text(sc, "EndRange")
            if not (scope_id and mask and start_r and end_r):
                continue
            net = ipaddress.IPv4Network(f"{scope_id}/{mask}", strict=False)
            name = _text(sc, "Name") or f"SCOPE-{scope_id}"
            exclusions: list[str] = []
            excl_el = _child(sc, "ExclusionRanges")
            if excl_el is not None:
                for er in _children(excl_el, "IPRange"):
                    es, ee = _text(er, "StartRange"), _text(er, "EndRange")
                    if es and ee:
                        exclusions.append(f"{es}-{ee}")

            reservations: list[dict[str, Any]] = []
            res_el = _child(sc, "Reservations")
            if res_el is not None:
                for rv in _children(res_el, "Reservation"):
                    ip = _text(rv, "IPAddress")
                    cid = _text(rv, "ClientId")
                    if not (ip and cid):
                        continue
                    try:
                        mac = normalize_mac(cid)
                    except ValueError:
                        continue
                    r_dict: dict[str, Any] = {
                        "mac": mac,
                        "ip": ip,
                        "hostname": _text(rv, "Name") or None,
                        "description": _text(rv, "Description"),
                    }
                    r_opts = _parse_option_values(_child(rv, "OptionValues"), classes=classes)
                    if r_opts:
                        r_dict["options"] = r_opts
                    reservations.append(r_dict)

            sc_policies = _parse_policies(_child(sc, "Policies"), classes)
            sc_options = _parse_option_values(_child(sc, "OptionValues"), classes=classes,
                                              class_policies_out=sc_policies)

            sc_dict: dict[str, Any] = {
                "name": name,
                "description": _text(sc, "Description"),
                "subnet": str(net),
                "ranges": [f"{start_r}-{end_r}"],
                "exclusions": exclusions,
                "lease_time": parse_win_timespan(_text(sc, "LeaseDuration")),
                "active": _text(sc, "State", "Active").lower() == "active",
                "allow_bootp": _text(sc, "Type", "Dhcp").lower() in ("bootp", "both"),
                "options": sc_options,
                "reservations": reservations,
            }
            if sc_policies:
                sc_dict["policies"] = sc_policies
            scopes.append(sc_dict)

    # MAC Filtreleri (Filters > Allow / Deny)
    filters_allow, filters_deny = [], []
    filters_el = _child(ipv4, "Filters")
    if filters_el is not None:
        for fl in _children(filters_el, "Filter"):
            lst = _text(fl, "List").lower()
            mac_raw = _text(fl, "MacAddress")
            if not mac_raw:
                continue
            try:
                mac = normalize_mac(mac_raw, allow_wildcard=True)
            except ValueError:
                continue
            if lst == "allow":
                filters_allow.append(mac)
            elif lst == "deny":
                filters_deny.append(mac)

    scope_policies_count = sum(len(s.get("policies", [])) for s in scopes)
    return {
        "server_options": server_options,
        "server_policies": server_policies,
        "scopes": scopes,
        "filters": {"allow": filters_allow, "deny": filters_deny},
        "summary": {
            "scopes": len(scopes),
            "reservations": sum(len(s["reservations"]) for s in scopes),
            "exclusions": sum(len(s["exclusions"]) for s in scopes),
            "server_options": len(server_options),
            "server_policies": len(server_policies),
            "scope_policies": scope_policies_count,
            "classes": len(classes),
            "filters_allow": len(filters_allow),
            "filters_deny": len(filters_deny),
        },
    }


# ============================================================================
# Windows Server DHCP 'Import-DhcpServer' Uyumlu XML Dışa Aktarıcı
# ============================================================================

_PY_TO_WIN_FIELD = {
    "vendor_class": ("VendorClass", False),
    "user_class": ("UserClass", False),
    "mac": ("MacAddress", False),
    "client_id": ("ClientId", False),
    "hostname": ("Fqdn", False),
    "relay_circuit_id": ("CircuitId", True),
    "relay_remote_id": ("RemoteId", True),
}


def format_win_timespan(seconds: int) -> str:
    """Saniye -> Windows TimeSpan ('8.00:00:00' veya '02:00:00')."""
    s = max(60, int(seconds))
    days, rem = divmod(s, 86400)
    hrs, rem = divmod(rem, 3600)
    mins, secs = divmod(rem, 60)
    return f"{days}.{hrs:02d}:{mins:02d}:{secs:02d}" if days else f"{hrs:02d}:{mins:02d}:{secs:02d}"


def _sub(parent: ET.Element, tag: str, text: str | None = None) -> ET.Element:
    el = ET.SubElement(parent, tag)
    if text is not None:
        el.text = str(text)
    return el


def _append_option_values(parent: ET.Element, options_map: dict[int, bytes]) -> None:
    items = [(c, v) for c, v in sorted(options_map.items()) if c not in RESERVED_OPTION_CODES and 1 <= c <= 254]
    if not items:
        return
    ov_root = _sub(parent, "OptionValues")
    for code, raw in items:
        decoded = opt.decode_option(code, raw)
        ov = _sub(ov_root, "OptionValue")
        _sub(ov, "OptionId", str(code))
        if isinstance(decoded, list):
            for item in decoded:
                _sub(ov, "Value", str(item))
        elif isinstance(decoded, bool):
            _sub(ov, "Value", "1" if decoded else "0")
        else:
            _sub(ov, "Value", str(decoded))


def _append_policies(parent: ET.Element, policies: list[Any], scope_id: str | None = None) -> None:
    if not policies:
        return
    pols_el = _sub(parent, "Policies")
    for idx, p in enumerate(sorted(policies, key=lambda x: x.order), start=1):
        pel = _sub(pols_el, "Policy")
        _sub(pel, "Name", p.name)
        _sub(pel, "ProcessingOrder", str(p.order or idx))
        _sub(pel, "Enabled", "true" if p.enabled else "false")
        _sub(pel, "Condition", "AND" if p.match == "all" else "OR")
        if scope_id:
            _sub(pel, "ScopeId", scope_id)

        relay_el: ET.Element | None = None
        for cond in p.conditions:
            mapped = _PY_TO_WIN_FIELD.get(cond.field)
            if not mapped:
                continue
            tag, under_relay = mapped
            holder = pel
            if under_relay:
                if relay_el is None:
                    relay_el = _sub(pel, "RelayAgent")
                holder = relay_el
            cel = _sub(holder, tag)
            op_tok = "NE" if cond.operator == "not_equals" else "EQ"
            for val in cond.values:
                wval = val.replace(":", "-") if cond.field == "mac" else val
                _sub(cel, "Value", op_tok)
                _sub(cel, "Value", wval)

        if p.ranges:
            rel = _sub(pel, "Ranges")
            for r in p.ranges:
                ipr = _sub(rel, "IPRange")
                _sub(ipr, "StartRange", str(r.start))
                _sub(ipr, "EndRange", str(r.end))
        if p.lease_time:
            _sub(pel, "LeaseDuration", format_win_timespan(p.lease_time))
        _append_option_values(pel, p.options)


def export_windows_dhcp_xml(cfg: Any, leases: list[Any] | None = None) -> str:
    """PyDHCPd yapılandırmasını Microsoft Windows Server 'Import-DhcpServer' uyumlu XML'e dönüştürür."""
    from datetime import datetime, timezone

    root = ET.Element("DHCPServer", xmlns="http://schemas.microsoft.com/windows/2010/08/DHCPServer")
    _sub(root, "MajorVersion", "10")
    _sub(root, "MinorVersion", "0")

    ipv4 = _sub(root, "IPv4")
    pc = getattr(cfg.server, "ping_check", None)
    _sub(ipv4, "ConflictDetectionAttempts",
         str(pc.attempts if (pc and pc.enabled) else 0))

    # Sunucu seçenekleri ve politikaları
    _append_option_values(ipv4, cfg.server_options)
    _append_policies(ipv4, cfg.server_policies, scope_id=None)

    # MAC Filtreleri
    allow_macs = list(cfg.filters.allow or [])
    deny_macs = list(cfg.filters.deny or [])
    if allow_macs or deny_macs:
        fl_el = _sub(ipv4, "Filters")
        for mac in allow_macs:
            f = _sub(fl_el, "Filter")
            _sub(f, "List", "Allow")
            _sub(f, "MacAddress", mac.replace(":", "-"))
        for mac in deny_macs:
            f = _sub(fl_el, "Filter")
            _sub(f, "List", "Deny")
            _sub(f, "MacAddress", mac.replace(":", "-"))

    # Superscope eşleme tablosu
    ss_of: dict[str, str] = {}
    for ss in cfg.superscopes:
        for sn in ss.scopes:
            ss_of[sn] = ss.name

    leases_by_scope: dict[str, list[Any]] = {}
    for l in (leases or []):
        if getattr(l, "state", "") == "active":
            leases_by_scope.setdefault(l.scope, []).append(l)

    scopes_el = _sub(ipv4, "Scopes")
    for sc in cfg.scopes:
        sel = _sub(scopes_el, "Scope")
        net = sc.subnet
        _sub(sel, "ScopeId", str(net.network_address))
        _sub(sel, "Name", sc.name)
        _sub(sel, "SubnetMask", str(net.netmask))
        sorted_r = sorted(sc.ranges, key=lambda r: int(r.start))
        if sorted_r:
            _sub(sel, "StartRange", str(sorted_r[0].start))
            _sub(sel, "EndRange", str(sorted_r[-1].end))
        else:
            _sub(sel, "StartRange", str(net.network_address + 1))
            _sub(sel, "EndRange", str(net.broadcast_address - 1))
        _sub(sel, "LeaseDuration", format_win_timespan(sc.lease_time))
        _sub(sel, "State", "Active" if sc.active else "InActive")
        _sub(sel, "Type", "Both" if sc.allow_bootp else "Dhcp")
        _sub(sel, "MaxBootpClients", "4294967295")
        if sc.description:
            _sub(sel, "Description", sc.description)
        if sc.name in ss_of:
            _sub(sel, "SuperscopeName", ss_of[sc.name])

        # Hariç tutulan aralıklar + çoklu range varsa aradaki boşluklar
        excl_pairs: list[tuple[str, str]] = [(str(e.start), str(e.end)) for e in sc.exclusions]
        for a, b in zip(sorted_r, sorted_r[1:]):
            if int(a.end) + 1 <= int(b.start) - 1:
                excl_pairs.append((str(ipaddress.IPv4Address(int(a.end) + 1)),
                                   str(ipaddress.IPv4Address(int(b.start) - 1))))
        if excl_pairs:
            ex_el = _sub(sel, "ExclusionRanges")
            for es, ee in excl_pairs:
                ipr = _sub(ex_el, "IPRange")
                _sub(ipr, "StartRange", es)
                _sub(ipr, "EndRange", ee)

        _append_option_values(sel, sc.options)
        _append_policies(sel, sc.policies, scope_id=str(net.network_address))

        if sc.reservations:
            res_el = _sub(sel, "Reservations")
            for rv in sc.reservations:
                r = _sub(res_el, "Reservation")
                _sub(r, "IPAddress", str(rv.ip))
                _sub(r, "ClientId", rv.mac.replace(":", "-"))
                _sub(r, "Name", rv.hostname or "")
                _sub(r, "Type", "Both")
                _sub(r, "Description", rv.description or "")
                _append_option_values(r, rv.options)

        sc_leases = leases_by_scope.get(sc.name, [])
        if sc_leases:
            ls_el = _sub(sel, "Leases")
            for l in sc_leases:
                le = _sub(ls_el, "Lease")
                _sub(le, "IPAddress", l.ip)
                _sub(le, "ClientId", (l.mac or "").replace(":", "-"))
                _sub(le, "HostName", l.hostname or "")
                _sub(le, "AddressState", "Active")
                exp_iso = datetime.fromtimestamp(l.expires, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00")
                _sub(le, "LeaseExpiryTime", exp_iso)

    ET.indent(root, space="  ")
    return '<?xml version="1.0" encoding="utf-8"?>\n' + ET.tostring(root, encoding="unicode") + "\n"
