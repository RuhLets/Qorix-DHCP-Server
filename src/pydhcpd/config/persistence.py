"""Konfigürasyonun YAML dosyasına atomik geri yazılması (Config Persistence).

Herhangi bir çalışma anı değişikliğinde (scope ekleme/silme, rezervasyon, MAC filtresi,
sunucu seçeneği, DHCPv6 scope vb.) yeni konfigürasyon önce doğrulanır, önceki dosya `.bak`
olarak yedeklenir, ardından geçici dosya -> fsync -> os.replace ile atomik olarak kaydedilir.
"""
from __future__ import annotations

import logging
import os
import shutil
import tempfile
from pathlib import Path
from typing import Any

import yaml

from ..protocol.options import custom_option_definitions, decode_option, option_name
from .schema import Config, Policy, ScopeConfig, ScopeV6Config, parse_config

log = logging.getLogger("pydhcpd.config.persistence")


def _encode_opts_for_yaml(opts: dict[int, bytes]) -> dict[str, Any]:
    return {option_name(c): decode_option(c, v) for c, v in opts.items()}


def _policy_to_dict(p: Policy) -> dict[str, Any]:
    d: dict[str, Any] = {
        "name": p.name,
        "enabled": p.enabled,
        "order": p.order,
        "match": p.match,
        "conditions": [
            {"field": c.field, "operator": c.operator, "values": list(c.values)}
            for c in p.conditions
        ],
    }
    if p.ranges:
        d["ranges"] = [str(r) for r in p.ranges]
    if p.lease_time is not None:
        d["lease_time"] = p.lease_time
    if p.options:
        d["options"] = _encode_opts_for_yaml(p.options)
    return d


def _scope_to_dict(s: ScopeConfig) -> dict[str, Any]:
    d: dict[str, Any] = {
        "name": s.name,
        "description": s.description,
        "subnet": str(s.subnet),
        "ranges": [str(r) for r in s.ranges],
        "lease_time": s.lease_time,
        "active": s.active,
    }
    if s.exclusions:
        d["exclusions"] = [str(r) for r in s.exclusions]
    if s.allow_bootp:
        d["allow_bootp"] = True
    if s.offer_delay_ms:
        d["offer_delay_ms"] = s.offer_delay_ms
    if s.next_server:
        d["next_server"] = str(s.next_server)
    if s.boot_file:
        d["boot_file"] = s.boot_file
    if s.options:
        d["options"] = _encode_opts_for_yaml(s.options)
    if s.reservations:
        d["reservations"] = [
            {k: v for k, v in {
                "mac": r.mac,
                "ip": str(r.ip),
                "hostname": r.hostname,
                "description": r.description or None,
                "options": _encode_opts_for_yaml(r.options) if r.options else None,
            }.items() if v is not None}
            for r in s.reservations
        ]
    if s.policies:
        d["policies"] = [_policy_to_dict(p) for p in s.policies]
    return d


def _scope_v6_to_dict(s: ScopeV6Config) -> dict[str, Any]:
    d: dict[str, Any] = {
        "name": s.name,
        "description": s.description,
        "prefix": str(s.prefix),
        "ranges": [str(r) for r in s.ranges],
        "preferred_lifetime": s.preferred_lifetime,
        "valid_lifetime": s.valid_lifetime,
        "active": s.active,
    }
    if s.exclusions:
        d["exclusions"] = [str(r) for r in s.exclusions]
    if s.dns_servers:
        d["dns_servers"] = [str(x) for x in s.dns_servers]
    if s.domain_search:
        d["domain_search"] = list(s.domain_search)
    if s.reservations:
        d["reservations"] = [
            {k: v for k, v in {
                "duid": r.duid,
                "ip": str(r.ip),
                "hostname": r.hostname,
                "description": r.description or None,
            }.items() if v is not None}
            for r in s.reservations
        ]
    return d


def config_to_dict(cfg: Config) -> dict[str, Any]:
    srv: dict[str, Any] = {
        "name": cfg.server.name,
        "transport": cfg.server.transport,
        "database": cfg.server.database,
        "backup_dir": cfg.server.backup_dir,
        "authoritative": cfg.server.authoritative,
        "offer_timeout": cfg.server.offer_timeout,
        "decline_time": cfg.server.decline_time,
        "expiry_interval": cfg.server.expiry_interval,
        "expired_retention": cfg.server.expired_retention,
        "ping_check": {
            "enabled": cfg.server.ping_check.enabled,
            "attempts": cfg.server.ping_check.attempts,
            "timeout_ms": cfg.server.ping_check.timeout_ms,
        },
    }
    if cfg.server.interfaces:
        srv["interfaces"] = list(cfg.server.interfaces)
    if cfg.server.server_id:
        srv["server_id"] = str(cfg.server.server_id)
    if cfg.server.transport == "udp":
        srv["udp"] = {
            "listen": cfg.server.udp.listen,
            "port": cfg.server.udp.port,
            "interface_name": cfg.server.udp.interface_name,
            "interface_address": str(cfg.server.udp.interface_address),
            "reply_to_source": cfg.server.udp.reply_to_source,
        }

    out: dict[str, Any] = {}
    custom_defs = custom_option_definitions()
    if custom_defs:
        out["option_definitions"] = custom_defs
    out.update({
        "server": srv,
        "logging": {
            "level": cfg.logging.level,
            "format": cfg.logging.format,
            "audit_enabled": cfg.logging.audit_enabled,
            "audit_dir": cfg.logging.audit_dir,
        },
        "api": {
            "enabled": cfg.api.enabled,
            "listen": cfg.api.listen,
            "port": cfg.api.port,
            "token": cfg.api.token,
            **({"tls_cert": cfg.api.tls_cert, "tls_key": cfg.api.tls_key} if cfg.api.tls_cert else {}),
        },
        "filters": {
            "allow": {"enabled": cfg.filters.allow_enabled, "macs": list(cfg.filters.allow)},
            "deny": {"enabled": cfg.filters.deny_enabled, "macs": list(cfg.filters.deny)},
        },
        "server_options": _encode_opts_for_yaml(cfg.server_options),
        "scopes": [_scope_to_dict(s) for s in cfg.scopes],
    })
    if cfg.server_policies:
        out["server_policies"] = [_policy_to_dict(p) for p in cfg.server_policies]
    if cfg.superscopes:
        out["superscopes"] = [{"name": ss.name, "scopes": list(ss.scopes)} for ss in cfg.superscopes]

    fo = cfg.failover
    fo_d: dict[str, Any] = {
        "enabled": fo.enabled, "name": fo.name, "mode": fo.mode, "role": fo.role,
        "port": fo.port, "listen": fo.listen, "shared_secret": fo.shared_secret,
        "load_balance_percent": fo.load_balance_percent, "reserve_percent": fo.reserve_percent,
        "mclt": fo.mclt, "heartbeat_interval": fo.heartbeat_interval,
    }
    if fo.peer:
        fo_d["peer"] = fo.peer
    if fo.auto_partner_down is not None:
        fo_d["auto_partner_down"] = fo.auto_partner_down
    if fo.scopes:
        fo_d["scopes"] = list(fo.scopes)
    out["failover"] = fo_d

    dd = cfg.ddns
    out["ddns"] = {
        "enabled": dd.enabled, "server": dd.server, "port": dd.port, "zone": dd.zone,
        "reverse_zone": dd.reverse_zone, "mode": dd.mode,
        "update_non_ddns_clients": dd.update_non_ddns_clients,
        "discard_on_expire": dd.discard_on_expire, "name_protection": dd.name_protection,
        "ttl": dd.ttl, "tsig_key_name": dd.tsig_key_name, "tsig_secret": dd.tsig_secret,
        "tsig_algorithm": dd.tsig_algorithm,
    }

    v6 = cfg.dhcpv6
    out["dhcpv6"] = {
        "enabled": v6.enabled, "listen": v6.listen, "port": v6.port,
        "preference": v6.preference, "duid": v6.duid, "reply_to_source": v6.reply_to_source,
    }
    if cfg.scopes_v6:
        out["scopes_v6"] = [_scope_v6_to_dict(s) for s in cfg.scopes_v6]

    sl = cfg.syslog
    out["syslog"] = {
        "enabled": sl.enabled, "server": sl.server, "port": sl.port,
        "protocol": sl.protocol, "facility": sl.facility, "format": sl.format, "app_name": sl.app_name,
    }

    ad = cfg.active_directory
    out["active_directory"] = {
        "enabled": ad.enabled, "server": ad.server, "port": ad.port,
        "use_ssl": ad.use_ssl, "start_tls": ad.start_tls, "domain": ad.domain,
        "base_dn": ad.base_dn, "admin_group": ad.admin_group,
        "bind_user": ad.bind_user, "bind_password": ad.bind_password,
        "session_ttl": ad.session_ttl, "verify_tls": ad.verify_tls,
    }
    return out


def save_config(cfg: Config, target_path: str | None = None) -> Path | None:
    """Konfigürasyonu doğrular ve atomik olarak YAML dosyasına yazar."""
    path_str = target_path or cfg.path
    if not path_str:
        return None
    target = Path(path_str)
    data = config_to_dict(cfg)
    # Yazmadan önce round-trip doğrula (bozuk YAML yazılmasını imkansız kılar)
    parse_config(data, str(target))

    yaml_text = yaml.safe_dump(data, sort_keys=False, allow_unicode=True, default_flow_style=False)
    target.parent.mkdir(parents=True, exist_ok=True)
    old_mode: int | None = None
    if target.exists():
        try:
            old_mode = target.stat().st_mode & 0o777
            shutil.copy2(target, target.with_suffix(target.suffix + ".bak"))
        except OSError:
            pass

    fd, tmp_name = tempfile.mkstemp(prefix=".pydhcpd-", suffix=".tmp", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write("# PyDHCPd otomatik kaydedilen kurumsal konfigürasyon\n")
            fh.write(yaml_text)
            fh.flush()
            os.fsync(fh.fileno())
        if old_mode is not None:
            try:
                os.chmod(tmp_name, old_mode)
            except OSError:
                pass
        os.replace(tmp_name, target)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    log.info("Konfigürasyon atomik olarak kaydedildi: %s", target)
    return target
