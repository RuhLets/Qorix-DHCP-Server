"""Yönetim REST API'si ve Web Yönetim Paneli (aiohttp).

Kimlik doğrulama:
  - /, /healthz, /readyz  : açık (Web paneli tarayıcıda açılır, token giriş ekranı ister)
  - /metrics, /api/v1/*   : 'Authorization: Bearer <token>' gerektirir
"""
from __future__ import annotations

import asyncio
import hmac
import logging
import ssl
import time
from collections import defaultdict
from ipaddress import IPv4Address
from pathlib import Path
from typing import TYPE_CHECKING

from aiohttp import web
import yaml

from ..config.persistence import config_to_dict
from ..config.schema import ConfigError
from ..observability.metrics import render_prometheus
from ..protocol.options import OPTION_DEFS, decode_option, option_name
from ..protocol.oui import lookup_vendor

if TYPE_CHECKING:
    from ..dhcp.engine import DHCPServer

log = logging.getLogger("pydhcpd.api")

PUBLIC_PATHS = {"/", "/logo.png", "/healthz", "/readyz", "/api/v1/auth/info", "/api/v1/auth/login"}
WEB_DIR = Path(__file__).resolve().parent.parent / "web"
WEB_INDEX = WEB_DIR / "index.html"
WEB_LOGO = WEB_DIR / "logo.png"
OPERATOR_KEY = web.RequestKey("operator", dict) if hasattr(web, "RequestKey") else None


def _err(msg: str, status: int = 400) -> web.Response:
    return web.json_response({"error": msg}, status=status)


def _qint(raw: str | None, default: int, lo: int, hi: int) -> int:
    if raw is None or raw == "":
        return default
    try:
        return min(hi, max(lo, int(raw)))
    except ValueError:
        return default


async def _json_dict(req: web.Request) -> dict:
    try:
        body = await req.json()
    except Exception as e:  # noqa: BLE001
        raise ValueError("Geçersiz JSON gövdesi") from e
    if not isinstance(body, dict):
        raise ValueError("JSON gövdesi nesne ({...}) olmalıdır")
    return body


def create_app(server: "DHCPServer") -> web.Application:
    token = server.cfg.api.token
    # Brute-force giriş koruması: (ip, kullanıcı) + IP geneli -> [başarısız deneme zaman damgaları]
    _login_fails: defaultdict[str, list[float]] = defaultdict(list)
    _ip_fails: defaultdict[str, list[float]] = defaultdict(list)
    _LOGIN_WINDOW = 300.0
    _LOGIN_MAX_ATTEMPTS = 5
    _LOGIN_MAX_IP_ATTEMPTS = 20

    @web.middleware
    async def security_headers(request: web.Request, handler):
        resp = await handler(request)
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'"
        )
        if request.secure or bool(server.cfg.api.tls_cert and server.cfg.api.tls_key):
            resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        if request.path.startswith("/api/"):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    _OPERATOR_ROUTES = {
        ("POST", "/api/v1/scopes/{name}/reservations"),
        ("PUT", "/api/v1/scopes/{name}/reservations/{mac}"),
        ("DELETE", "/api/v1/scopes/{name}/reservations/{mac}"),
        ("POST", "/api/v1/leases/{ip}/reserve"),
        ("DELETE", "/api/v1/leases/{ip}"),
    }

    def _check_rbac(request: web.Request, role: str) -> bool:
        """Katı rol tabanlı erişim kontrolü (admin > operator > viewer)."""
        if role == "admin":
            return True
        path = request.path
        method = request.method.upper()
        # Oturum kapatma, kendi parolasını değiştirme ve 2FA ayarları tüm rollere açıktır
        if path.startswith("/api/v1/auth/"):
            return True
        # Kullanıcı yönetimi, TLS sertifikası, yedekler ve yapılandırma dışa aktarımı yalnızca admin'e açık
        if (path.startswith("/api/v1/users") or path.startswith("/api/v1/tls")
                or path.startswith("/api/v1/backups") or path == "/api/v1/config/export"
                or path.startswith("/api/v1/export/")):
            return False
        if method == "GET":
            return True  # viewer ve operator tüm okuma endpoint'lerini görebilir
        if role == "operator":
            route = request.match_info.route
            canonical = route.resource.canonical if (route and route.resource) else ""
            if (method, canonical) in _OPERATOR_ROUTES:
                return True
        return False

    @web.middleware
    async def auth(request: web.Request, handler):
        if request.path in PUBLIC_PATHS:
            return await handler(request)
        given = request.headers.get("Authorization", "")
        op = None
        if token and hmac.compare_digest(given.encode(), f"Bearer {token}".encode()):
            op = {"username": "api-admin", "display_name": "Sistem Yöneticisi", "role": "admin",
                  "role_label": "Yönetici", "auth_type": "token"}
        elif given.startswith("Bearer "):
            raw_tok = given[7:].strip()
            is_bg = request.headers.get("X-Bg-Poll") == "1"
            sess_local = server.users.verify_session(raw_tok, is_bg_poll=is_bg)
            if sess_local is not None:
                op = sess_local
            else:
                sess_ad = server.ad.verify_token(raw_tok)
                if sess_ad is not None:
                    op = {"username": sess_ad.username, "display_name": sess_ad.display_name,
                          "role": "admin", "role_label": "Yönetici", "auth_type": "ad"}
        if op is None:
            return _err("unauthorized", 401)
        if not _check_rbac(request, op["role"]):
            return _err(f"Bu işlem için yetkiniz yok (Mevcut rol: {op['role_label']})", 403)
        if (
            server.failover.is_standby_readonly()
            and request.method.upper() not in ("GET", "HEAD", "OPTIONS")
            and not request.path.startswith("/api/v1/failover")
        ):
            return _err(
                "Bu sunucu Hot Standby (Sıcak Yedek) modunda salt okunurdur. "
                "Değişiklikleri Birincil (Primary) sunucu üzerinden yapın.",
                409,
            )
        if OPERATOR_KEY is not None:
            request[OPERATOR_KEY] = op
        else:
            request["operator"] = op
        resp = await handler(request)
        # Kurumsal değişiklik denetim izi (kim, ne zaman, neyi değiştirdi)
        if request.method.upper() in ("POST", "PUT", "DELETE") and resp.status < 400:
            server.audit.log(
                52,
                ip=request.remote or "",
                hostname=op.get("username", ""),
                description=f"Yönetim İşlemi: {request.method.upper()} {request.path}",
            )
        return resp

    def _scope_or_404(name: str):
        sc = server.scopes.get(name)
        if sc is None:
            raise web.HTTPNotFound(text=f"scope bulunamadı: {name}")
        return sc

    # ---------------------------------------------------------------- Web UI & Health
    async def index(_req: web.Request) -> web.Response:
        if not WEB_INDEX.exists():
            return web.Response(text="Web paneli bulunamadı", status=404)
        return web.Response(text=WEB_INDEX.read_text(encoding="utf-8"), content_type="text/html")

    async def logo(_req: web.Request) -> web.Response:
        if not WEB_LOGO.exists():
            return web.Response(status=404)
        return web.Response(body=WEB_LOGO.read_bytes(), content_type="image/png",
                            headers={"Cache-Control": "public, max-age=86400"})

    async def healthz(_req: web.Request) -> web.Response:
        return web.json_response({"status": "ok", "server": server.cfg.server.name})

    async def readyz(_req: web.Request) -> web.Response:
        ready = server.is_ready()
        return web.json_response(
            {"ready": ready, "failover_state": server.failover.state.value},
            status=200 if ready else 503,
        )

    async def metrics(_req: web.Request) -> web.Response:
        return web.Response(text=render_prometheus(server), content_type="text/plain", charset="utf-8")

    # ---------------------------------------------------------------- Durum / İstatistik
    async def status(req: web.Request) -> web.Response:
        op = req.get(OPERATOR_KEY) if OPERATOR_KEY is not None else req.get("operator")
        role = (op or {}).get("role", "viewer")
        data = server.status()
        if role != "admin":
            for k in ("config_path", "active_directory", "syslog", "ddns", "settings", "server_options", "server_policies"):
                data.pop(k, None)
            data["default_password_active"] = False
        return web.json_response(data)

    async def stats(_req: web.Request) -> web.Response:
        return web.json_response(dict(server.stats))

    # ---------------------------------------------------------------- Scopes CRUD + Reconcile
    async def scopes(_req: web.Request) -> web.Response:
        return web.json_response([server.scope_summary(s) for s in server.scopes.scopes.values()])

    async def scope_create(req: web.Request) -> web.Response:
        try:
            body = await req.json()
            sc = server.add_scope(body)
        except (ConfigError, ValueError) as e:
            return _err(str(e), 400)
        return web.json_response(server.scope_summary(sc), status=201)

    async def scope_detail(req: web.Request) -> web.Response:
        sc = _scope_or_404(req.match_info["name"])
        data = server.scope_summary(sc)
        data["reservations"] = [
            {"mac": r.mac, "ip": str(r.ip), "hostname": r.hostname, "description": r.description,
             "options": {option_name(c): decode_option(c, v) for c, v in r.options.items()}}
            for r in sc.cfg.reservations
        ]
        return web.json_response(data)

    async def scope_delete(req: web.Request) -> web.Response:
        name = req.match_info["name"]
        if not server.delete_scope(name):
            return _err(f"scope bulunamadı: {name}", 404)
        return web.json_response({"deleted": name})

    async def scope_active(req: web.Request) -> web.Response:
        name = req.match_info["name"]
        try:
            body = await req.json()
            sc = server.set_scope_active(name, bool(body.get("active", True)))
        except KeyError as e:
            return _err(str(e), 404)
        return web.json_response(server.scope_summary(sc))

    async def scope_reconcile(req: web.Request) -> web.Response:
        name = req.match_info["name"]
        fix = False
        if req.can_read_body:
            try:
                body = await req.json()
                fix = bool(body.get("fix", False))
            except Exception:  # noqa: BLE001
                pass
        try:
            res = server.reconcile_scope(name, fix=fix)
        except KeyError as e:
            return _err(str(e), 404)
        return web.json_response(res)

    def _lease_view(l) -> dict:
        d = l.to_dict()
        d["vendor"] = lookup_vendor(l.mac)
        if not d.get("hostname"):
            sc = server.scopes.get(l.scope)
            if sc is not None:
                res = sc.reservation_for(l.mac)
                if res and res.hostname:
                    d["hostname"] = res.hostname
        return d

    async def scope_leases(req: web.Request) -> web.Response:
        sc = _scope_or_404(req.match_info["name"])
        return web.json_response([_lease_view(l)
                                  for l in server.store.all(scope=sc.name, state=req.query.get("state"))])

    async def scope_ipmap(req: web.Request) -> web.Response:
        try:
            limit = _qint(req.query.get("limit"), 65536, 32, 65536)
            offset = _qint(req.query.get("offset"), 0, 0, 10_000_000)
            data = server.scope_ip_map(req.match_info["name"], limit=limit, offset=offset)
        except KeyError as e:
            return _err(str(e), 404)
        return web.json_response(data)

    async def packets_live(req: web.Request) -> web.Response:
        limit = _qint(req.query.get("limit"), 200, 1, 1000)
        return web.json_response(list(server.packet_log)[:limit])

    # ---------------------------------------------------------------- Rezervasyonlar
    async def all_reservations(_req: web.Request) -> web.Response:
        out = []
        for sc in server.scopes.scopes.values():
            for r in sc.cfg.reservations:
                lease = server._find_lease_for_reservation(sc.name, r.mac, str(r.ip))
                live_host = (
                    lease.hostname
                    if (lease and lease.hostname and lease.hostname != "BAD_ADDRESS")
                    else None
                )
                out.append({
                    "scope": sc.name, "mac": r.mac, "vendor": lookup_vendor(r.mac),
                    "ip": str(r.ip), "hostname": live_host or r.hostname, "description": r.description,
                    "options": {option_name(c): decode_option(c, v) for c, v in r.options.items()},
                })
        return web.json_response(out)

    async def scope_res_add(req: web.Request) -> web.Response:
        name = req.match_info["name"]
        try:
            body = await req.json()
            r = server.add_reservation(name, body["mac"], body["ip"],
                                       hostname=body.get("hostname"),
                                       description=str(body.get("description", "")),
                                       raw_options=body.get("options"))
        except KeyError as e:
            return _err(f"eksik alan veya scope: {e}", 400)
        except (ConfigError, ValueError) as e:
            return _err(str(e), 400)
        return web.json_response({"scope": name, "mac": r.mac, "ip": str(r.ip),
                                  "hostname": r.hostname, "description": r.description}, status=201)

    async def scope_res_update(req: web.Request) -> web.Response:
        try:
            body = await _json_dict(req)
            res = server.update_reservation(
                req.match_info["name"],
                req.match_info["mac"],
                str(body.get("mac", req.match_info["mac"])),
                str(body["ip"]),
                body.get("hostname"),
                str(body.get("description", "")),
            )
        except KeyError as e:
            return _err(str(e), 404)
        except (ConfigError, ValueError, TypeError) as e:
            return _err(str(e), 400)
        return web.json_response({"mac": res.mac, "ip": str(res.ip), "hostname": res.hostname, "description": res.description})

    async def scope_res_del(req: web.Request) -> web.Response:
        name, mac = req.match_info["name"], req.match_info["mac"]
        try:
            ok = server.remove_reservation(name, mac)
        except (KeyError, ConfigError, ValueError) as e:
            return _err(str(e), 400)
        if not ok:
            return _err("rezervasyon bulunamadı", 404)
        return web.json_response({"deleted": mac})

    async def scope_res_import_csv(req: web.Request) -> web.Response:
        name = req.match_info["name"]
        try:
            body = await req.json()
            res = server.import_reservations_csv(
                name, str(body.get("csv", "")), dry_run=bool(body.get("dry_run", False)),
            )
        except KeyError as e:
            return _err(str(e), 404)
        except (ConfigError, ValueError) as e:
            return _err(str(e), 400)
        return web.json_response(res)

    async def security_rogue_scan(_req: web.Request) -> web.Response:
        return web.json_response(await server.scan_rogue_dhcp())

    async def security_unban_mac(req: web.Request) -> web.Response:
        mac = req.match_info["mac"]
        return web.json_response({"unbanned": server.rate_limiter.unban(mac), "mac": mac})

    # ---------------------------------------------------------------- Kiralar
    async def leases(req: web.Request) -> web.Response:
        return web.json_response([_lease_view(l)
                                  for l in server.store.all(state=req.query.get("state"))])

    async def lease_get(req: web.Request) -> web.Response:
        ip = str(IPv4Address(req.match_info["ip"]))
        lease = server.store.get(ip)
        if lease is None:
            return _err("kira bulunamadı", 404)
        return web.json_response(lease.to_dict())

    async def lease_delete(req: web.Request) -> web.Response:
        ip = str(IPv4Address(req.match_info["ip"]))
        lease = server.store.get(ip)
        if lease is None or not server.store.delete(ip):
            return _err("kira bulunamadı", 404)
        server.failover.publish_delete(ip)
        server.audit.log(16, ip, lease.hostname or "", lease.mac, lease.scope)
        log.info("API: kira silindi %s", ip)
        return web.json_response({"deleted": ip})

    async def lease_to_reservation(req: web.Request) -> web.Response:
        try:
            r = server.convert_lease_to_reservation(req.match_info["ip"])
        except KeyError as e:
            return _err(str(e), 404)
        except (ConfigError, ValueError) as e:
            return _err(str(e), 400)
        return web.json_response({"mac": r.mac, "ip": str(r.ip), "hostname": r.hostname}, status=201)

    # ---------------------------------------------------------------- Filtreler & Option'lar
    async def filters_get(_req: web.Request) -> web.Response:
        return web.json_response(server.filters_status())

    async def filters_put(req: web.Request) -> web.Response:
        try:
            body = await req.json()
            res = server.update_mac_filters(
                allow_enabled=body.get("allow_enabled"), allow=body.get("allow"),
                deny_enabled=body.get("deny_enabled"), deny=body.get("deny"),
            )
        except (ConfigError, ValueError) as e:
            return _err(str(e), 400)
        return web.json_response(res)

    async def server_options_get(_req: web.Request) -> web.Response:
        return web.json_response({option_name(c): decode_option(c, v) for c, v in server.cfg.server_options.items()})

    async def server_options_put(req: web.Request) -> web.Response:
        try:
            body = await req.json()
            res = server.update_server_options(body)
        except (ConfigError, ValueError) as e:
            return _err(str(e), 400)
        return web.json_response(res)

    async def scope_options_put(req: web.Request) -> web.Response:
        name = req.match_info["name"]
        try:
            body = await req.json()
            res = server.update_scope_options(name, body)
        except KeyError as e:
            return _err(str(e), 404)
        except (ConfigError, ValueError) as e:
            return _err(str(e), 400)
        return web.json_response(res)

    async def reservation_options_put(req: web.Request) -> web.Response:
        name, mac = req.match_info["name"], req.match_info["mac"]
        try:
            body = await req.json()
            res = server.update_reservation_options(name, mac, body)
        except KeyError as e:
            return _err(str(e), 404)
        except (ConfigError, ValueError) as e:
            return _err(str(e), 400)
        return web.json_response(res)

    async def option_definitions(_req: web.Request) -> web.Response:
        return web.json_response([{"code": c, "name": n, "type": t}
                                  for c, (n, t) in sorted(OPTION_DEFS.items())])

    async def option_definition_add(req: web.Request) -> web.Response:
        try:
            body = await req.json()
            res = server.register_custom_option(int(body["code"]), str(body["name"]), str(body.get("type", "str")))
        except (KeyError, TypeError, ConfigError, ValueError) as e:
            return _err(str(e), 400)
        return web.json_response(res, status=201)

    # ---------------------------------------------------------------- Failover / DDNS / Backup / Audit
    async def failover_status(_req: web.Request) -> web.Response:
        return web.json_response(server.failover.status())

    async def failover_partner_down(_req: web.Request) -> web.Response:
        if not server.failover.force_partner_down():
            return web.json_response({"error": "partner bağlıyken veya failover kapalıyken yapılamaz",
                                      "state": server.failover.state.value}, status=409)
        return web.json_response({"state": server.failover.state.value})

    async def failover_sync(_req: web.Request) -> web.Response:
        ok = await server.failover.sync_now()
        if not ok:
            return _err("partner bağlı değil veya failover kapalı", 409)
        return web.json_response({"synced": True})

    async def ddns_status(_req: web.Request) -> web.Response:
        return web.json_response(server.ddns.status())

    async def backups_list(_req: web.Request) -> web.Response:
        return web.json_response(server.list_backups())

    async def backups_create(_req: web.Request) -> web.Response:
        return web.json_response(server.create_backup(), status=201)

    async def audit_logs(req: web.Request) -> web.Response:
        limit = _qint(req.query.get("limit"), 150, 1, 500)
        return web.json_response(server.audit.tail(limit))

    # ---------------------------------------------------------------- DHCPv6 & Config Persistence/Reload
    async def v6_status(_req: web.Request) -> web.Response:
        return web.json_response(server.v6.status())

    async def v6_scope_create(req: web.Request) -> web.Response:
        try:
            body = await req.json()
            res = server.add_v6_scope(body)
        except (ConfigError, ValueError) as e:
            return _err(str(e), 400)
        return web.json_response(res, status=201)

    async def v6_scope_delete(req: web.Request) -> web.Response:
        name = req.match_info["name"]
        if not server.delete_v6_scope(name):
            return _err(f"DHCPv6 scope bulunamadı: {name}", 404)
        return web.json_response({"deleted": name})

    async def v6_leases(req: web.Request) -> web.Response:
        return web.json_response([l.to_dict() for l in server.v6.store.all(state=req.query.get("state"))])

    async def v6_lease_delete(req: web.Request) -> web.Response:
        ip = req.match_info["ip"]
        if not server.v6.store.delete(ip):
            return _err("DHCPv6 kirası bulunamadı", 404)
        server.failover.publish_v6_delete(ip)
        return web.json_response({"deleted": ip})

    async def v6_res_add(req: web.Request) -> web.Response:
        name = req.match_info["name"]
        try:
            body = await req.json()
            res = server.add_v6_reservation(
                name, str(body["duid"]), str(body["ip"]),
                hostname=body.get("hostname"), description=str(body.get("description", "")),
            )
        except KeyError as e:
            return _err(f"eksik alan veya havuz: {e}", 400)
        except (ConfigError, ValueError) as e:
            return _err(str(e), 400)
        return web.json_response(res, status=201)

    async def v6_res_del(req: web.Request) -> web.Response:
        name, duid = req.match_info["name"], req.match_info["duid"]
        try:
            ok = server.remove_v6_reservation(name, duid)
        except (KeyError, ValueError) as e:
            return _err(str(e), 404)
        if not ok:
            return _err("DHCPv6 rezervasyonu bulunamadı", 404)
        return web.json_response({"deleted": duid})

    async def export_windows_xml(req: web.Request) -> web.Response:
        from ..tools.win_import import export_windows_dhcp_xml
        inc_leases = req.query.get("leases", "0") in ("1", "true", "yes")
        leases = server.store.all() if inc_leases else None
        xml_txt = export_windows_dhcp_xml(server.cfg, leases=leases)
        return web.Response(
            text=xml_txt,
            content_type="application/xml",
            headers={"Content-Disposition": 'attachment; filename="pydhcpd-windows-dhcp.xml"'},
        )

    async def import_windows_xml(req: web.Request) -> web.Response:
        try:
            body = await req.json()
            xml_text = str(body.get("xml", ""))
            if not xml_text.strip():
                return _err("XML içeriği boş olamaz", 400)
            res = server.import_windows_xml(xml_text, dry_run=bool(body.get("dry_run", False)))
        except (ConfigError, ValueError) as e:
            return _err(str(e), 400)
        return web.json_response(res)

    async def config_save(_req: web.Request) -> web.Response:
        try:
            path = server.persist_config()
        except (ConfigError, OSError) as e:
            return _err(str(e), 500)
        return web.json_response({"saved": path})

    async def config_reload(_req: web.Request) -> web.Response:
        try:
            res = server.reload_config()
        except (ConfigError, ValueError, OSError) as e:
            return _err(str(e), 400)
        return web.json_response(res)

    async def config_export(_req: web.Request) -> web.Response:
        text = yaml.safe_dump(config_to_dict(server.cfg), sort_keys=False, allow_unicode=True)
        return web.Response(
            text=text, content_type="text/yaml",
            headers={"Content-Disposition": f'attachment; filename="{server.cfg.server.name}.yaml"'},
        )

    async def scope_update(req: web.Request) -> web.Response:
        name = req.match_info["name"]
        try:
            sc = server.update_scope(name, await req.json())
        except KeyError as e:
            return _err(str(e), 404)
        except (ConfigError, ValueError) as e:
            return _err(str(e), 400)
        return web.json_response(server.scope_summary(sc))

    async def policy_add(req: web.Request) -> web.Response:
        try:
            res = server.add_policy(req.match_info["name"], await req.json())
        except KeyError as e:
            return _err(str(e), 404)
        except (ConfigError, ValueError) as e:
            return _err(str(e), 400)
        return web.json_response(res, status=201)

    async def policy_update(req: web.Request) -> web.Response:
        try:
            res = server.update_policy(req.match_info["name"], req.match_info["pname"], await _json_dict(req))
        except KeyError as e:
            return _err(str(e), 404)
        except (ConfigError, ValueError, TypeError) as e:
            return _err(str(e), 400)
        return web.json_response(res)

    async def policy_toggle(req: web.Request) -> web.Response:
        try:
            body = await req.json()
            res = server.toggle_policy(req.match_info["name"], req.match_info["pname"], bool(body.get("enabled", True)))
        except KeyError as e:
            return _err(str(e), 404)
        return web.json_response(res)

    async def policy_del(req: web.Request) -> web.Response:
        try:
            ok = server.delete_policy(req.match_info["name"], req.match_info["pname"])
        except KeyError as e:
            return _err(str(e), 404)
        if not ok:
            return _err("policy bulunamadı", 404)
        return web.json_response({"deleted": req.match_info["pname"]})

    async def server_policy_add(req: web.Request) -> web.Response:
        try:
            res = server.add_server_policy(await req.json())
        except (ConfigError, ValueError) as e:
            return _err(str(e), 400)
        return web.json_response(res, status=201)

    async def server_policy_toggle(req: web.Request) -> web.Response:
        try:
            body = await req.json()
            res = server.toggle_server_policy(req.match_info["pname"], bool(body.get("enabled", True)))
        except KeyError as e:
            return _err(str(e), 404)
        return web.json_response(res)

    async def server_policy_del(req: web.Request) -> web.Response:
        if not server.delete_server_policy(req.match_info["pname"]):
            return _err("sunucu politikası bulunamadı", 404)
        return web.json_response({"deleted": req.match_info["pname"]})

    async def sccm_pxe_setup(req: web.Request) -> web.Response:
        try:
            body = await req.json()
            res = server.configure_sccm_pxe(
                req.match_info["name"],
                str(body.get("sccm_server", "")),
                uefi_x64_file=str(body.get("uefi_x64_file") or r"smsboot\x64\wdsmgfw.efi"),
                bios_file=str(body.get("bios_file") or r"smsboot\x64\wdsnbp.com"),
                uefi_arm64_file=str(body.get("uefi_arm64_file") or r"smsboot\arm64\wdsmgfw.efi"),
            )
        except KeyError as e:
            return _err(str(e), 404)
        except (ConfigError, ValueError) as e:
            return _err(str(e), 400)
        return web.json_response(res, status=201)

    async def superscope_add(req: web.Request) -> web.Response:
        try:
            body = await req.json()
            res = server.add_superscope(str(body.get("name", "")), list(body.get("scopes", [])))
        except (ConfigError, ValueError) as e:
            return _err(str(e), 400)
        return web.json_response(res, status=201)

    async def superscope_del(req: web.Request) -> web.Response:
        if not server.delete_superscope(req.match_info["name"]):
            return _err("superscope bulunamadı", 404)
        return web.json_response({"deleted": req.match_info["name"]})

    async def failover_configure(req: web.Request) -> web.Response:
        try:
            res = await server.configure_failover(await _json_dict(req))
        except (ConfigError, ValueError, TypeError, OSError) as e:
            return _err(str(e), 400)
        return web.json_response(res)

    async def tls_get(_req: web.Request) -> web.Response:
        return web.json_response(server.tls_status())

    async def tls_upload(req: web.Request) -> web.Response:
        try:
            body = await _json_dict(req)
            res = server.upload_tls_cert(str(body.get("cert_pem", "")), str(body.get("key_pem", "")))
        except (ValueError, OSError) as e:
            return _err(str(e), 400)
        return web.json_response(res)

    async def ddns_configure(req: web.Request) -> web.Response:
        try:
            res = server.configure_ddns(await _json_dict(req))
        except (ConfigError, ValueError, TypeError) as e:
            return _err(str(e), 400)
        return web.json_response(res)

    async def server_settings_get(_req: web.Request) -> web.Response:
        return web.json_response(server.server_settings_dict())

    async def server_settings_put(req: web.Request) -> web.Response:
        try:
            res = server.update_server_settings(await _json_dict(req))
        except (ConfigError, ValueError, TypeError) as e:
            return _err(str(e), 400)
        return web.json_response(res)

    async def backup_restore(req: web.Request) -> web.Response:
        try:
            res = server.restore_backup(req.match_info["file"])
        except FileNotFoundError as e:
            return _err(str(e), 404)
        except Exception as e:  # noqa: BLE001
            return _err(str(e), 400)
        return web.json_response(res)

    # ---------------------------------------------------------------- Active Directory Auth & Syslog
    async def auth_info(_req: web.Request) -> web.Response:
        return web.json_response({
            "ad_enabled": server.ad.enabled,
            "domain": server.cfg.active_directory.domain,
            "server": server.cfg.server.name,
        })

    async def auth_login(req: web.Request) -> web.Response:
        try:
            body = await _json_dict(req)
        except ValueError:
            return _err("geçersiz istek", 400)
        user = str(body.get("username", "")).strip()
        pwd = str(body.get("password", ""))
        mfa_token = str(body.get("mfa_token", "")).strip()
        totp_code = str(body.get("totp_code", "")).strip()

        # Brute-force koruması: kullanıcı bazlı (5/5dk) + IP bazlı (20/5dk) + bellek sınırı
        now = time.monotonic()
        rem_ip = req.remote or "local"
        if len(_login_fails) > 2000:
            for k in list(_login_fails):
                _login_fails[k] = [t for t in _login_fails[k] if now - t < _LOGIN_WINDOW]
                if not _login_fails[k]:
                    _login_fails.pop(k, None)

        if mfa_token:
            mfa_user = server.users.verify_mfa_challenge(mfa_token)
            if not mfa_user:
                return _err("2FA oturum doğrulama süresi dolmuş, yeniden giriş yapın", 401)
            bf_key = f"{rem_ip}:{mfa_user}"
            recent = [t for t in _login_fails[bf_key] if now - t < _LOGIN_WINDOW]
            _login_fails[bf_key] = recent
            ip_recent = [t for t in _ip_fails[rem_ip] if now - t < _LOGIN_WINDOW]
            _ip_fails[rem_ip] = ip_recent
            if len(recent) >= _LOGIN_MAX_ATTEMPTS or len(ip_recent) >= _LOGIN_MAX_IP_ATTEMPTS:
                base_ts = recent[0] if len(recent) >= _LOGIN_MAX_ATTEMPTS else ip_recent[0]
                wait_s = int(_LOGIN_WINDOW - (now - base_ts)) + 1
                server.audit.log(51, ip=req.remote or "", hostname=mfa_user,
                                 description=f"Brute-Force Kilitlendi ({wait_s}s)")
                return _err(f"Çok fazla başarısız giriş denemesi. Lütfen {wait_s} saniye sonra tekrar deneyin.", 429)
            if not totp_code:
                return _err("6 haneli doğrulama kodu gerekli", 400)
            local_u = server.users.get_user(mfa_user)
            if local_u is None or not local_u.active or not server.users.verify_user_totp(mfa_user, totp_code):
                _login_fails[bf_key].append(now)
                _ip_fails[rem_ip].append(now)
                server.audit.log(50, ip=req.remote or "", hostname=mfa_user, description="2FA Doğrulaması Başarısız")
                return _err("2FA doğrulama kodu hatalı", 401)
            _login_fails.pop(bf_key, None)
            tok, exp = server.users.issue_session(local_u.username, local_u.display_name, local_u.role, "local")
            role_tr = {"admin": "Yönetici", "operator": "Operatör", "viewer": "İzleyici"}.get(local_u.role, local_u.role)
            server.audit.log(50, ip=req.remote or "", hostname=local_u.username, description=f"Giriş Başarılı (2FA · {role_tr})")
            must_ch = local_u.must_change_pw or (local_u.username == "admin" and server.users.has_default_admin_password())
            return web.json_response({
                "token": tok, "username": local_u.username, "display_name": local_u.display_name,
                "role": local_u.role, "auth_type": "local", "expires": int(exp),
                "must_change_password": must_ch, "totp_enabled": local_u.totp_enabled,
                "idle_timeout_sec": server.users.idle_timeout_sec,
            })

        if not user or not pwd:
            return _err("Kullanıcı adı ve parola gerekli", 400)

        bf_key = f"{rem_ip}:{user.lower()}"
        recent = [t for t in _login_fails[bf_key] if now - t < _LOGIN_WINDOW]
        _login_fails[bf_key] = recent
        ip_recent = [t for t in _ip_fails[rem_ip] if now - t < _LOGIN_WINDOW]
        _ip_fails[rem_ip] = ip_recent
        if len(recent) >= _LOGIN_MAX_ATTEMPTS or len(ip_recent) >= _LOGIN_MAX_IP_ATTEMPTS:
            base_ts = recent[0] if len(recent) >= _LOGIN_MAX_ATTEMPTS else ip_recent[0]
            wait_s = int(_LOGIN_WINDOW - (now - base_ts)) + 1
            server.audit.log(51, ip=req.remote or "", hostname=user,
                             description=f"Brute-Force Kilitlendi ({wait_s}s)")
            return _err(f"Çok fazla başarısız giriş denemesi. Lütfen {wait_s} saniye sonra tekrar deneyin.", 429)

        # 1) Önce yerel kullanıcı veritabanında doğrula
        local_u = server.users.authenticate(user, pwd)
        if local_u is not None:
            if local_u.totp_enabled:
                if not totp_code:
                    _login_fails.pop(bf_key, None)
                    return web.json_response({
                        "mfa_required": True,
                        "mfa_token": server.users.issue_mfa_challenge(local_u.username),
                        "username": local_u.username,
                        "display_name": local_u.display_name,
                    })
                if not server.users.verify_user_totp(local_u.username, totp_code):
                    _login_fails[bf_key].append(now)
                    _ip_fails[rem_ip].append(now)
                    server.audit.log(50, ip=req.remote or "", hostname=local_u.username, description="2FA Doğrulaması Başarısız")
                    return _err("2FA doğrulama kodu hatalı", 401)
            _login_fails.pop(bf_key, None)
            tok, exp = server.users.issue_session(local_u.username, local_u.display_name, local_u.role, "local")
            role_tr = {"admin": "Yönetici", "operator": "Operatör", "viewer": "İzleyici"}.get(local_u.role, local_u.role)
            server.audit.log(50, ip=req.remote or "", hostname=local_u.username, description=f"Giriş Başarılı ({role_tr})")
            must_ch = local_u.must_change_pw or (local_u.username == "admin" and server.users.has_default_admin_password())
            return web.json_response({
                "token": tok, "username": local_u.username, "display_name": local_u.display_name,
                "role": local_u.role, "auth_type": "local", "expires": int(exp),
                "must_change_password": must_ch, "totp_enabled": local_u.totp_enabled,
                "idle_timeout_sec": server.users.idle_timeout_sec,
            })

        # 2) Yerelde yoksa ve Active Directory etkinse AD ile doğrula
        if server.ad.enabled:
            ok, msg, sam = await asyncio.to_thread(server.ad.authenticate_sync, user, pwd)
            if ok:
                _login_fails.pop(bf_key, None)
                tok, exp = server.users.issue_session(sam, msg, "admin", "ad")
                server.audit.log(50, ip=req.remote or "", hostname=sam, description=f"AD Girişi Başarılı ({msg})")
                return web.json_response({
                    "token": tok, "username": sam, "display_name": msg,
                    "role": "admin", "auth_type": "ad", "expires": int(exp),
                    "must_change_password": False, "totp_enabled": False,
                    "idle_timeout_sec": server.users.idle_timeout_sec,
                })
            _login_fails[bf_key].append(now)
            _ip_fails[rem_ip].append(now)
            server.audit.log(50, ip=req.remote or "", hostname=sam or user, description=f"AD Girişi Başarısız: {msg}")
            return _err(msg, 401)

        _login_fails[bf_key].append(now)
        _ip_fails[rem_ip].append(now)
        server.audit.log(50, ip=req.remote or "", hostname=user, description="Giriş Başarısız: hatalı kullanıcı adı veya parola")
        return _err("Kullanıcı adı veya parola hatalı", 401)

    async def auth_logout(req: web.Request) -> web.Response:
        given = req.headers.get("Authorization", "")
        if given.startswith("Bearer "):
            server.users.revoke_session(given[7:].strip())
        op = req.get(OPERATOR_KEY, {}) if OPERATOR_KEY is not None else req.get("operator", {})
        server.audit.log(50, ip=req.remote or "", hostname=op.get("username", ""), description="Oturum Kapatıldı")
        return web.json_response({"ok": True})

    async def auth_change_password(req: web.Request) -> web.Response:
        op = req.get(OPERATOR_KEY, {}) if OPERATOR_KEY is not None else req.get("operator", {})
        if op.get("auth_type") != "local":
            return _err("Parola değiştirme yalnızca yerel hesaplar için geçerlidir", 400)
        try:
            body = await _json_dict(req)
            u = server.users.change_own_password(
                op["username"],
                str(body.get("old_password", "")),
                str(body.get("new_password", "")),
            )
        except (ValueError, KeyError, TypeError) as e:
            return _err(str(e), 400)
        tok, exp = server.users.issue_session(u.username, u.display_name, u.role, "local")
        server.audit.log(52, ip=req.remote or "", hostname=u.username, description="Kullanıcı kendi parolasını değiştirdi")
        return web.json_response({
            "ok": True, "token": tok, "expires": int(exp), "must_change_password": False, "user": u.to_dict(),
        })

    async def auth_2fa_setup(req: web.Request) -> web.Response:
        op = req.get(OPERATOR_KEY, {}) if OPERATOR_KEY is not None else req.get("operator", {})
        if op.get("auth_type") != "local":
            return _err("2FA yalnızca yerel hesaplar için desteklenir", 400)
        try:
            res = server.users.setup_totp(op["username"])
        except KeyError as e:
            return _err(str(e), 404)
        return web.json_response(res)

    async def auth_2fa_enable(req: web.Request) -> web.Response:
        op = req.get(OPERATOR_KEY, {}) if OPERATOR_KEY is not None else req.get("operator", {})
        if op.get("auth_type") != "local":
            return _err("2FA yalnızca yerel hesaplar için desteklenir", 400)
        try:
            body = await _json_dict(req)
            server.users.enable_totp(op["username"], str(body.get("code", "")))
        except (ValueError, TypeError) as e:
            return _err(str(e), 400)
        server.audit.log(52, ip=req.remote or "", hostname=op.get("username", ""), description="2FA (TOTP) etkinleştirildi")
        return web.json_response({"ok": True, "totp_enabled": True})

    async def auth_2fa_disable(req: web.Request) -> web.Response:
        op = req.get(OPERATOR_KEY, {}) if OPERATOR_KEY is not None else req.get("operator", {})
        if op.get("auth_type") != "local":
            return _err("2FA yalnızca yerel hesaplar için desteklenir", 400)
        try:
            body = await _json_dict(req)
            server.users.disable_totp(op["username"], str(body.get("password", "")))
        except (ValueError, KeyError, TypeError) as e:
            return _err(str(e), 400)
        server.audit.log(52, ip=req.remote or "", hostname=op.get("username", ""), description="2FA (TOTP) devre dışı bırakıldı")
        return web.json_response({"ok": True, "totp_enabled": False})

    async def users_list(_req: web.Request) -> web.Response:
        return web.json_response(server.users.list_users())

    async def users_create(req: web.Request) -> web.Response:
        try:
            body = await _json_dict(req)
            u = server.users.create_user(
                str(body.get("username", "")), str(body.get("display_name", "")),
                str(body.get("role", "viewer")), str(body.get("password", "")),
                must_change_pw=bool(body.get("must_change_pw", False)),
            )
        except (ValueError, TypeError) as e:
            return _err(str(e), 400)
        return web.json_response(u, status=201)

    async def users_update(req: web.Request) -> web.Response:
        try:
            body = await _json_dict(req)
            u = server.users.update_user(
                req.match_info["username"],
                display_name=body.get("display_name"), role=body.get("role"),
                password=body.get("password") or None,
                active=body.get("active") if "active" in body else None,
                must_change_pw=bool(body["must_change_pw"]) if "must_change_pw" in body else None,
            )
        except KeyError as e:
            return _err(str(e), 404)
        except (ValueError, TypeError) as e:
            return _err(str(e), 400)
        return web.json_response(u)

    async def users_delete(req: web.Request) -> web.Response:
        try:
            ok = server.users.delete_user(req.match_info["username"])
        except ValueError as e:
            return _err(str(e), 400)
        if not ok:
            return _err("kullanıcı bulunamadı", 404)
        return web.json_response({"deleted": req.match_info["username"]})

    async def auth_me(req: web.Request) -> web.Response:
        return web.json_response(req.get(OPERATOR_KEY, {}) if OPERATOR_KEY is not None else req.get("operator", {}))

    async def users_reset_2fa(req: web.Request) -> web.Response:
        target = req.match_info["username"]
        try:
            server.users.reset_totp(target)
        except KeyError as e:
            return _err(str(e), 404)
        server.audit.log(52, ip=req.remote or "", hostname=target, description=f"Yönetici {target} için 2FA sıfırladı")
        return web.json_response({"ok": True, "username": target})

    async def users_revoke_sessions(req: web.Request) -> web.Response:
        target = req.match_info["username"]
        if not server.users.revoke_user_sessions(target):
            return _err(f"Kullanıcı bulunamadı: {target}", 404)
        server.audit.log(52, ip=req.remote or "", hostname=target, description=f"Yönetici {target} oturumlarını sonlandırdı")
        return web.json_response({"ok": True, "username": target})

    async def audit_verify(_req: web.Request) -> web.Response:
        return web.json_response(server.audit.verify_integrity())

    async def syslog_get(_req: web.Request) -> web.Response:
        return web.json_response(server.syslog.status())

    async def syslog_put(req: web.Request) -> web.Response:
        try:
            res = server.configure_syslog(await req.json())
        except (ConfigError, ValueError) as e:
            return _err(str(e), 400)
        return web.json_response(res)

    async def syslog_test(_req: web.Request) -> web.Response:
        ok = await asyncio.to_thread(server.syslog.send_test)
        if not ok:
            return _err(f"Syslog sunucusuna ulaşılamadı ({server.cfg.syslog.server}:{server.cfg.syslog.port})", 502)
        return web.json_response({"ok": True, "target": f"{server.cfg.syslog.protocol}://{server.cfg.syslog.server}:{server.cfg.syslog.port}"})

    async def ad_get(_req: web.Request) -> web.Response:
        return web.json_response(server.ad.status())

    async def ad_put(req: web.Request) -> web.Response:
        try:
            res = server.configure_ad(await req.json())
        except (ConfigError, ValueError) as e:
            return _err(str(e), 400)
        return web.json_response(res)

    async def ad_test(req: web.Request) -> web.Response:
        tester = server.ad
        if req.can_read_body:
            try:
                body = await _json_dict(req)
            except ValueError:
                body = {}
            if body:
                from ..auth.ad import AdAuthenticator
                from ..config.schema import ActiveDirectorySettings
                cur = server.ad.cfg
                tester = AdAuthenticator(ActiveDirectorySettings(
                    enabled=bool(body.get("enabled", cur.enabled)),
                    server=str(body.get("server", cur.server)).strip(),
                    port=int(body.get("port", cur.port) or cur.port),
                    use_ssl=bool(body.get("use_ssl", cur.use_ssl)),
                    start_tls=bool(body.get("start_tls", cur.start_tls)),
                    domain=str(body.get("domain", cur.domain)).strip(),
                    base_dn=str(body.get("base_dn", cur.base_dn)).strip(),
                    admin_group=str(body.get("admin_group", cur.admin_group)).strip(),
                    bind_user=str(body.get("bind_user", cur.bind_user)).strip(),
                    bind_password=str(body.get("bind_password") if body.get("bind_password") not in (None, "") else cur.bind_password),
                    session_ttl=cur.session_ttl,
                    verify_tls=bool(body.get("verify_tls", cur.verify_tls)),
                ), server.cfg.api.token)
        ok, msg = await asyncio.to_thread(tester.test_connection_sync)
        payload = {"ok": ok, "message": msg}
        if not ok:
            payload["error"] = msg
        return web.json_response(payload, status=200 if ok else 502)

    # ---------------------------------------------------------------- Kira Geçmişi & BAD_ADDRESS
    def _parse_ts_param(val: str | None) -> float | None:
        if not val or not val.strip():
            return None
        s = val.strip()
        try:
            return float(s)
        except ValueError:
            from datetime import datetime
            try:
                return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
            except ValueError:
                return None

    async def history_query(req: web.Request) -> web.Response:
        if not hasattr(server.store, "query_history"):
            return web.json_response({"total": 0, "items": []})
        q = req.query
        items = server.store.query_history(
            ip=q.get("ip"),
            mac=q.get("mac"),
            hostname=q.get("hostname"),
            scope=q.get("scope"),
            action=q.get("action"),
            q=q.get("q"),
            at_time=_parse_ts_param(q.get("at")),
            since=_parse_ts_param(q.get("since")),
            until=_parse_ts_param(q.get("until")),
            limit=_qint(q.get("limit"), 200, 1, 2000),
            offset=_qint(q.get("offset"), 0, 0, 10_000_000),
        )
        for it in items:
            it["vendor"] = lookup_vendor(it.get("mac", "")) if it.get("mac") else ""
        return web.json_response({"total": server.store.history_count(), "items": items})

    async def history_export(req: web.Request) -> web.Response:
        import csv
        import io
        from datetime import datetime
        q = req.query
        items = server.store.query_history(
            ip=q.get("ip"),
            mac=q.get("mac"),
            hostname=q.get("hostname"),
            scope=q.get("scope"),
            action=q.get("action"),
            q=q.get("q"),
            at_time=_parse_ts_param(q.get("at")),
            since=_parse_ts_param(q.get("since")),
            until=_parse_ts_param(q.get("until")),
            limit=_qint(q.get("limit"), 5000, 1, 50000),
        ) if hasattr(server.store, "query_history") else []
        buf = io.StringIO()
        buf.write("\ufeff")  # Excel UTF-8 BOM
        w = csv.writer(buf, delimiter=";")
        w.writerow(["Tarih/Saat", "İşlem", "IP Adresi", "MAC Adresi", "Üretici", "Cihaz Adı",
                    "Havuz", "Başlangıç", "Bitiş", "Switch Port", "Switch Kimliği", "Sunucu"])
        fmt_ts = lambda t: datetime.fromtimestamp(t).strftime("%Y-%m-%d %H:%M:%S") if t else ""
        def _csv_safe(v) -> str:
            s = "" if v is None else str(v)
            return ("'" + s) if s and s[0] in ("=", "+", "-", "@", "\t", "\r") else s
        for it in items:
            w.writerow([_csv_safe(x) for x in [
                fmt_ts(it.get("ts")), it.get("action", ""), it.get("ip", ""), it.get("mac", ""),
                lookup_vendor(it.get("mac", "")) if it.get("mac") else "",
                it.get("hostname", ""), it.get("scope", ""),
                fmt_ts(it.get("starts")), fmt_ts(it.get("expires")),
                it.get("circuit_id", ""), it.get("remote_id", ""), it.get("server", ""),
            ]])
        return web.Response(
            text=buf.getvalue(),
            content_type="text/csv",
            charset="utf-8",
            headers={"Content-Disposition": 'attachment; filename="pydhcpd-kira-gecmisi.csv"'},
        )

    async def clear_bad_addresses(req: web.Request) -> web.Response:
        try:
            res = server.clear_bad_addresses(req.query.get("scope") or None)
        except KeyError as e:
            return _err(str(e), 404)
        return web.json_response(res)

    app = web.Application(middlewares=[security_headers, auth])
    app.add_routes([
        web.get("/", index),
        web.get("/logo.png", logo),
        web.get("/healthz", healthz),
        web.get("/readyz", readyz),
        web.get("/metrics", metrics),
        web.get("/api/v1/status", status),
        web.get("/api/v1/stats", stats),
        web.get("/api/v1/scopes", scopes),
        web.post("/api/v1/scopes", scope_create),
        web.get("/api/v1/scopes/{name}", scope_detail),
        web.put("/api/v1/scopes/{name}", scope_update),
        web.delete("/api/v1/scopes/{name}", scope_delete),
        web.post("/api/v1/scopes/{name}/active", scope_active),
        web.post("/api/v1/scopes/{name}/reconcile", scope_reconcile),
        web.post("/api/v1/scopes/{name}/policies", policy_add),
        web.put("/api/v1/scopes/{name}/policies/{pname}", policy_update),
        web.post("/api/v1/scopes/{name}/policies/{pname}/toggle", policy_toggle),
        web.delete("/api/v1/scopes/{name}/policies/{pname}", policy_del),
        web.post("/api/v1/policies/server", server_policy_add),
        web.post("/api/v1/policies/server/{pname}/toggle", server_policy_toggle),
        web.delete("/api/v1/policies/server/{pname}", server_policy_del),
        web.post("/api/v1/scopes/{name}/sccm-pxe", sccm_pxe_setup),
        web.post("/api/v1/superscopes", superscope_add),
        web.delete("/api/v1/superscopes/{name}", superscope_del),
        web.get("/api/v1/scopes/{name}/leases", scope_leases),
        web.get("/api/v1/scopes/{name}/ipmap", scope_ipmap),
        web.get("/api/v1/packets", packets_live),
        web.post("/api/v1/scopes/{name}/reservations", scope_res_add),
        web.put("/api/v1/scopes/{name}/reservations/{mac}", scope_res_update),
        web.post("/api/v1/scopes/{name}/reservations/import-csv", scope_res_import_csv),
        web.delete("/api/v1/scopes/{name}/reservations/{mac}", scope_res_del),
        web.post("/api/v1/security/rogue-scan", security_rogue_scan),
        web.delete("/api/v1/security/ratelimit/{mac}", security_unban_mac),
        web.get("/api/v1/reservations", all_reservations),
        web.get("/api/v1/leases", leases),
        web.delete("/api/v1/leases/bad-addresses", clear_bad_addresses),
        web.get("/api/v1/leases/{ip}", lease_get),
        web.delete("/api/v1/leases/{ip}", lease_delete),
        web.post("/api/v1/leases/{ip}/reserve", lease_to_reservation),
        web.get("/api/v1/history", history_query),
        web.get("/api/v1/history/export", history_export),
        web.get("/api/v1/filters", filters_get),
        web.put("/api/v1/filters", filters_put),
        web.get("/api/v1/options/server", server_options_get),
        web.put("/api/v1/options/server", server_options_put),
        web.put("/api/v1/scopes/{name}/options", scope_options_put),
        web.put("/api/v1/scopes/{name}/reservations/{mac}/options", reservation_options_put),
        web.get("/api/v1/options/definitions", option_definitions),
        web.post("/api/v1/options/definitions", option_definition_add),
        web.get("/api/v1/export/windows-xml", export_windows_xml),
        web.post("/api/v1/import/windows-xml", import_windows_xml),
        web.get("/api/v1/failover", failover_status),
        web.put("/api/v1/failover", failover_configure),
        web.post("/api/v1/failover/partner-down", failover_partner_down),
        web.post("/api/v1/failover/sync", failover_sync),
        web.get("/api/v1/ddns", ddns_status),
        web.put("/api/v1/ddns", ddns_configure),
        web.get("/api/v1/tls", tls_get),
        web.post("/api/v1/tls/upload", tls_upload),
        web.get("/api/v1/server/settings", server_settings_get),
        web.put("/api/v1/server/settings", server_settings_put),
        web.get("/api/v1/backups", backups_list),
        web.post("/api/v1/backups", backups_create),
        web.post("/api/v1/backups/{file}/restore", backup_restore),
        web.get("/api/v1/audit", audit_logs),
        web.get("/api/v1/audit/verify", audit_verify),
        web.get("/api/v1/v6/status", v6_status),
        web.post("/api/v1/v6/scopes", v6_scope_create),
        web.delete("/api/v1/v6/scopes/{name}", v6_scope_delete),
        web.post("/api/v1/v6/scopes/{name}/reservations", v6_res_add),
        web.delete("/api/v1/v6/scopes/{name}/reservations/{duid}", v6_res_del),
        web.get("/api/v1/v6/leases", v6_leases),
        web.delete("/api/v1/v6/leases/{ip}", v6_lease_delete),
        web.post("/api/v1/config/save", config_save),
        web.post("/api/v1/config/reload", config_reload),
        web.get("/api/v1/config/export", config_export),
        web.get("/api/v1/auth/info", auth_info),
        web.post("/api/v1/auth/login", auth_login),
        web.post("/api/v1/auth/logout", auth_logout),
        web.post("/api/v1/auth/change-password", auth_change_password),
        web.post("/api/v1/auth/2fa/setup", auth_2fa_setup),
        web.post("/api/v1/auth/2fa/enable", auth_2fa_enable),
        web.post("/api/v1/auth/2fa/disable", auth_2fa_disable),
        web.get("/api/v1/auth/me", auth_me),
        web.get("/api/v1/users", users_list),
        web.post("/api/v1/users", users_create),
        web.put("/api/v1/users/{username}", users_update),
        web.post("/api/v1/users/{username}/reset-2fa", users_reset_2fa),
        web.post("/api/v1/users/{username}/revoke-sessions", users_revoke_sessions),
        web.delete("/api/v1/users/{username}", users_delete),
        web.get("/api/v1/syslog", syslog_get),
        web.put("/api/v1/syslog", syslog_put),
        web.post("/api/v1/syslog/test", syslog_test),
        web.get("/api/v1/ad", ad_get),
        web.put("/api/v1/ad", ad_put),
        web.post("/api/v1/ad/test", ad_test),
    ])
    return app


class ApiServer:
    def __init__(self, server: "DHCPServer"):
        self.server = server
        self._runner: web.AppRunner | None = None
        self._redir_runner: web.AppRunner | None = None

    async def start(self) -> None:
        cfg = self.server.cfg.api
        self._runner = web.AppRunner(create_app(self.server), access_log=None)
        await self._runner.setup()
        ssl_ctx = None
        if cfg.tls_cert and cfg.tls_key:
            ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ssl_ctx.load_cert_chain(cfg.tls_cert, cfg.tls_key)
        await web.TCPSite(self._runner, cfg.listen, cfg.port, ssl_context=ssl_ctx).start()
        scheme = "https" if ssl_ctx else "http"
        log.info("Web Yönetim Paneli & API: %s://%s:%d/  (API: /api/v1)", scheme, cfg.listen, cfg.port)

        # HTTPS 443 portunda çalışırken HTTP 80 -> HTTPS otomatik yönlendirme
        if ssl_ctx is not None and cfg.port == 443:
            try:
                import re
                _HOST_RE = re.compile(r"^[A-Za-z0-9.\-\[\]:]+$")

                async def _http_to_https(req: web.Request) -> web.Response:
                    raw_host = (req.host or "").split(":")[0].strip()
                    host = raw_host if raw_host and _HOST_RE.match(raw_host) else cfg.listen
                    path = req.raw_path if req.raw_path.startswith("/") and not req.raw_path.startswith("//") else "/"
                    raise web.HTTPMovedPermanently(location=f"https://{host}{path}")

                redir_app = web.Application()
                redir_app.router.add_route("*", "/{tail:.*}", _http_to_https)
                self._redir_runner = web.AppRunner(redir_app, access_log=None)
                await self._redir_runner.setup()
                await web.TCPSite(self._redir_runner, cfg.listen, 80).start()
                log.info("HTTP -> HTTPS otomatik yönlendirme etkin (port 80 -> 443)")
            except OSError as e:
                log.warning("HTTP (80) yönlendirme başlatılamadı (HTTPS 443 çalışmaya devam ediyor): %s", e)
                if self._redir_runner:
                    await self._redir_runner.cleanup()
                    self._redir_runner = None

    async def stop(self) -> None:
        if self._redir_runner:
            await self._redir_runner.cleanup()
            self._redir_runner = None
        if self._runner:
            await self._runner.cleanup()
            self._runner = None
