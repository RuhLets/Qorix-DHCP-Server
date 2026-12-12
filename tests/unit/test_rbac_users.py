"""Yerel kullanıcı girişi ve Rol Tabanlı Erişim Kontrolü (RBAC: admin / operator / viewer) testleri."""
from __future__ import annotations

import asyncio
import unittest

import aiohttp

from pydhcpd.config.schema import parse_config
from pydhcpd.dhcp.engine import DHCPServer

TOKEN = "rbac-test-signing-key-123456"


class RbacAndLoginTests(unittest.TestCase):
    def test_login_and_three_roles_enforcement(self):
        async def run():
            cfg = parse_config({
                "server": {"name": "rbac1", "transport": "udp",
                           "udp": {"listen": "127.0.0.1", "port": 16798, "interface_address": "192.168.140.1"},
                           "database": ":memory:"},
                "logging": {"audit_enabled": False},
                "api": {"enabled": True, "listen": "127.0.0.1", "port": 18098, "token": TOKEN},
                "scopes": [{"name": "LAN", "subnet": "192.168.140.0/24",
                            "ranges": ["192.168.140.10-192.168.140.50"]}],
            })
            srv = DHCPServer(cfg)
            await srv.start()
            base = "http://127.0.0.1:18098"
            try:
                async with aiohttp.ClientSession() as http:
                    # 1) Hatalı parola -> 401
                    async with http.post(f"{base}/api/v1/auth/login", json={"username": "admin", "password": "wrong"}) as r:
                        self.assertEqual(r.status, 401)

                    async def login(u, p):
                        async with http.post(f"{base}/api/v1/auth/login", json={"username": u, "password": p}) as r:
                            self.assertEqual(r.status, 200)
                            return await r.json()

                    adm = await login("admin", "admin123")
                    op = await login("operator", "Operator123!")
                    vw = await login("izleyici", "Izleyici123!")

                    h_adm = {"Authorization": f"Bearer {adm['token']}"}
                    h_op = {"Authorization": f"Bearer {op['token']}"}
                    h_vw = {"Authorization": f"Bearer {vw['token']}"}

                    # 2) İzleyici (viewer): okuyabilir, hiçbir şey değiştiremez
                    async with http.get(f"{base}/api/v1/status", headers=h_vw) as r:
                        self.assertEqual(r.status, 200)
                    async with http.post(f"{base}/api/v1/scopes/LAN/reservations", headers=h_vw,
                                         json={"mac": "aa:bb:cc:00:00:01", "ip": "192.168.140.20"}) as r:
                        self.assertEqual(r.status, 403)
                    async with http.get(f"{base}/api/v1/users", headers=h_vw) as r:
                        self.assertEqual(r.status, 403)

                    # 3) Operatör (operator): sabit IP ekleyip silebilir, ama scope/ayar/kullanıcı değiştiremez
                    async with http.post(f"{base}/api/v1/scopes/LAN/reservations", headers=h_op,
                                         json={"mac": "aa:bb:cc:00:00:02", "ip": "192.168.140.21"}) as r:
                        self.assertEqual(r.status, 201)
                    async with http.delete(f"{base}/api/v1/scopes/LAN", headers=h_op) as r:
                        self.assertEqual(r.status, 403)
                    async with http.put(f"{base}/api/v1/server/settings", headers=h_op, json={"authoritative": False}) as r:
                        self.assertEqual(r.status, 403)

                    # 4) Admin: kullanıcı oluşturabilir, son admin'i silemez
                    async with http.post(f"{base}/api/v1/users", headers=h_adm, json={
                        "username": "mehmet", "display_name": "Mehmet Kaya", "role": "operator", "password": "Password1!"
                    }) as r:
                        self.assertEqual(r.status, 201)
                    async with http.delete(f"{base}/api/v1/users/admin", headers=h_adm) as r:
                        self.assertEqual(r.status, 400)  # son aktif admin silinemez
            finally:
                await srv.stop()

        asyncio.run(run())
