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

    def test_password_policy_2fa_idle_logout_and_audit_chain(self):
        import csv
        import tempfile
        from pathlib import Path
        from pydhcpd.auth.users import totp_code
        from pydhcpd.observability.audit import AuditLog

        async def run():
            with tempfile.TemporaryDirectory() as tmp:
                cfg = parse_config({
                    "server": {"name": "sec1", "transport": "udp",
                               "udp": {"listen": "127.0.0.1", "port": 16799, "interface_address": "192.168.141.1"},
                               "database": str(Path(tmp) / "leases.db")},
                    "logging": {"audit_enabled": True, "audit_dir": tmp},
                    "api": {"enabled": True, "listen": "127.0.0.1", "port": 18099, "token": TOKEN},
                    "scopes": [{"name": "LAN", "subnet": "192.168.141.0/24",
                                "ranges": ["192.168.141.10-192.168.141.50"]}],
                })
                srv = DHCPServer(cfg)
                await srv.start()
                base = "http://127.0.0.1:18099"
                try:
                    async with aiohttp.ClientSession() as http:
                        # 1) İlk girişte varsayılan admin parolası must_change_password=True döner
                        async with http.post(f"{base}/api/v1/auth/login",
                                             json={"username": "admin", "password": "admin123"}) as r:
                            self.assertEqual(r.status, 200)
                            adm = await r.json()
                            self.assertTrue(adm["must_change_password"])
                        h_adm = {"Authorization": f"Bearer {adm['token']}"}

                        # Zayıf parola ile kullanıcı oluşturma reddedilir (400)
                        async with http.post(f"{base}/api/v1/users", headers=h_adm, json={
                            "username": "zayif", "display_name": "Zayif", "role": "viewer", "password": "123456"
                        }) as r:
                            self.assertEqual(r.status, 400)

                        # Karmaşık parola + must_change_pw=True ile kullanıcı oluştur
                        async with http.post(f"{base}/api/v1/users", headers=h_adm, json={
                            "username": "ayse", "display_name": "Ayşe", "role": "operator",
                            "password": "IlkParola!1", "must_change_pw": True,
                        }) as r:
                            self.assertEqual(r.status, 201)

                        async with http.post(f"{base}/api/v1/auth/login",
                                             json={"username": "ayse", "password": "IlkParola!1"}) as r:
                            self.assertEqual(r.status, 200)
                            ayse_login = await r.json()
                            self.assertTrue(ayse_login["must_change_password"])
                        h_ayse = {"Authorization": f"Bearer {ayse_login['token']}"}

                        # Operatör kendi zayıf parolasını veya eski parolasını tekrar kullanamaz
                        async with http.post(f"{base}/api/v1/auth/change-password", headers=h_ayse, json={
                            "old_password": "IlkParola!1", "new_password": "kisa"
                        }) as r:
                            self.assertEqual(r.status, 400)
                        async with http.post(f"{base}/api/v1/auth/change-password", headers=h_ayse, json={
                            "old_password": "IlkParola!1", "new_password": "IlkParola!1"
                        }) as r:
                            self.assertEqual(r.status, 400)

                        # Güçlü yeni parola kabul edilir, yeni token döner ve eski token geçersizleşir
                        async with http.post(f"{base}/api/v1/auth/change-password", headers=h_ayse, json={
                            "old_password": "IlkParola!1", "new_password": "YeniParola!2"
                        }) as r:
                            self.assertEqual(r.status, 200)
                            chg = await r.json()
                            self.assertFalse(chg["must_change_password"])
                            self.assertIn("token", chg)
                        async with http.get(f"{base}/api/v1/auth/me", headers=h_ayse) as r:
                            self.assertEqual(r.status, 401)
                        h_ayse = {"Authorization": f"Bearer {chg['token']}"}

                        # 2) TOTP 2FA kurulumu + 2 adımlı giriş
                        async with http.post(f"{base}/api/v1/auth/2fa/setup", headers=h_ayse) as r:
                            self.assertEqual(r.status, 200)
                            setup_data = await r.json()
                        code = totp_code(setup_data["secret"])
                        async with http.post(f"{base}/api/v1/auth/2fa/enable", headers=h_ayse,
                                             json={"code": code}) as r:
                            self.assertEqual(r.status, 200)

                        # 2FA etkin kullanıcı şifreyle girince mfa_required=True almalı
                        async with http.post(f"{base}/api/v1/auth/login",
                                             json={"username": "ayse", "password": "YeniParola!2"}) as r:
                            self.assertEqual(r.status, 200)
                            step1 = await r.json()
                            self.assertTrue(step1["mfa_required"])
                            self.assertNotIn("token", step1)

                        # Hatalı TOTP -> 401
                        async with http.post(f"{base}/api/v1/auth/login", json={
                            "mfa_token": step1["mfa_token"], "totp_code": "000000"
                        }) as r:
                            self.assertEqual(r.status, 401)

                        # Doğru TOTP -> 200 ve yeni oturum tokenı
                        async with http.post(f"{base}/api/v1/auth/login", json={
                            "mfa_token": step1["mfa_token"], "totp_code": totp_code(setup_data["secret"])
                        }) as r:
                            self.assertEqual(r.status, 200)
                            step2 = await r.json()
                            self.assertTrue(step2["totp_enabled"])
                        h_ayse2 = {"Authorization": f"Bearer {step2['token']}"}

                        # Yönetici 2FA sıfırlayabilir + kullanıcı oturumlarını kapatabilir
                        async with http.post(f"{base}/api/v1/users/ayse/reset-2fa", headers=h_adm) as r:
                            self.assertEqual(r.status, 200)
                        async with http.post(f"{base}/api/v1/users/ayse/revoke-sessions", headers=h_adm) as r:
                            self.assertEqual(r.status, 200)
                        async with http.get(f"{base}/api/v1/auth/me", headers=h_ayse2) as r:
                            self.assertEqual(r.status, 401)

                        # 3) Sunucu tarafı logout ve X-Bg-Poll hareketsizlik zaman aşımı
                        async with http.post(f"{base}/api/v1/auth/login",
                                             json={"username": "izleyici", "password": "Izleyici123!"}) as r:
                            vw = await r.json()
                        h_vw = {"Authorization": f"Bearer {vw['token']}"}
                        async with http.post(f"{base}/api/v1/auth/logout", headers=h_vw) as r:
                            self.assertEqual(r.status, 200)
                        async with http.get(f"{base}/api/v1/auth/me", headers=h_vw) as r:
                            self.assertEqual(r.status, 401)

                        # X-Bg-Poll idle timeout doğrulaması (arka plan yenilemesi süreyi sıfırlamaz)
                        srv.users.idle_timeout_sec = 1
                        try:
                            async with http.post(f"{base}/api/v1/auth/login",
                                                 json={"username": "operator", "password": "Operator123!"}) as r:
                                op_tok = (await r.json())["token"]
                            h_op_bg = {"Authorization": f"Bearer {op_tok}", "X-Bg-Poll": "1"}
                            await asyncio.sleep(0.4)
                            async with http.get(f"{base}/api/v1/status", headers=h_op_bg) as r:
                                self.assertEqual(r.status, 200)
                            await asyncio.sleep(0.75)
                            async with http.get(f"{base}/api/v1/status", headers=h_op_bg) as r:
                                self.assertEqual(r.status, 401)
                        finally:
                            srv.users.idle_timeout_sec = 900

                        # 4) Denetim kaydı SHA-256 hash zinciri doğrulaması & yeniden başlatma devamlılığı
                        async with http.get(f"{base}/api/v1/audit/verify", headers=h_adm) as r:
                            self.assertEqual(r.status, 200)
                            ver = await r.json()
                            self.assertTrue(ver["ok"], ver)
                            self.assertGreater(ver["verified_rows"], 0)
                finally:
                    await srv.stop()

                # Yeniden açılan AuditLog mevcut zinciri bozmadan devam eder, kurcalama tespit edilir
                log2 = AuditLog(tmp)
                log2.log(52, ip="10.0.0.1", hostname="admin", description="Yeniden Başlatma Sonrası")
                log2.close()
                res_ok = log2.verify_integrity()
                self.assertTrue(res_ok["ok"], res_ok)

                log_file = next(Path(tmp).glob("DhcpSrvLog-*.log"))
                with open(log_file, "r", encoding="utf-8", newline="") as fh:
                    rows = list(csv.reader(fh))
                rows[-1][3] = "DEĞİŞTİRİLMİŞ KAYIT"
                with open(log_file, "w", encoding="utf-8", newline="") as fh:
                    csv.writer(fh).writerows(rows)
                res_bad = log2.verify_integrity()
                self.assertFalse(res_bad["ok"])
                self.assertGreaterEqual(len(res_bad["errors"]), 1)

        asyncio.run(run())
