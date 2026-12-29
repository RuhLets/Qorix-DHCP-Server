"""Syslog (RFC 5424/3164, UDP/TCP) ve Active Directory oturum/yetkilendirme testleri."""
from __future__ import annotations

import asyncio
import socket
import unittest

import aiohttp

from pydhcpd.auth.ad import AdAuthenticator
from pydhcpd.config.schema import ActiveDirectorySettings, SyslogSettings, parse_config
from pydhcpd.dhcp.engine import DHCPServer
from pydhcpd.observability.syslog_fwd import SyslogForwarder

TOKEN = "ad-syslog-test-token-123456"


class SyslogAndAdTests(unittest.TestCase):
    def test_syslog_udp_rfc5424_live(self):
        rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        rx.bind(("127.0.0.1", 0))
        rx.settimeout(2.0)
        port = rx.getsockname()[1]
        try:
            fwd = SyslogForwarder(SyslogSettings(enabled=True, server="127.0.0.1", port=port,
                                                 protocol="udp", format="rfc5424", facility="local0"), "dhcp-dc1")
            ok = fwd.send(10, "Assign", ip="192.168.10.55", hostname="pc-01", mac="aa:bb:cc:dd:ee:ff", scope="LAN")
            self.assertTrue(ok)
            msg = rx.recvfrom(4096)[0].decode("utf-8")
            self.assertIn("<134>1 ", msg)  # local0(16)*8 + info(6) = 134
            self.assertIn("dhcp-dc1", msg)
            self.assertIn("ip=192.168.10.55", msg)
            self.assertIn('scope="LAN"', msg)
            fwd.close()
        finally:
            rx.close()

    def test_syslog_tcp_rfc3164_live(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        srv.settimeout(2.0)
        port = srv.getsockname()[1]
        try:
            fwd = SyslogForwarder(SyslogSettings(enabled=True, server="127.0.0.1", port=port,
                                                 protocol="tcp", format="rfc3164"), "dhcp-dc2")
            ok = fwd.send(13, "Conflict", ip="192.168.10.99", scope="LAN")
            self.assertTrue(ok)
            conn, _ = srv.accept()
            data = conn.recv(4096).decode("utf-8")
            conn.close()
            self.assertIn("<132>", data)  # local0(16)*8 + warning(4) = 132
            self.assertIn("Conflict", data)
            fwd.close()
        finally:
            srv.close()

    def test_ad_token_and_api_endpoints(self):
        ad = AdAuthenticator(ActiveDirectorySettings(enabled=True, server="dc01.kurum.local",
                                                     domain="kurum.local", session_ttl=3600), TOKEN)
        tok, _ = ad.issue_token("ahmet.yilmaz", "Ahmet Yılmaz", "ad")
        sess = ad.verify_token(tok)
        self.assertIsNotNone(sess)
        self.assertEqual(sess.username, "ahmet.yilmaz")
        self.assertEqual(sess.display_name, "Ahmet Yılmaz")
        self.assertIsNone(ad.verify_token(tok + "tampered"))

        # API üzerinden AD token ile erişim + Syslog/AD canlı yapılandırma testi
        rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        rx.bind(("127.0.0.1", 0))
        rx.settimeout(2.0)
        sl_port = rx.getsockname()[1]

        async def run():
            cfg = parse_config({
                "server": {"name": "s1", "transport": "udp",
                           "udp": {"listen": "127.0.0.1", "port": 16795, "interface_address": "192.168.130.1"},
                           "database": ":memory:"},
                "logging": {"audit_enabled": False},
                "api": {"enabled": True, "listen": "127.0.0.1", "port": 18095, "token": TOKEN},
                "scopes": [{"name": "LAN", "subnet": "192.168.130.0/24",
                            "ranges": ["192.168.130.10-192.168.130.20"]}],
            })
            server = DHCPServer(cfg)
            await server.start()
            ad_hdr = {"Authorization": f"Bearer {tok}"}
            base = "http://127.0.0.1:18095"
            try:
                async with aiohttp.ClientSession() as http:
                    # AD oturum token'ı ile korumalı endpoint'e erişim
                    async with http.get(f"{base}/api/v1/auth/me", headers=ad_hdr) as r:
                        self.assertEqual(r.status, 200)
                        me = await r.json()
                        self.assertEqual(me["username"], "ahmet.yilmaz")

                    # Canlı Syslog yapılandırma + test gönderimi
                    async with http.put(f"{base}/api/v1/syslog", headers=ad_hdr, json={
                        "enabled": True, "server": "127.0.0.1", "port": sl_port, "protocol": "udp"
                    }) as r:
                        self.assertEqual(r.status, 200)
                    async with http.post(f"{base}/api/v1/syslog/test", headers=ad_hdr) as r:
                        self.assertEqual(r.status, 200)
                    pkts = []
                    for _ in range(5):
                        pkts.append(rx.recvfrom(4096)[0].decode("utf-8"))
                        if "Syslog Test Message" in pkts[-1]:
                            break
                    self.assertTrue(any("Syslog Test Message" in p for p in pkts), pkts)

                    # Canlı AD yapılandırma & form override ile /ad/test tanı mesajı
                    async with http.put(f"{base}/api/v1/ad", headers=ad_hdr, json={
                        "enabled": True, "server": "dc01.kurum.local", "port": 636, "use_ssl": True,
                        "domain": "kurum.local", "admin_group": "CN=DHCP Administrators,CN=Users,DC=kurum,DC=local"
                    }) as r:
                        self.assertEqual(r.status, 200)
                        self.assertTrue((await r.json())["use_ssl"])

                    # Hem use_ssl hem start_tls aynı anda seçilemez -> 400
                    async with http.put(f"{base}/api/v1/ad", headers=ad_hdr, json={
                        "enabled": True, "server": "127.0.0.1", "use_ssl": True, "start_tls": True,
                    }) as r:
                        self.assertEqual(r.status, 400)

                    # Bağlantı hatasında 502 hem message hem error alanı döndürmeli (HTTP 502 maskelemesi yok)
                    async with http.post(f"{base}/api/v1/ad/test", headers=ad_hdr, json={
                        "server": "127.0.0.1", "port": 19389, "use_ssl": False, "start_tls": False,
                    }) as r:
                        self.assertEqual(r.status, 502)
                        td = await r.json()
                        self.assertFalse(td["ok"])
                        self.assertEqual(td["error"], td["message"])
                        self.assertIn("ulaşılamadı", td["error"])

                    self.assertEqual(ad._bind_identity("svc"), ("svc@kurum.local", "svc"))
                    self.assertEqual(ad._bind_identity("CN=svc,DC=kurum,DC=local"),
                                     ("CN=svc,DC=kurum,DC=local", "CN=svc,DC=kurum,DC=local"))
            finally:
                await server.stop()
                rx.close()

        asyncio.run(run())
