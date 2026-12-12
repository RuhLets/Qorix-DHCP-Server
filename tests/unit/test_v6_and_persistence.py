"""Atomik YAML kalıcılık, kesintisiz reload ve DHCPv6 (RFC 8415) testleri."""
from __future__ import annotations

import asyncio
import tempfile
import unittest
from pathlib import Path

import aiohttp

from pydhcpd.config import load_config, parse_config, save_config
from pydhcpd.dhcp.engine import DHCPServer
from pydhcpd.protocol.packet_v6 import IANA, OPT6_CLIENTID, OPT6_IA_NA, V6_SOLICIT, DHCPv6Packet
from pydhcpd.tools.simulator import sar_v6

TOKEN = "v6-persist-test-token-123456"


class PersistenceAndDhcpv6Tests(unittest.TestCase):
    def test_packet_v6_roundtrip(self):
        cid = bytes.fromhex("000100012a3b4c5d021122334455")
        pkt = DHCPv6Packet(V6_SOLICIT, 0xabcdef, [(OPT6_CLIENTID, cid), (OPT6_IA_NA, IANA(42).build())])
        parsed = DHCPv6Packet.parse(pkt.build())
        self.assertEqual(parsed.msg_type, V6_SOLICIT)
        self.assertEqual(parsed.txid, 0xabcdef)
        self.assertEqual(parsed.client_id, cid)
        self.assertEqual(parsed.ia_nas[0].iaid, 42)

    def test_atomic_yaml_persistence_and_live_v6(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "pydhcpd.yaml"
            raw = {
                "server": {
                    "name": "dual1", "transport": "udp",
                    "udp": {"listen": "127.0.0.1", "port": 16790, "interface_address": "192.168.120.1"},
                    "database": f"{tmp}/leases.db", "backup_dir": f"{tmp}/backups",
                },
                "logging": {"audit_enabled": False},
                "api": {"enabled": True, "listen": "127.0.0.1", "port": 18090, "token": TOKEN},
                "scopes": [{
                    "name": "LAN", "subnet": "192.168.120.0/24",
                    "ranges": ["192.168.120.10-192.168.120.50"],
                    "options": {"router": "192.168.120.1"},
                }],
                "dhcpv6": {"enabled": True, "listen": "::1", "port": 15470, "reply_to_source": True},
                "scopes_v6": [{
                    "name": "V6-LAN", "prefix": "fd00:99::/64",
                    "ranges": ["fd00:99::10-fd00:99::50"],
                    "dns_servers": ["fd00:99::1"], "domain_search": ["corp.local"],
                }],
            }
            cfg = parse_config(raw, str(cfg_path))
            save_config(cfg)
            self.assertTrue(cfg_path.exists())

            async def run():
                srv = DHCPServer(load_config(str(cfg_path)))
                await srv.start()
                hdr = {"Authorization": f"Bearer {TOKEN}"}
                base = "http://127.0.0.1:18090"
                try:
                    # 1) Gerçek IPv6 UDP üzerinden Solicit -> Advertise -> Request -> Reply
                    res6 = await asyncio.to_thread(sar_v6, "::1", 15470)
                    self.assertEqual(res6["ip"], "fd00:99::10")

                    async with aiohttp.ClientSession() as sess:
                        # 2) API'den yeni IPv6 scope ekle -> YAML'a otomatik yazılmalı
                        async with sess.post(f"{base}/api/v1/v6/scopes", headers=hdr, json={
                            "name": "V6-DMZ", "prefix": "fd00:88::/64",
                            "ranges": ["fd00:88::10-fd00:88::20"],
                        }) as r:
                            self.assertEqual(r.status, 201)

                        # 3) Diskten tekrar yükle -> V6-DMZ kalıcı olmalı ve .bak oluşmalı
                        reloaded = load_config(str(cfg_path))
                        self.assertIn("V6-DMZ", [s.name for s in reloaded.scopes_v6])
                        self.assertTrue(Path(str(cfg_path) + ".bak").exists())

                        # 4) Kesintisiz reload API
                        async with sess.post(f"{base}/api/v1/config/reload", headers=hdr) as r:
                            self.assertEqual(r.status, 200)
                            body = await r.json()
                            self.assertEqual(body["scopes_v6"], 2)

                        # 5) IPv6 kira API'de görünmeli
                        async with sess.get(f"{base}/api/v1/v6/leases", headers=hdr) as r:
                            leases6 = await r.json()
                            self.assertEqual(len(leases6), 1)
                            self.assertEqual(leases6[0]["ip"], "fd00:99::10")
                finally:
                    await srv.stop()

            asyncio.run(run())
