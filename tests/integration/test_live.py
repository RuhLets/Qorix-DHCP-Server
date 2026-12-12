"""Gerçek UDP + HTTP API + 2 düğümlü HA Failover entegrasyon testleri."""
from __future__ import annotations

import asyncio
import unittest
from ipaddress import IPv4Address

import aiohttp

from pydhcpd.config.schema import parse_config
from pydhcpd.dhcp.engine import DHCPServer
from pydhcpd.ha.failover import FOState
from pydhcpd.tools.simulator import dora

TOKEN = "test-api-token-1234567890"


def _dev_cfg(name: str, udp_port: int, api_port: int, iface_ip: str = "192.168.100.1",
             failover: dict | None = None) -> dict:
    return {
        "server": {
            "name": name,
            "transport": "udp",
            "udp": {"listen": "127.0.0.1", "port": udp_port, "interface_address": iface_ip},
            "database": ":memory:",
        },
        "logging": {"audit_enabled": False},
        "api": {"enabled": True, "listen": "127.0.0.1", "port": api_port, "token": TOKEN},
        "server_options": {"dns_servers": ["192.168.100.10"], "domain_name": "corp.local"},
        "scopes": [
            {
                "name": "LAN",
                "subnet": "192.168.100.0/24",
                "ranges": ["192.168.100.50-192.168.100.200"],
                "exclusions": ["192.168.100.50-192.168.100.55"],
                "lease_time": "1h",
                "options": {"router": "192.168.100.1"},
                "reservations": [{"mac": "aa:bb:cc:00:00:01", "ip": "192.168.100.10", "hostname": "printer-1"}],
                "policies": [{
                    "name": "voip",
                    "conditions": [{"field": "vendor_class", "values": ["Yealink*"]}],
                    "ranges": ["192.168.100.190-192.168.100.200"],
                    "lease_time": "2h",
                }],
            },
            {
                "name": "BRANCH",
                "subnet": "10.50.0.0/24",
                "ranges": ["10.50.0.10-10.50.0.100"],
                "options": {"router": "10.50.0.1"},
            },
        ],
        "failover": failover or {"enabled": False},
    }


class LiveServerIntegrationTests(unittest.TestCase):
    def test_single_node_udp_and_api(self):
        async def run():
            srv = DHCPServer(parse_config(_dev_cfg("node1", 16767, 18067)))
            await srv.start()
            try:
                # 1) Normal DORA + renew
                r1 = await asyncio.to_thread(dora, [("127.0.0.1", 16767)], "02:aa:bb:cc:dd:01",
                                             hostname="pc-1", renew=True)
                self.assertEqual(r1.ip, IPv4Address("192.168.100.56"))
                self.assertEqual(r1.options["router"], ["192.168.100.1"])
                self.assertEqual(r1.options["domain_name"], "corp.local")

                # 2) Reservation
                r2 = await asyncio.to_thread(dora, [("127.0.0.1", 16767)], "aa:bb:cc:00:00:01")
                self.assertEqual(r2.ip, IPv4Address("192.168.100.10"))

                # 3) Policy (vendor_class = Yealink)
                r3 = await asyncio.to_thread(dora, [("127.0.0.1", 16767)], "02:aa:bb:cc:dd:03",
                                             vendor_class="Yealink SIP-T46S")
                self.assertEqual(r3.ip, IPv4Address("192.168.100.190"))
                self.assertEqual(r3.lease_time, 7200)

                # 4) Relay (BRANCH scope)
                r4 = await asyncio.to_thread(dora, [("127.0.0.1", 16767)], "02:aa:bb:cc:dd:04",
                                             giaddr="10.50.0.1")
                self.assertEqual(r4.ip, IPv4Address("10.50.0.10"))

                # 5) Health, readiness, metrics, REST API
                hdr = {"Authorization": f"Bearer {TOKEN}"}
                async with aiohttp.ClientSession() as sess:
                    async with sess.get("http://127.0.0.1:18067/healthz") as resp:
                        self.assertEqual(resp.status, 200)
                    async with sess.get("http://127.0.0.1:18067/readyz") as resp:
                        self.assertEqual(resp.status, 200)
                    async with sess.get("http://127.0.0.1:18067/api/v1/status") as resp:
                        self.assertEqual(resp.status, 401)  # auth olmadan reddedilmeli
                    async with sess.get("http://127.0.0.1:18067/metrics", headers=hdr) as resp:
                        self.assertEqual(resp.status, 200)
                        body = await resp.text()
                        self.assertIn("pydhcpd_packets_total", body)
                        self.assertIn('scope="LAN"', body)
                    async with sess.get("http://127.0.0.1:18067/api/v1/leases", headers=hdr) as resp:
                        leases = await resp.json()
                        self.assertEqual(len(leases), 4)
                    async with sess.delete("http://127.0.0.1:18067/api/v1/leases/192.168.100.56", headers=hdr) as resp:
                        self.assertEqual(resp.status, 200)
                    self.assertIsNone(srv.store.get("192.168.100.56"))
            finally:
                await srv.stop()

        asyncio.run(run())

    def test_two_node_ha_failover_sync_and_takeover(self):
        async def run():
            sec = DHCPServer(parse_config(_dev_cfg("dhcp2", 16772, 18072, iface_ip="192.168.100.2", failover={
                "enabled": True, "name": "ha-test", "mode": "load_balance", "role": "secondary",
                "peer": "127.0.0.1", "listen": "127.0.0.1", "port": 16470,
                "shared_secret": "ha-secret-key-999", "load_balance_percent": 50,
                "mclt": 60, "heartbeat_interval": 1,
            })))
            pri = DHCPServer(parse_config(_dev_cfg("dhcp1", 16771, 18071, iface_ip="192.168.100.1", failover={
                "enabled": True, "name": "ha-test", "mode": "load_balance", "role": "primary",
                "peer": "127.0.0.1", "port": 16470,
                "shared_secret": "ha-secret-key-999", "load_balance_percent": 50,
                "mclt": 60, "heartbeat_interval": 1,
            })))
            await sec.start()
            await pri.start()
            try:
                # 1) İki sunucu da NORMAL durumuna gelene kadar bekle
                for _ in range(50):
                    if pri.failover.state == FOState.NORMAL and sec.failover.state == FOState.NORMAL:
                        break
                    await asyncio.sleep(0.1)
                self.assertEqual(pri.failover.state, FOState.NORMAL)
                self.assertEqual(sec.failover.state, FOState.NORMAL)

                # 2) 12 istemciyi her iki sunucuya birden gönder (broadcast simülasyonu)
                targets = [("127.0.0.1", 16771), ("127.0.0.1", 16772)]
                served_by = set()
                ips = set()
                for i in range(1, 13):
                    r = await asyncio.to_thread(dora, targets, f"02:fa:11:00:00:{i:02x}",
                                                hostname=f"ha-pc-{i}")
                    served_by.add(r.server_addr[1])
                    ips.add(str(r.ip))
                self.assertEqual(len(ips), 12)       # çakışan IP yok
                self.assertEqual(len(served_by), 2)  # her iki sunucu da yük aldı

                # 3) Kısa süre sonra her iki veritabanında da 12 aktif kira olmalı (replikasyon)
                await asyncio.sleep(0.3)
                self.assertEqual(len(pri.store.all(state="active")), 12)
                self.assertEqual(len(sec.store.all(state="active")), 12)

                # 3b) Primary'den kira sil -> Secondary'den de silinmeli; scope sil -> ikisinden de silinmeli
                hdr = {"Authorization": f"Bearer {TOKEN}"}
                sample_ip = next(iter(ips))
                async with aiohttp.ClientSession() as sess:
                    async with sess.delete(f"http://127.0.0.1:18071/api/v1/leases/{sample_ip}", headers=hdr) as r:
                        self.assertEqual(r.status, 200)
                    async with sess.delete("http://127.0.0.1:18071/api/v1/scopes/BRANCH", headers=hdr) as r:
                        self.assertEqual(r.status, 200)
                await asyncio.sleep(0.25)
                self.assertIsNone(sec.store.get(sample_ip))
                self.assertIsNone(sec.scopes.get("BRANCH"))

                # 4) Primary'yi düşür -> secondary COMM_INTERRUPTED olur -> API ile PARTNER_DOWN'a al
                await pri.stop()
                for _ in range(50):
                    if sec.failover.state == FOState.COMM_INTERRUPTED:
                        break
                    await asyncio.sleep(0.1)
                self.assertEqual(sec.failover.state, FOState.COMM_INTERRUPTED)

                hdr = {"Authorization": f"Bearer {TOKEN}"}
                async with aiohttp.ClientSession() as sess:
                    async with sess.post("http://127.0.0.1:18072/api/v1/failover/partner-down",
                                         headers=hdr) as resp:
                        self.assertEqual(resp.status, 200)
                self.assertEqual(sec.failover.state, FOState.PARTNER_DOWN)

                # 5) Partner Down modunda secondary TÜM yeni istemcilere hizmet vermeli (MCLT ile sınırlı)
                for i in range(20, 26):
                    r = await asyncio.to_thread(dora, [("127.0.0.1", 16772)], f"02:fa:11:00:00:{i:02x}")
                    self.assertEqual(r.lease_time, 60)  # MCLT = 60s
            finally:
                if pri.running:
                    await pri.stop()
                await sec.stop()

        asyncio.run(run())
