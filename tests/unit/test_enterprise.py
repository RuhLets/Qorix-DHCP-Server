"""Kurumsal özellik testleri: DDNS (Option 81 + DHCID), BOOTP, Runtime CRUD, Reconcile, Backup, Web UI."""
from __future__ import annotations

import asyncio
import tempfile
import unittest
from ipaddress import IPv4Address

import aiohttp

from pydhcpd.config.schema import DdnsSettings, parse_config
from pydhcpd.dhcp.ddns import DdnsManager, build_option81, compute_dhcid, parse_option81
from pydhcpd.dhcp.engine import DHCPServer
from pydhcpd.protocol.packet import BOOTREQUEST, DHCPPacket
from pydhcpd.tools.simulator import dora
from pydhcpd.transport.base import Address, Interface, PacketHandler, Transport

TOKEN = "enterprise-test-token-123456"


class _MemTr(Transport):
    def __init__(self, iface: Interface):
        self.iface = iface
        self.sent: list[tuple[DHCPPacket, Address]] = []

    async def start(self, handler: PacketHandler) -> list[Interface]:
        return [self.iface]

    def send(self, iface: Interface, data: bytes, dest: Address, source: Address | None = None) -> None:
        self.sent.append((DHCPPacket.parse(data), dest))

    async def stop(self) -> None:
        pass


class DdnsAndBootpTests(unittest.TestCase):
    def test_option81_and_dhcid(self):
        raw = build_option81("pc-01.corp.local", server_updated=True, override=True, wire_encode=True)
        parsed = parse_option81(raw)
        self.assertIsNotNone(parsed)
        self.assertTrue(parsed.flag_s)
        self.assertTrue(parsed.flag_e)
        self.assertFalse(parsed.flag_n)
        self.assertEqual(parsed.name, "pc-01.corp.local")

        dhcid1 = compute_dhcid(b"\x01\xaa\xbb\xcc\xdd\xee\xff", "pc-01.corp.local.")
        dhcid2 = compute_dhcid(b"\x01\xaa\xbb\xcc\xdd\xee\x00", "pc-01.corp.local.")
        self.assertNotEqual(dhcid1, dhcid2)

    def test_ddns_decisions(self):
        mgr = DdnsManager(DdnsSettings(enabled=True, zone="corp.local", mode="always"))
        do_upd, fqdn, rep = mgr.decide_update(None, "laptop-1")
        self.assertTrue(do_upd)
        self.assertEqual(fqdn, "laptop-1.corp.local.")
        self.assertIsNone(rep)

        mgr_req = DdnsManager(DdnsSettings(enabled=True, zone="corp.local", mode="on_request"))
        opt81_n = parse_option81(build_option81("pc2.corp.local", server_updated=False))
        do_upd2, _, _ = mgr_req.decide_update(opt81_n, "pc2")
        self.assertFalse(do_upd2)

    def test_bootp_client(self):
        cfg = parse_config({
            "server": {"name": "b1", "interfaces": ["test0"], "database": ":memory:"},
            "logging": {"audit_enabled": False},
            "scopes": [{
                "name": "BOOTP-LAN", "subnet": "192.168.70.0/24",
                "ranges": ["192.168.70.10-192.168.70.20"], "allow_bootp": True,
                "options": {"router": "192.168.70.1"},
            }],
        })
        iface = Interface("test0", IPv4Address("192.168.70.1"))
        tr = _MemTr(iface)
        srv = DHCPServer(cfg, transport=tr)
        srv.interfaces["test0"] = iface
        pkt = DHCPPacket(op=BOOTREQUEST, xid=0x1234, chaddr=bytes.fromhex("112233445566"), options={})
        asyncio.run(srv._handle(pkt.build(), ("0.0.0.0", 68), iface))
        self.assertEqual(len(tr.sent), 1)
        reply = tr.sent[0][0]
        self.assertIsNone(reply.msg_type)  # Saf BOOTP yanıtı
        self.assertEqual(reply.yiaddr, IPv4Address("192.168.70.10"))

    def test_sccm_pxe_bios_and_uefi(self):
        cfg = parse_config({
            "server": {"name": "pxe1", "interfaces": ["test0"], "database": ":memory:"},
            "logging": {"audit_enabled": False},
            "scopes": [{
                "name": "LAN", "subnet": "192.168.75.0/24",
                "ranges": ["192.168.75.10-192.168.75.50"],
                "options": {"router": "192.168.75.1"},
            }],
        })
        iface = Interface("test0", IPv4Address("192.168.75.1"))
        tr = _MemTr(iface)
        srv = DHCPServer(cfg, transport=tr)
        srv.interfaces["test0"] = iface
        srv.configure_sccm_pxe("LAN", "192.168.75.200")

        # 1) UEFI x64 istemci (Option 60 = PXEClient:Arch:00007 + Option 93 = 7, PRL'de 66/67 yok!)
        uefi_pkt = DHCPPacket(op=BOOTREQUEST, xid=1, chaddr=bytes.fromhex("aabbcc000001"),
                              options={53: b"\x01", 55: bytes([1, 3]), 60: b"PXEClient:Arch:00007:UNDI:003016",
                                       93: b"\x00\x07"})
        asyncio.run(srv._handle(uefi_pkt.build(), ("0.0.0.0", 68), iface))
        rep_u = tr.sent[-1][0]
        self.assertEqual(rep_u.siaddr, IPv4Address("192.168.75.200"))
        self.assertEqual(rep_u.file, rb"smsboot\x64\wdsmgfw.efi")
        self.assertEqual(rep_u.options[66], b"192.168.75.200")
        self.assertEqual(rep_u.options[67], rb"smsboot\x64\wdsmgfw.efi")

        # 2) Legacy BIOS istemci (Option 93 = 0)
        bios_pkt = DHCPPacket(op=BOOTREQUEST, xid=2, chaddr=bytes.fromhex("aabbcc000002"),
                              options={53: b"\x01", 60: b"PXEClient:Arch:00000:UNDI:002001", 93: b"\x00\x00"})
        asyncio.run(srv._handle(bios_pkt.build(), ("0.0.0.0", 68), iface))
        rep_b = tr.sent[-1][0]
        self.assertEqual(rep_b.siaddr, IPv4Address("192.168.75.200"))
        self.assertEqual(rep_b.file, rb"smsboot\x64\wdsnbp.com")
        self.assertEqual(rep_b.options[67], rb"smsboot\x64\wdsnbp.com")


class RuntimeCrudAndWebUITests(unittest.TestCase):
    def test_crud_reconcile_backup_and_webui(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = parse_config({
                "server": {
                    "name": "ent1", "transport": "udp",
                    "udp": {"listen": "127.0.0.1", "port": 16780, "interface_address": "192.168.80.1"},
                    "database": f"{tmp}/leases.db", "backup_dir": f"{tmp}/backups",
                },
                "logging": {"audit_enabled": True, "audit_dir": f"{tmp}/audit"},
                "api": {"enabled": True, "listen": "127.0.0.1", "port": 18080, "token": TOKEN},
                "scopes": [{
                    "name": "LAN", "subnet": "192.168.80.0/24",
                    "ranges": ["192.168.80.10-192.168.80.50"],
                    "options": {"router": "192.168.80.1"},
                }],
            })

            async def run():
                srv = DHCPServer(cfg)
                await srv.start()
                hdr = {"Authorization": f"Bearer {TOKEN}"}
                base = "http://127.0.0.1:18080"
                try:
                    async with aiohttp.ClientSession() as sess:
                        # 1) Web UI HTML sunumu
                        async with sess.get(f"{base}/") as r:
                            self.assertEqual(r.status, 200)
                            html = await r.text()
                            self.assertIn("PyDHCPd", html)

                        # 2) Yeni scope ekle (canlı)
                        async with sess.post(f"{base}/api/v1/scopes", headers=hdr, json={
                            "name": "WIFI", "subnet": "192.168.90.0/24",
                            "ranges": ["192.168.90.10-192.168.90.100"],
                            "options": {"router": "192.168.90.1"},
                        }) as r:
                            self.assertEqual(r.status, 201)

                        # 3) Canlı kira al ve rezervasyona dönüştür
                        lease = await asyncio.to_thread(dora, [("127.0.0.1", 16780)], "02:11:22:33:44:55",
                                                        hostname="laptop-x")
                        async with sess.post(f"{base}/api/v1/leases/{lease.ip}/reserve", headers=hdr) as r:
                            self.assertEqual(r.status, 201)

                        # 4) Reconcile
                        async with sess.post(f"{base}/api/v1/scopes/LAN/reconcile", headers=hdr,
                                             json={"fix": True}) as r:
                            self.assertEqual(r.status, 200)
                            rec = await r.json()
                            self.assertEqual(rec["issues"], [])

                        # 5) MAC filtresi canlı güncelle
                        async with sess.put(f"{base}/api/v1/filters", headers=hdr, json={
                            "deny_enabled": True, "deny": ["de:ad:*"]
                        }) as r:
                            self.assertEqual(r.status, 200)
                            self.assertTrue((await r.json())["deny_enabled"])

                        # 6) Online SQLite backup
                        async with sess.post(f"{base}/api/v1/backups", headers=hdr) as r:
                            self.assertEqual(r.status, 201)
                            bk = await r.json()
                            self.assertGreater(bk["size_bytes"], 0)

                        # 7) Audit log API
                        async with sess.get(f"{base}/api/v1/audit?limit=20", headers=hdr) as r:
                            self.assertEqual(r.status, 200)
                            logs = await r.json()
                            self.assertGreaterEqual(len(logs), 2)

                        # 8) Scope Edit (Exclusions, PXE, BOOTP) + Scope Options
                        async with sess.put(f"{base}/api/v1/scopes/LAN", headers=hdr, json={
                            "exclusions": ["192.168.80.10-192.168.80.12"],
                            "allow_bootp": True, "next_server": "192.168.80.5", "boot_file": "pxe.0",
                        }) as r:
                            self.assertEqual(r.status, 200)
                            sc_up = await r.json()
                            self.assertTrue(sc_up["allow_bootp"])
                            self.assertEqual(sc_up["exclusions"], ["192.168.80.10-192.168.80.12"])

                        async with sess.put(f"{base}/api/v1/scopes/LAN/options", headers=hdr, json={
                            "router": "192.168.80.1", "ntp_servers": ["192.168.80.2"]
                        }) as r:
                            self.assertEqual(r.status, 200)

                        # 9) Policy CRUD + Superscope CRUD
                        async with sess.post(f"{base}/api/v1/scopes/LAN/policies", headers=hdr, json={
                            "name": "voip", "conditions": [{"field": "vendor_class", "values": ["Yealink*"]}],
                            "ranges": ["192.168.80.40-192.168.80.50"],
                        }) as r:
                            self.assertEqual(r.status, 201)
                        async with sess.post(f"{base}/api/v1/scopes/LAN/policies/voip/toggle", headers=hdr,
                                             json={"enabled": False}) as r:
                            self.assertEqual(r.status, 200)
                            self.assertFalse((await r.json())["enabled"])
                        async with sess.post(f"{base}/api/v1/superscopes", headers=hdr, json={
                            "name": "KAMPUS", "scopes": ["LAN", "WIFI"]
                        }) as r:
                            self.assertEqual(r.status, 201)

                        # 10) Canlı HA Yapılandır & Bağlantıyı Kes
                        async with sess.put(f"{base}/api/v1/failover", headers=hdr, json={
                            "enabled": True, "name": "live-ha", "mode": "load_balance", "role": "secondary",
                            "peer": "127.0.0.1", "listen": "127.0.0.1", "port": 16499,
                            "shared_secret": "super-secret-ha-123",
                        }) as r:
                            self.assertEqual(r.status, 200)
                            self.assertTrue((await r.json())["enabled"])
                        async with sess.put(f"{base}/api/v1/failover", headers=hdr, json={"enabled": False}) as r:
                            self.assertEqual(r.status, 200)
                            self.assertFalse((await r.json())["enabled"])

                        # 11) Canlı DDNS + Server Settings + Backup Restore + YAML Export
                        async with sess.put(f"{base}/api/v1/ddns", headers=hdr, json={
                            "enabled": True, "server": "192.168.80.10", "zone": "kurum.local", "mode": "always"
                        }) as r:
                            self.assertEqual(r.status, 200)
                            self.assertEqual((await r.json())["zone"], "kurum.local")
                        async with sess.put(f"{base}/api/v1/server/settings", headers=hdr, json={
                            "ping_check_enabled": True, "ping_check_attempts": 2, "authoritative": True
                        }) as r:
                            self.assertEqual(r.status, 200)
                            self.assertTrue((await r.json())["ping_check_enabled"])
                        async with sess.post(f"{base}/api/v1/backups/{bk['file']}/restore", headers=hdr) as r:
                            self.assertEqual(r.status, 200)
                            self.assertGreaterEqual((await r.json())["leases_restored"], 1)
                        async with sess.get(f"{base}/api/v1/config/export", headers=hdr) as r:
                            self.assertEqual(r.status, 200)
                            self.assertIn("kurum.local", await r.text())
                finally:
                    await srv.stop()

            asyncio.run(run())
