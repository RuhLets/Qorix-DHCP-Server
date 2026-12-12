"""Birim testleri:  pytest tests/unit -v"""
from __future__ import annotations

import asyncio
import time
import unittest
from ipaddress import IPv4Address

from pydhcpd.config.schema import ConfigError, parse_config, parse_duration
from pydhcpd.dhcp.allocator import Allocator
from pydhcpd.dhcp.engine import DHCPServer
from pydhcpd.dhcp.policies import ClientInfo
from pydhcpd.dhcp.scope import Scope
from pydhcpd.ha.failover import _HASH_TABLE, FailoverManager, FOState
from pydhcpd.protocol import options as opt
from pydhcpd.protocol.packet import DHCPACK, DHCPNAK, DHCPOFFER, DHCPPacket, OPT_RELAY_AGENT
from pydhcpd.storage import LeaseStore
from pydhcpd.transport.base import Address, Interface, PacketHandler, Transport

MAC1 = bytes.fromhex("aabbccddeeff")
MAC2 = bytes.fromhex("001122334455")
SRV = IPv4Address("192.168.50.1")


def base_raw(**over) -> dict:
    raw = {
        "server": {"name": "t1", "interfaces": ["test0"], "database": ":memory:"},
        "logging": {"audit_enabled": False},
        "server_options": {"dns_servers": ["192.168.50.1"], "domain_name": "test.local"},
        "scopes": [{
            "name": "LAN", "subnet": "192.168.50.0/24",
            "ranges": ["192.168.50.10-192.168.50.20"],
            "exclusions": ["192.168.50.10-192.168.50.11"],
            "lease_time": "1h",
            "options": {"router": "192.168.50.1"},
            "reservations": [{"mac": "00:11:22:33:44:55", "ip": "192.168.50.100"}],
            "policies": [{"name": "hp", "conditions": [{"field": "vendor_class", "values": ["HP*"]}],
                          "ranges": ["192.168.50.19-192.168.50.20"], "lease_time": "2h"}],
        }],
    }
    raw.update(over)
    return raw


class MemoryTransport(Transport):
    def __init__(self, iface: Interface):
        self.iface = iface
        self.sent: list[tuple[DHCPPacket, Address]] = []

    async def start(self, handler: PacketHandler) -> list[Interface]:
        return [self.iface]

    def send(self, iface: Interface, data: bytes, dest: Address, source: Address | None = None) -> None:
        self.sent.append((DHCPPacket.parse(data), dest))

    async def stop(self) -> None:
        pass


class PacketTests(unittest.TestCase):
    def test_roundtrip_and_long_option(self):
        p = DHCPPacket(xid=0xdeadbeef, chaddr=MAC1, options={53: b"\x01", 224: b"x" * 600})
        q = DHCPPacket.parse(p.build())
        self.assertEqual(q.xid, 0xdeadbeef)
        self.assertEqual(q.mac, "aa:bb:cc:dd:ee:ff")
        self.assertEqual(q.options[224], b"x" * 600)

    def test_option_encoding(self):
        self.assertEqual(opt.encode_option(121, ["10.0.0.0/8 via 192.168.1.1"]), bytes([8, 10, 192, 168, 1, 1]))
        self.assertEqual(opt.encode_option(119, ["a.com"]), b"\x01a\x03com\x00")
        self.assertEqual(opt.encode_option(3, ["1.2.3.4", "5.6.7.8"]), bytes([1, 2, 3, 4, 5, 6, 7, 8]))

    def test_duration(self):
        self.assertEqual(parse_duration("1d12h"), 129600)
        self.assertEqual(parse_duration(60), 60)
        with self.assertRaises(ConfigError):
            parse_duration("abc")


class ConfigTests(unittest.TestCase):
    def test_overlap_rejected(self):
        raw = base_raw()
        raw["scopes"].append(dict(raw["scopes"][0], name="X", subnet="192.168.50.0/25",
                                  ranges=["192.168.50.10-192.168.50.20"], reservations=[], policies=[]))
        with self.assertRaises(ConfigError):
            parse_config(raw)

    def test_reserved_option_rejected(self):
        raw = base_raw()
        raw["scopes"][0]["options"] = {"lease_time": 100}
        with self.assertRaises(ConfigError):
            parse_config(raw)


class AllocatorTests(unittest.TestCase):
    def setUp(self):
        self.cfg = parse_config(base_raw())
        self.scope = Scope(self.cfg.scopes[0])
        self.store = LeaseStore(":memory:")
        self.alloc = Allocator(self.store, None, 3600)

    def run_alloc(self, mac, requested=None, policy=None, f=None):
        return asyncio.run(self.alloc.allocate(self.scope, mac, mac, requested, policy, f))

    def test_skips_exclusions_and_policy_ranges(self):
        self.assertEqual(self.run_alloc("m1"), IPv4Address("192.168.50.12"))

    def test_reservation(self):
        self.assertEqual(self.run_alloc("00:11:22:33:44:55"), IPv4Address("192.168.50.100"))

    def test_policy_range(self):
        pol = self.scope.select_policy(ClientInfo(vendor_class="HP LaserJet"))
        self.assertIsNotNone(pol)
        self.assertEqual(self.run_alloc("m2", policy=pol), IPv4Address("192.168.50.19"))

    def test_requested_and_filter(self):
        self.assertEqual(self.run_alloc("m3", IPv4Address("192.168.50.15")), IPv4Address("192.168.50.15"))
        ip = self.run_alloc("m4", f=lambda i: i % 2 == 1)
        self.assertEqual(int(ip) % 2, 1)


class FailoverTests(unittest.TestCase):
    def test_hash_table_is_permutation(self):
        self.assertEqual(sorted(_HASH_TABLE), list(range(256)))

    def _mgr(self, role, mode="load_balance"):
        raw = base_raw(failover={"enabled": True, "role": role, "mode": mode, "peer": "127.0.0.1",
                                 "shared_secret": "secret123"})
        cfg = parse_config(raw)
        m = FailoverManager(cfg.failover, LeaseStore(":memory:"), role)
        m.state = FOState.NORMAL
        return m

    def test_load_balance_complementary(self):
        p, s = self._mgr("primary"), self._mgr("secondary")
        served_p = 0
        for i in range(1000):
            key = i.to_bytes(6, "big")
            self.assertNotEqual(p.should_serve(key, "LAN"), s.should_serve(key, "LAN"))
            served_p += p.should_serve(key, "LAN")
            self.assertNotEqual(p.can_allocate("LAN", i), s.can_allocate("LAN", i))
        self.assertTrue(350 < served_p < 650, served_p)

    def test_hot_standby(self):
        p, s = self._mgr("primary", "hot_standby"), self._mgr("secondary", "hot_standby")
        self.assertTrue(p.should_serve(b"x", "LAN"))
        self.assertFalse(s.should_serve(b"x", "LAN"))
        s.state = FOState.COMM_INTERRUPTED
        self.assertTrue(s.should_serve(b"x", "LAN"))
        self.assertEqual(sum(s.can_allocate("LAN", i) for i in range(1000)), 50)

    def test_hmac(self):
        p, s = self._mgr("primary"), self._mgr("secondary")
        msg = s._decode(p._encode("lease", {"ip": "1.2.3.4"}))
        self.assertEqual(msg["body"]["ip"], "1.2.3.4")
        s._secret = b"wrong-secret"
        self.assertIsNone(s._decode(p._encode("lease", {})))


class EngineTests(unittest.TestCase):
    def setUp(self):
        self.iface = Interface("test0", SRV)
        self.tr = MemoryTransport(self.iface)
        self.srv = DHCPServer(parse_config(base_raw()), transport=self.tr)
        self.srv.interfaces["test0"] = self.iface

    def send(self, pkt: DHCPPacket):
        n = len(self.tr.sent)
        asyncio.run(self.srv._handle(pkt.build(), ("0.0.0.0", 68), self.iface))
        return self.tr.sent[n:]

    def test_dora_renew_release(self):
        out = self.send(DHCPPacket(xid=1, chaddr=MAC1, options={53: b"\x01", 55: bytes([1, 3, 6, 15])}))
        offer, dst = out[0]
        self.assertEqual(offer.msg_type, DHCPOFFER)
        self.assertEqual(dst, ("255.255.255.255", 68))
        ip = offer.yiaddr
        self.assertEqual(ip, IPv4Address("192.168.50.12"))
        self.assertEqual(opt.decode_option(3, offer.options[3]), ["192.168.50.1"])
        self.assertEqual(opt.decode_option(15, offer.options[15]), "test.local")

        out = self.send(DHCPPacket(xid=2, chaddr=MAC1, options={53: b"\x03", 50: ip.packed, 54: SRV.packed}))
        ack, _ = out[0]
        self.assertEqual(ack.msg_type, DHCPACK)
        self.assertEqual(ack.yiaddr, ip)
        self.assertEqual(self.srv.store.get(str(ip)).state, "active")

        out = self.send(DHCPPacket(xid=3, chaddr=MAC1, ciaddr=ip, options={53: b"\x03"}))
        ack, dst = out[0]
        self.assertEqual(ack.msg_type, DHCPACK)
        self.assertEqual(dst, (str(ip), 68))

        self.send(DHCPPacket(xid=4, chaddr=MAC1, ciaddr=ip, options={53: b"\x07", 54: SRV.packed}))
        self.assertEqual(self.srv.store.get(str(ip)).state, "released")

    def test_nak_for_foreign_ip(self):
        out = self.send(DHCPPacket(xid=5, chaddr=MAC1, options={53: b"\x03", 50: IPv4Address("10.9.9.9").packed}))
        self.assertEqual(out[0][0].msg_type, DHCPNAK)

    def test_reservation_and_relay(self):
        relay = IPv4Address("192.168.50.254")
        out = self.send(DHCPPacket(xid=6, chaddr=MAC2, giaddr=relay,
                                   options={53: b"\x01", OPT_RELAY_AGENT: b"\x01\x02ab"}))
        offer, dst = out[0]
        self.assertEqual(offer.yiaddr, IPv4Address("192.168.50.100"))
        self.assertEqual(dst, (str(relay), 67))
        self.assertEqual(offer.options[OPT_RELAY_AGENT], b"\x01\x02ab")

    def test_mac_filter(self):
        srv = DHCPServer(parse_config(base_raw(filters={"deny": {"enabled": True, "macs": ["aa:bb:cc:*"]}})),
                         transport=self.tr)
        srv.interfaces["test0"] = self.iface
        asyncio.run(srv._handle(DHCPPacket(xid=7, chaddr=MAC1, options={53: b"\x01"}).build(), None, self.iface))
        self.assertEqual(self.tr.sent, [])

    def test_decline(self):
        offer = self.send(DHCPPacket(xid=8, chaddr=MAC1, options={53: b"\x01"}))[0][0]
        ip = offer.yiaddr
        self.send(DHCPPacket(xid=9, chaddr=MAC1, options={53: b"\x03", 50: ip.packed, 54: SRV.packed}))
        self.send(DHCPPacket(xid=10, chaddr=MAC1, options={53: b"\x04", 50: ip.packed, 54: SRV.packed}))
        self.assertEqual(self.srv.store.get(str(ip)).state, "declined")
        offer2 = self.send(DHCPPacket(xid=11, chaddr=MAC1, options={53: b"\x01"}))[0][0]
        self.assertNotEqual(offer2.yiaddr, ip)
        self.assertGreater(time.time() + 7200, self.srv.store.get(str(ip)).expires)
