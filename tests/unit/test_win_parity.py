"""5 yüksek öncelikli Windows DHCP Server uyumluluk özelliği testleri.

1. Windows `Export-DhcpServer` XML içe aktarma (dry-run + canlı + YAML kalıcılık)
2. Özel DHCP seçeneği tanımlama (Predefined Options + YAML kalıcılık)
3. Rezervasyona özel DHCP seçenekleri (Per-Reservation Options + DHCP ACK doğrulaması)
4. DHCPv6 Relay (RELAY-FORW/RELAY-REPL + Interface-ID) & IPv6 Rezervasyon CRUD
5. Sunucu geneli politika CRUD & Havuz bazlı seçici HA Failover
"""
from __future__ import annotations

import ipaddress
import struct
import tempfile
import unittest
from pathlib import Path

from aiohttp.test_utils import TestClient, TestServer

from pydhcpd.api.app import create_app
from pydhcpd.config.persistence import config_to_dict, save_config
from pydhcpd.config.schema import parse_config
from pydhcpd.dhcp.engine import DHCPServer
from pydhcpd.protocol.options import OPTION_DEFS, custom_option_definitions
from pydhcpd.protocol.packet import (
    BOOTREQUEST, DHCPACK, DHCPDISCOVER, DHCPOFFER, DHCPREQUEST,
    OPT_MSG_TYPE, OPT_REQUESTED_IP, OPT_SERVER_ID, DHCPPacket,
)
from pydhcpd.protocol.packet_v6 import (
    OPT6_CLIENTID, OPT6_IA_NA, OPT6_INTERFACE_ID, OPT6_RELAY_MSG,
    V6_ADVERTISE, V6_RELAY_FORW, V6_RELAY_REPL, V6_SOLICIT,
    DHCPv6Packet, RelayMessageV6,
)
from pydhcpd.transport import Interface


SAMPLE_WIN_XML = """<?xml version="1.0" encoding="utf-8"?>
<DHCPServer xmlns="http://schemas.microsoft.com/windows/2009/08/dhcp">
  <IPv4>
    <OptionValues>
      <OptionValue>
        <OptionId>6</OptionId>
        <Value>10.10.0.10</Value>
        <Value>10.10.0.11</Value>
      </OptionValue>
      <OptionValue>
        <OptionId>15</OptionId>
        <Value>kurum.local</Value>
      </OptionValue>
    </OptionValues>
    <Scopes>
      <Scope>
        <ScopeId>10.50.0.0</ScopeId>
        <Name>WIN-MERKEZ</Name>
        <SubnetMask>255.255.255.0</SubnetMask>
        <StartRange>10.50.0.50</StartRange>
        <EndRange>10.50.0.200</EndRange>
        <LeaseDuration>8.00:00:00</LeaseDuration>
        <State>Active</State>
        <Description>Windows Server'dan aktarıldı</Description>
        <ExclusionRanges>
          <IPRange>
            <StartRange>10.50.0.100</StartRange>
            <EndRange>10.50.0.105</EndRange>
          </IPRange>
        </ExclusionRanges>
        <OptionValues>
          <OptionValue>
            <OptionId>3</OptionId>
            <Value>10.50.0.1</Value>
          </OptionValue>
        </OptionValues>
        <Reservations>
          <Reservation>
            <Name>yazici-kat1</Name>
            <IPAddress>10.50.0.20</IPAddress>
            <ClientId>aa-bb-cc-11-22-33</ClientId>
            <Description>Kat 1 Lazer Yazıcı</Description>
            <OptionValues>
              <OptionValue>
                <OptionId>3</OptionId>
                <Value>10.50.0.254</Value>
              </OptionValue>
            </OptionValues>
          </Reservation>
        </Reservations>
      </Scope>
    </Scopes>
    <Filters>
      <Allow>true</Allow>
      <Deny>true</Deny>
      <Filter>
        <List>Allow</List>
        <MacAddress>11-22-33-44-55-66</MacAddress>
      </Filter>
      <Filter>
        <List>Deny</List>
        <MacAddress>de-ad-be-ef-00-01</MacAddress>
      </Filter>
    </Filters>
  </IPv4>
</DHCPServer>
"""


class FakeTransport:
    def __init__(self, iface_ip: str = "192.168.10.1"):
        self.iface = Interface(name="sim0", address=ipaddress.IPv4Address(iface_ip))
        self.sent: list[bytes] = []

    def start(self, loop, on_packet):
        return {"sim0": self.iface}

    def send(self, iface, data: bytes, unicast_ip=None, source=None):
        self.sent.append(data)

    def close(self):
        pass


def _make_server(tmp_path: Path) -> tuple[DHCPServer, FakeTransport]:
    cfg_path = tmp_path / "srv.yaml"
    raw = {
        "server": {
            "name": "win-parity-test",
            "transport": "udp",
            "database": str(tmp_path / "leases.db"),
            "backup_dir": str(tmp_path / "backups"),
            "udp": {"listen": "127.0.0.1", "port": 0, "interface_address": "192.168.10.1"},
        },
        "api": {"enabled": True, "token": "test-super-secret-token-123456"},
        "logging": {"audit_enabled": False},
        "dhcpv6": {"enabled": True, "listen": "::1", "port": 0},
        "scopes": [
            {
                "name": "LAN",
                "subnet": "192.168.10.0/24",
                "ranges": ["192.168.10.50-192.168.10.100"],
                "options": {"router": "192.168.10.1", "dns_servers": ["192.168.10.2"]},
                "reservations": [
                    {"mac": "00:11:22:33:44:55", "ip": "192.168.10.25", "hostname": "vip-pc"},
                ],
            }
        ],
        "scopes_v6": [
            {
                "name": "V6-OFFICE",
                "prefix": "fd00:10::/64",
                "ranges": ["fd00:10::100-fd00:10::1ff"],
                "dns_servers": ["fd00:10::1"],
            },
            {
                "name": "V6-BRANCH",
                "prefix": "fd00:20::/64",
                "ranges": ["fd00:20::100-fd00:20::1ff"],
                "dns_servers": ["fd00:20::1"],
            },
        ],
    }
    cfg = parse_config(raw, str(cfg_path))
    tr = FakeTransport()
    srv = DHCPServer(cfg, transport=tr)
    srv.interfaces = {"sim0": tr.iface}
    return srv, tr


class WindowsParityTests(unittest.IsolatedAsyncioTestCase):
    async def test_windows_xml_import_dry_run_and_live(self):
        with tempfile.TemporaryDirectory() as td:
            srv, _ = _make_server(Path(td))
            headers = {"Authorization": f"Bearer {srv.cfg.api.token}"}
            async with TestClient(TestServer(create_app(srv))) as cli:
                # 1) Önizleme (dry_run=True) — konfigürasyonu değiştirmemeli
                r = await cli.post("/api/v1/import/windows-xml", headers=headers,
                                   json={"xml": SAMPLE_WIN_XML, "dry_run": True})
                assert r.status == 200
                preview = await r.json()
                assert preview["dry_run"] is True
                assert preview["summary"]["scopes"] == 1
                assert preview["summary"]["reservations"] == 1
                assert preview["summary"]["exclusions"] == 1
                assert "WIN-MERKEZ" not in srv.scopes.scopes

                # 2) Canlı içe aktarım (dry_run=False)
                r2 = await cli.post("/api/v1/import/windows-xml", headers=headers,
                                    json={"xml": SAMPLE_WIN_XML, "dry_run": False})
                assert r2.status == 200
                res = await r2.json()
                assert res["imported_scopes"] == 1
                assert res["imported_reservations"] == 1
                assert "WIN-MERKEZ" in srv.scopes.scopes

                sc = srv.scopes.scopes["WIN-MERKEZ"]
                assert str(sc.network) == "10.50.0.0/24"
                assert len(sc.cfg.exclusions) == 1
                assert len(sc.cfg.reservations) == 1
                assert sc.cfg.reservations[0].mac == "aa:bb:cc:11:22:33"
                assert 3 in sc.cfg.reservations[0].options  # Rezervasyona özel router seçeneği
                assert "11:22:33:44:55:66" in srv.cfg.filters.allow
                assert "de:ad:be:ef:00:01" in srv.cfg.filters.deny
                assert Path(srv.cfg.path).exists()
            srv.store.close()

    async def test_custom_predefined_option_and_persistence(self):
        with tempfile.TemporaryDirectory() as td:
            srv, _ = _make_server(Path(td))
            headers = {"Authorization": f"Bearer {srv.cfg.api.token}"}
            async with TestClient(TestServer(create_app(srv))) as cli:
                r = await cli.post("/api/v1/options/definitions", headers=headers,
                                   json={"code": 242, "name": "avaya_voip", "type": "str"})
                assert r.status == 201
                assert 242 in OPTION_DEFS
                assert any(d["code"] == 242 and d["name"] == "avaya_voip" for d in custom_option_definitions())

                # Özel seçeneği sunucu seçeneği olarak ata
                r2 = await cli.put("/api/v1/options/server", headers=headers,
                                   json={"avaya_voip": "MCIPADD=10.0.0.5,L2Q=1"})
                assert r2.status == 200
                data = await r2.json()
                assert data["avaya_voip"] == "MCIPADD=10.0.0.5,L2Q=1"

                # YAML çıktısında option_definitions yer almalı
                dumped = config_to_dict(srv.cfg)
                assert any(o["code"] == 242 for o in dumped.get("option_definitions", []))
                save_config(srv.cfg)
                assert Path(srv.cfg.path).exists()
            srv.store.close()

    async def test_per_reservation_options_in_dhcp_offer(self):
        with tempfile.TemporaryDirectory() as td:
            srv, tr = _make_server(Path(td))
            headers = {"Authorization": f"Bearer {srv.cfg.api.token}"}
            async with TestClient(TestServer(create_app(srv))) as cli:
                r = await cli.put("/api/v1/scopes/LAN/reservations/00:11:22:33:44:55/options",
                                  headers=headers, json={"router": "192.168.10.254", "domain_name": "vip.local"})
                assert r.status == 200
                res_opts = await r.json()
                assert res_opts["router"] == ["192.168.10.254"]

                # GET /api/v1/reservations içinde options alanı dönmeli
                r_all = await cli.get("/api/v1/reservations", headers=headers)
                all_res = await r_all.json()
                assert all_res[0]["options"]["domain_name"] == "vip.local"

            # Rezerve istemciden DISCOVER gönder -> OFFER içinde rezervasyon router'ı (192.168.10.254) gelmeli
            disc = DHCPPacket(op=BOOTREQUEST, xid=0x11223344, chaddr=bytes.fromhex("001122334455"),
                              options={OPT_MSG_TYPE: bytes([DHCPDISCOVER])})
            await srv._handle(disc.build(), ("127.0.0.1", 6868), tr.iface)
            assert len(tr.sent) == 1
            offer = DHCPPacket.parse(tr.sent[0])
            assert offer.msg_type == DHCPOFFER
            assert str(offer.yiaddr) == "192.168.10.25"
            assert ipaddress.IPv4Address(offer.options[3]) == ipaddress.IPv4Address("192.168.10.254")
            assert offer.options[15] == b"vip.local"
            srv.store.close()

    async def test_dhcpv6_relay_and_reservations(self):
        with tempfile.TemporaryDirectory() as td:
            srv, _ = _make_server(Path(td))
            headers = {"Authorization": f"Bearer {srv.cfg.api.token}"}

            # 1) IPv6 Rezervasyon CRUD (API üzerinden)
            client_duid = "00010001aabbccdd001122334455"
            async with TestClient(TestServer(create_app(srv))) as cli:
                r = await cli.post("/api/v1/v6/scopes/V6-BRANCH/reservations", headers=headers,
                                   json={"duid": client_duid, "ip": "fd00:20::55", "hostname": "branch-srv"})
                assert r.status == 201

            # 2) RELAY-FORW (link_addr = fd00:20::1 -> V6-BRANCH havuzunu seçmeli) + Interface-ID yansıması
            inner = DHCPv6Packet(
                msg_type=V6_SOLICIT,
                txid=0x010203,
                options=[
                    (OPT6_CLIENTID, bytes.fromhex(client_duid)),
                    (OPT6_IA_NA, struct.pack("!III", 100, 0, 0)),
                ],
            )
            relay_pkt = RelayMessageV6(
                msg_type=V6_RELAY_FORW,
                hop_count=0,
                link_addr=ipaddress.IPv6Address("fd00:20::1"),
                peer_addr=ipaddress.IPv6Address("fe80::1234"),
                options=[
                    (OPT6_INTERFACE_ID, b"vlan20-eth1"),
                    (OPT6_RELAY_MSG, inner.build()),
                ],
            )
            sent_v6: list[bytes] = []

            class _DummyV6Tr:
                def sendto(self, data, addr):
                    sent_v6.append(data)

            srv.v6._transport = _DummyV6Tr()
            await srv.v6._handle(relay_pkt.build(), ("::1", 547))
            assert len(sent_v6) == 1
            rep_relay = RelayMessageV6.parse(sent_v6[0])
            assert rep_relay.msg_type == V6_RELAY_REPL
            assert rep_relay.link_addr == ipaddress.IPv6Address("fd00:20::1")
            assert rep_relay.get_option(OPT6_INTERFACE_ID) == b"vlan20-eth1"

            adv = DHCPv6Packet.parse(rep_relay.get_option(OPT6_RELAY_MSG))
            assert adv.msg_type == V6_ADVERTISE
            # IA_NA içinde rezerve edilen fd00:20::55 dönmeli
            ia_na = adv.get_option(OPT6_IA_NA)
            assert ia_na is not None and ipaddress.IPv6Address("fd00:20::55").packed in ia_na

            # 3) IPv6 Rezervasyon silme
            async with TestClient(TestServer(create_app(srv))) as cli:
                r_del = await cli.delete(f"/api/v1/v6/scopes/V6-BRANCH/reservations/{client_duid}", headers=headers)
                assert r_del.status == 200
            srv.store.close()

    async def test_server_policy_crud_and_selective_failover(self):
        with tempfile.TemporaryDirectory() as td:
            srv, _ = _make_server(Path(td))
            headers = {"Authorization": f"Bearer {srv.cfg.api.token}"}
            async with TestClient(TestServer(create_app(srv))) as cli:
                # 1) Sunucu geneli politika ekle, kapat, sil
                r = await cli.post("/api/v1/policies/server", headers=headers, json={
                    "name": "global-voip",
                    "conditions": [{"field": "vendor_class", "operator": "equals", "values": ["Yealink*"]}],
                    "lease_time": "2d",
                })
                assert r.status == 201
                r_st = await cli.get("/api/v1/status", headers=headers)
                st = await r_st.json()
                assert any(p["name"] == "global-voip" for p in st["server_policies"])

                r_tog = await cli.post("/api/v1/policies/server/global-voip/toggle", headers=headers, json={"enabled": False})
                assert r_tog.status == 200
                assert (await r_tog.json())["enabled"] is False

                r_del = await cli.delete("/api/v1/policies/server/global-voip", headers=headers)
                assert r_del.status == 200

                # 2) Havuz bazlı seçici HA failover (failover.scopes)
                r_fo = await cli.put("/api/v1/failover", headers=headers, json={
                    "enabled": False,
                    "scopes": ["LAN"],
                })
                assert r_fo.status == 200
                assert srv.cfg.failover.scopes == ["LAN"]
            srv.store.close()

    async def test_oui_option81_ipmap_sniffer_and_alerts(self):
        from pydhcpd.protocol.oui import lookup_vendor
        from pydhcpd.protocol.packet import OPT_CLIENT_FQDN

        assert lookup_vendor("00:15:65:11:22:33") == "Yealink VoIP"
        assert lookup_vendor("00:50:56:aa:bb:cc") == "VMware"
        assert lookup_vendor("a8:f7:e0:11:22:33") == "PLANET Technology Corporation"
        assert lookup_vendor("02:10:aa:00:00:01") == "Sanal / Özel MAC"

        # Option 12 yoksa Option 81 FQDN'den PC adını otomatik çekmeli
        pkt81 = DHCPPacket(
            op=BOOTREQUEST, xid=0x9988, chaddr=bytes.fromhex("001565112233"),
            options={OPT_MSG_TYPE: bytes([DHCPDISCOVER]), OPT_CLIENT_FQDN: b"\x00\x00\x00MUHASEBE-09.kurum.local"},
        )
        assert pkt81.hostname == "MUHASEBE-09"

        with tempfile.TemporaryDirectory() as td:
            srv, tr = _make_server(Path(td))
            headers = {"Authorization": f"Bearer {srv.cfg.api.token}"}
            await srv._handle(pkt81.build(), ("127.0.0.1", 6868), tr.iface)
            async with TestClient(TestServer(create_app(srv))) as cli:
                # 1) Canlı paket izleyici RX + TX yakalamalı
                rp = await cli.get("/api/v1/packets", headers=headers)
                assert rp.status == 200
                pkts = await rp.json()
                assert len(pkts) >= 2
                assert any(p["dir"] == "RX" and p["type"] == "DISCOVER" and p["vendor"] == "Yealink VoIP" for p in pkts)
                assert any(p["dir"] == "TX" and p["type"] == "OFFER" for p in pkts)

                # 2) Görsel IP Haritası (IPAM Grid)
                rm = await cli.get("/api/v1/scopes/LAN/ipmap", headers=headers)
                assert rm.status == 200
                ipmap = await rm.json()
                assert ipmap["scope"] == "LAN"
                assert any(c["ip"] == "192.168.10.25" and c["state"] == "reserved" for c in ipmap["cells"])

                # 3) Status içinde proaktif alerts listesi dönmeli
                rs = await cli.get("/api/v1/status", headers=headers)
                st = await rs.json()
                assert isinstance(st.get("alerts"), list)
            srv.store.close()

    async def test_hot_standby_secondary_readonly_vs_load_balance(self):
        from pydhcpd.ha.failover import FOState

        with tempfile.TemporaryDirectory() as td:
            srv, _ = _make_server(Path(td))
            headers = {"Authorization": f"Bearer {srv.cfg.api.token}"}

            # 1) Hot Standby + Secondary + NORMAL -> yazma işlemleri 409 ile engellenmeli
            srv.failover.cfg.enabled = True
            srv.failover.cfg.peer = "127.0.0.1"
            srv.failover.cfg.shared_secret = "test-ha-secret-123456"
            srv.failover.cfg.mode = "hot_standby"
            srv.failover.cfg.role = "secondary"
            srv.failover.state = FOState.NORMAL
            assert srv.failover.is_standby_readonly() is True

            async with TestClient(TestServer(create_app(srv))) as cli:
                r_get = await cli.get("/api/v1/scopes", headers=headers)
                assert r_get.status == 200
                r_post = await cli.post("/api/v1/scopes", headers=headers, json={
                    "name": "BLOCKED", "subnet": "10.99.0.0/24", "ranges": ["10.99.0.10-10.99.0.50"],
                })
                assert r_post.status == 409

                # 2) Load Balance + Secondary + NORMAL -> her iki sunucudan da işlem yapılabilmeli
                srv.failover.cfg.mode = "load_balance"
                assert srv.failover.is_standby_readonly() is False
                r_lb = await cli.post("/api/v1/scopes", headers=headers, json={
                    "name": "LB-OK", "subnet": "10.99.0.0/24", "ranges": ["10.99.0.10-10.99.0.50"],
                })
                assert r_lb.status == 201

                # 3) Hot Standby + Secondary + PARTNER_DOWN (birincil çöktü) -> yönetim açılmalı
                srv.failover.cfg.mode = "hot_standby"
                srv.failover.state = FOState.PARTNER_DOWN
                assert srv.failover.is_standby_readonly() is False
                r_pd = await cli.post("/api/v1/scopes", headers=headers, json={
                    "name": "PD-OK", "subnet": "10.98.0.0/24", "ranges": ["10.98.0.10-10.98.0.50"],
                })
                assert r_pd.status == 201
            srv.store.close()

    async def test_enterprise_security_headers_and_bruteforce(self):
        with tempfile.TemporaryDirectory() as td:
            srv, _ = _make_server(Path(td))
            headers = {"Authorization": f"Bearer {srv.cfg.api.token}"}
            async with TestClient(TestServer(create_app(srv))) as cli:
                # 1) HTTP güvenlik başlıkları
                r = await cli.get("/api/v1/status", headers=headers)
                assert r.status == 200
                assert r.headers.get("X-Content-Type-Options") == "nosniff"
                assert r.headers.get("X-Frame-Options") == "DENY"
                assert r.headers.get("Cache-Control") == "no-store"

                # 2) 5 hatalı giriş sonrası brute-force kilidi (429)
                for _ in range(5):
                    rf = await cli.post("/api/v1/auth/login", json={"username": "admin", "password": "wrong!"})
                    assert rf.status == 401
                r_lock = await cli.post("/api/v1/auth/login", json={"username": "admin", "password": "wrong!"})
                assert r_lock.status == 429
            srv.store.close()

    async def test_dos_ratelimiter_rogue_scan_and_csv_reservation_import(self):
        from pydhcpd.dhcp.ratelimit import DhcpRateLimiter

        # 1) DoS / Flood hız sınırlama ve karantina
        rl = DhcpRateLimiter(per_mac_limit=3, window_sec=10.0, ban_sec=30.0)
        for _ in range(3):
            ok, _ = rl.allow("aa:bb:cc:dd:ee:99", is_discover=True)
            assert ok is True
        ok4, reason = rl.allow("aa:bb:cc:dd:ee:99", is_discover=True)
        assert ok4 is False and "mac_flood" in reason
        assert len(rl.active_bans()) == 1
        assert rl.unban("aa:bb:cc:dd:ee:99") is True

        # 2) CSV / Excel Toplu Rezervasyon İçe Aktarma (dry-run + canlı) & Rogue Scan API
        csv_data = "\ufeffMAC;IP;Hostname;Açıklama\n11:22:33:44:55:01;192.168.10.21;yazici-1;Muhasebe\n11:22:33:44:55:02;192.168.10.22;kamera-1;Giriş\nbozuk-mac;192.168.10.23;x;y\n"
        with tempfile.TemporaryDirectory() as td:
            srv, _ = _make_server(Path(td))
            headers = {"Authorization": f"Bearer {srv.cfg.api.token}"}
            async with TestClient(TestServer(create_app(srv))) as cli:
                r_dry = await cli.post("/api/v1/scopes/LAN/reservations/import-csv", headers=headers,
                                       json={"csv": csv_data, "dry_run": True})
                assert r_dry.status == 200
                dry = await r_dry.json()
                assert dry["imported"] == 2 and dry["skipped"] == 1

                r_live = await cli.post("/api/v1/scopes/LAN/reservations/import-csv", headers=headers,
                                        json={"csv": csv_data, "dry_run": False})
                assert r_live.status == 200
                live = await r_live.json()
                assert live["imported"] == 2 and live["skipped"] == 1
                assert len(srv.scopes.scopes["LAN"].cfg.reservations) == 3  # 1 mevcut + 2 CSV

                r_rog = await cli.post("/api/v1/security/rogue-scan", headers=headers)
                assert r_rog.status == 200
                assert "detected" in (await r_rog.json())
            srv.store.close()

    async def test_conflict_detection_bad_address_and_clear(self):
        from ipaddress import IPv4Address
        from pydhcpd.dhcp.allocator import PingChecker
        from pydhcpd.storage import LeaseState

        # Cross-platform ping komut oluşturma doğrulaması
        pc = PingChecker(attempts=1, timeout_ms=250)
        cmd = pc._build_cmd(IPv4Address("192.168.10.10"))
        assert "192.168.10.10" in cmd

        with tempfile.TemporaryDirectory() as td:
            srv, tr = _make_server(Path(td))
            try:
                first_ip = str(srv.scopes.scopes["LAN"].cfg.ranges[0].start)
                next_ip = str(IPv4Address(int(IPv4Address(first_ip)) + 1))

                class _FakePing:
                    async def in_use(self, ip: IPv4Address) -> bool:
                        return str(ip) == first_ip

                srv.allocator.ping = _FakePing()
                headers = {"Authorization": f"Bearer {srv.cfg.api.token}"}
                disc = DHCPPacket(
                    op=BOOTREQUEST, xid=0x5511, chaddr=bytes.fromhex("001122334499"),
                    options={OPT_MSG_TYPE: bytes([DHCPDISCOVER])},
                )
                await srv._handle(disc.build(), ("127.0.0.1", 6868), tr.iface)
                # first_ip çakışmalı olduğu için BAD_ADDRESS işaretlenip next_ip teklif edilmeli
                bad = srv.store.get(first_ip)
                assert bad is not None and bad.state == LeaseState.DECLINED and bad.hostname == "BAD_ADDRESS"
                offered = [DHCPPacket.parse(d) for d in tr.sent]
                assert any(str(p.yiaddr) == next_ip for p in offered)

                async with TestClient(TestServer(create_app(srv))) as cli:
                    rc = await cli.delete("/api/v1/leases/bad-addresses?scope=LAN", headers=headers)
                    assert rc.status == 200
                    data = await rc.json()
                    assert data["cleared"] == 1 and first_ip in data["ips"]
                    assert srv.store.get(first_ip) is None
            finally:
                srv.store.close()

    async def test_option82_visibility_and_5651_history_export(self):
        from pydhcpd.protocol.packet import (OPT_RELAY_AGENT, OPT_REQUESTED_IP, OPT_SERVER_ID,
                                            RAI_CIRCUIT_ID, RAI_REMOTE_ID, DHCPREQUEST, DHCPRELEASE)

        opt82 = (bytes([RAI_CIRCUIT_ID, 8]) + b"Gi1/0/24"
                 + bytes([RAI_REMOTE_ID, 6]) + bytes.fromhex("aabbccddeeff"))
        with tempfile.TemporaryDirectory() as td:
            srv, tr = _make_server(Path(td))
            try:
                headers = {"Authorization": f"Bearer {srv.cfg.api.token}"}
                mac_b = bytes.fromhex("005056112233")
                disc = DHCPPacket(op=BOOTREQUEST, xid=0x7711, chaddr=mac_b,
                                  options={OPT_MSG_TYPE: bytes([DHCPDISCOVER]), OPT_RELAY_AGENT: opt82})
                await srv._handle(disc.build(), ("127.0.0.1", 6868), tr.iface)
                offer = DHCPPacket.parse(tr.sent[-1])

                req = DHCPPacket(
                    op=BOOTREQUEST, xid=0x7711, chaddr=mac_b,
                    options={
                        OPT_MSG_TYPE: bytes([DHCPREQUEST]),
                        OPT_REQUESTED_IP: offer.yiaddr.packed,
                        OPT_SERVER_ID: offer.server_id.packed,
                        OPT_RELAY_AGENT: opt82,
                    },
                )
                await srv._handle(req.build(), ("127.0.0.1", 6868), tr.iface)

                lease = srv.store.get(str(offer.yiaddr))
                assert lease is not None
                assert lease.circuit_id == "Gi1/0/24"
                assert lease.remote_id == "aa:bb:cc:dd:ee:ff"

                rel = DHCPPacket(op=BOOTREQUEST, xid=0x7712, ciaddr=offer.yiaddr, chaddr=mac_b,
                                 options={OPT_MSG_TYPE: bytes([DHCPRELEASE])})
                await srv._handle(rel.build(), ("127.0.0.1", 6868), tr.iface)

                async with TestClient(TestServer(create_app(srv))) as cli:
                    rh = await cli.get(f"/api/v1/history?ip={offer.yiaddr}", headers=headers)
                    assert rh.status == 200
                    hdata = await rh.json()
                    actions = [x["action"] for x in hdata["items"]]
                    assert "ASSIGN" in actions and "RELEASE" in actions
                    assert any(x["circuit_id"] == "Gi1/0/24" for x in hdata["items"])

                    rexp = await cli.get("/api/v1/history/export", headers=headers)
                    assert rexp.status == 200
                    csv_txt = await rexp.text()
                    assert "Gi1/0/24" in csv_txt and str(offer.yiaddr) in csv_txt
            finally:
                srv.store.close()

    async def test_prometheus_and_mini_benchmark(self):
        from pydhcpd.tools.benchmark import run_benchmark

        with tempfile.TemporaryDirectory() as td:
            srv, _ = _make_server(Path(td))
            headers = {"Authorization": f"Bearer {srv.cfg.api.token}"}
            async with TestClient(TestServer(create_app(srv))) as cli:
                rm = await cli.get("/metrics", headers=headers)
                assert rm.status == 200
                mtxt = await rm.text()
                assert "pydhcpd_rogue_servers_detected" in mtxt
                assert "pydhcpd_lease_history_total" in mtxt
            srv.store.close()

        bench = await run_benchmark(clients=100, concurrency=25, use_disk_db=False)
        assert bench["succeeded"] == 100 and bench["failed"] == 0 and bench["duplicate_ips"] == 0

    async def test_dhcp_fingerprinting_os_and_device_types(self):
        from pydhcpd.protocol.fingerprint import fingerprint_packet
        from pydhcpd.protocol.packet import OPT_PRL, OPT_VENDOR_CLASS

        p_win = DHCPPacket(op=BOOTREQUEST, xid=1, chaddr=bytes.fromhex("0210aa000001"),
                           options={OPT_MSG_TYPE: bytes([DHCPDISCOVER]), OPT_VENDOR_CLASS: b"MSFT 5.0"})
        assert "Windows" in fingerprint_packet(p_win)

        p_mac = DHCPPacket(op=BOOTREQUEST, xid=2, chaddr=bytes.fromhex("0210aa000002"),
                           options={OPT_MSG_TYPE: bytes([DHCPDISCOVER]), OPT_PRL: bytes([1, 121, 3, 6, 15, 119, 252])})
        assert "Apple" in fingerprint_packet(p_mac)

        p_and = DHCPPacket(op=BOOTREQUEST, xid=3, chaddr=bytes.fromhex("0210aa000003"),
                           options={OPT_MSG_TYPE: bytes([DHCPDISCOVER]), OPT_VENDOR_CLASS: b"android-dhcp-14"})
        assert "Android" in fingerprint_packet(p_and)

        p_cisco = DHCPPacket(op=BOOTREQUEST, xid=4, chaddr=bytes.fromhex("001bd5100101"),
                             options={OPT_MSG_TYPE: bytes([DHCPDISCOVER]), OPT_VENDOR_CLASS: b"Cisco IOS Catalyst"})
        assert "Cisco" in fingerprint_packet(p_cisco)

        p_phone = DHCPPacket(op=BOOTREQUEST, xid=5, chaddr=bytes.fromhex("001565100004"),
                             options={OPT_MSG_TYPE: bytes([DHCPDISCOVER]), OPT_VENDOR_CLASS: b"Yealink SIP-T54W"})
        assert "IP Telefon" in fingerprint_packet(p_phone)

        p_pxe = DHCPPacket(op=BOOTREQUEST, xid=6, chaddr=bytes.fromhex("0210aa000006"),
                           options={OPT_MSG_TYPE: bytes([DHCPDISCOVER]), 93: (7).to_bytes(2, "big")})
        assert "UEFI x64" in fingerprint_packet(p_pxe)

        with tempfile.TemporaryDirectory() as td:
            srv, tr = _make_server(Path(td))
            try:
                await srv._handle(p_phone.build(), ("127.0.0.1", 6868), tr.iface)
                offer = DHCPPacket.parse(tr.sent[-1])
                l = srv.store.get(str(offer.yiaddr))
                assert l is not None and l.device_type == "IP Telefon (VoIP)"
            finally:
                srv.store.close()

    async def test_security_hardening_fixes(self):
        from pydhcpd.tools.win_import import parse_windows_dhcp_xml

        # 1) XML DOCTYPE / ENTITY (XXE / XML Bomb) engeli
        try:
            parse_windows_dhcp_xml("<!DOCTYPE x [<!ENTITY a 'boom'>]><DHCPServer/>")
            assert False, "DOCTYPE reddedilmeliydi"
        except ValueError:
            pass

        # 2) Parola değişince / kullanıcı pasifleştirilince eski oturum anında düşmeli + CSV formül kaçışı + CSP
        with tempfile.TemporaryDirectory() as td:
            srv, _ = _make_server(Path(td))
            try:
                tok, _ = srv.users.issue_session("operator", "Op", "operator", "local")
                assert srv.users.verify_session(tok) is not None
                srv.users.update_user("operator", password="NewPassword99!")
                assert srv.users.verify_session(tok) is None

                srv.store.record_history("ASSIGN", "192.168.10.50", "aa:bb:cc:dd:ee:11", "LAN", hostname="=CMD|' /C calc'!A0")
                headers = {"Authorization": f"Bearer {srv.cfg.api.token}"}
                async with TestClient(TestServer(create_app(srv))) as cli:
                    r = await cli.get("/api/v1/history/export", headers=headers)
                    assert r.status == 200
                    assert "Content-Security-Policy" in r.headers
                    body = await r.text()
                    assert "'=CMD|" in body
            finally:
                srv.store.close()

    async def test_ddns_rfc2136_end_to_end(self):
        import asyncio
        import base64
        import dns.message
        import dns.rcode
        import dns.rdatatype
        import dns.tsigkeyring
        from pydhcpd.dhcp.ddns import FLAG_E, FLAG_N, FLAG_O, FLAG_S, build_option81, parse_option81
        from pydhcpd.protocol.packet import DHCPRELEASE, OPT_CLIENT_FQDN

        secret_b64 = base64.b64encode(b"kurumsal-ddns-tsig-anahtari-2026").decode("ascii")
        keyring = dns.tsigkeyring.from_text({"dhcp-ddns-key.": secret_b64})
        received: list[dns.message.Message] = []
        reply_rcode = [dns.rcode.NOERROR]

        async def _mock_dns_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            try:
                while True:
                    hdr = await reader.readexactly(2)
                    ln = struct.unpack("!H", hdr)[0]
                    wire = await reader.readexactly(ln)
                    msg = dns.message.from_wire(wire, keyring=keyring)
                    received.append(msg)
                    resp = dns.message.make_response(msg)
                    resp.set_rcode(reply_rcode[0])
                    out = resp.to_wire()
                    writer.write(struct.pack("!H", len(out)) + out)
                    await writer.drain()
            except asyncio.IncompleteReadError:
                pass
            finally:
                writer.close()

        dns_srv = await asyncio.start_server(_mock_dns_handler, "127.0.0.1", 0)
        dns_port = dns_srv.sockets[0].getsockname()[1]

        with tempfile.TemporaryDirectory() as td:
            srv, tr = _make_server(Path(td))
            headers = {"Authorization": f"Bearer {srv.cfg.api.token}"}
            try:
                async with TestClient(TestServer(create_app(srv))) as cli:
                    # 1) API üzerinden canlı DDNS + TSIG yapılandırması
                    r = await cli.put("/api/v1/ddns", headers=headers, json={
                        "enabled": True,
                        "server": "127.0.0.1",
                        "port": dns_port,
                        "zone": "kurum.local",
                        "mode": "always",
                        "name_protection": True,
                        "discard_on_expire": True,
                        "ttl": 600,
                        "tsig_key_name": "dhcp-ddns-key",
                        "tsig_secret": secret_b64,
                        "tsig_algorithm": "hmac-sha256",
                    })
                    assert r.status == 200
                    st = await r.json()
                    assert st["enabled"] is True and st["tsig"] is True and st["zone"] == "kurum.local"

                    # Bozuk base64 TSIG anahtarı 400 dönmeli ve çalışan konfigürasyonu bozmamalı
                    r_bad = await cli.put("/api/v1/ddns", headers=headers, json={"tsig_secret": "!!!bozuk-b64!!!"})
                    assert r_bad.status == 400
                    assert srv.ddns.enabled is True

                    # 2) Option 81 (Client FQDN, Option 12 yok) ile tam DORA
                    mac = b"\x00\x50\x56\x11\x22\x33"
                    disc = DHCPPacket(op=BOOTREQUEST, xid=0x55AA1234, chaddr=mac + b"\x00" * 10,
                                      options={OPT_MSG_TYPE: bytes([DHCPDISCOVER])})
                    await srv._handle(disc.build(), ("127.0.0.1", 6868), tr.iface)
                    offer = DHCPPacket.parse(tr.sent[-1])
                    assert offer.msg_type == DHCPOFFER
                    offered_ip = offer.yiaddr

                    # İstemci S=0 (kendim güncelleyeceğim) gönderiyor -> always modunda sunucu O=1, S=1 ile ezer
                    req_opt81 = build_option81("pc-muhasebe", server_updated=False, wire_encode=True)
                    req = DHCPPacket(op=BOOTREQUEST, xid=0x55AA1234, chaddr=mac + b"\x00" * 10, options={
                        OPT_MSG_TYPE: bytes([DHCPREQUEST]),
                        OPT_REQUESTED_IP: offered_ip.packed,
                        OPT_SERVER_ID: tr.iface.address.packed,
                        OPT_CLIENT_FQDN: req_opt81,
                    })
                    await srv._handle(req.build(), ("127.0.0.1", 6868), tr.iface)
                    ack = DHCPPacket.parse(tr.sent[-1])
                    assert ack.msg_type == DHCPACK
                    assert OPT_CLIENT_FQDN in ack.options
                    ans81 = parse_option81(ack.options[OPT_CLIENT_FQDN])
                    assert ans81 is not None
                    assert ans81.flag_s is True
                    assert bool(ans81.flags & FLAG_O) is True
                    assert ans81.name == "pc-muhasebe.kurum.local"

                    # Arka plan DDNS görevlerinin bitmesini bekle
                    if srv._pending:
                        await asyncio.gather(*list(srv._pending))

                    # Kira kaydında Option 81'den alınan hostname saklanmış olmalı
                    lease = srv.store.get(str(offered_ip))
                    assert lease is not None and lease.hostname == "pc-muhasebe"

                    # Mock RFC 2136 DNS sunucusu Forward (A + DHCID) ve Reverse (PTR) aldı mı?
                    assert len(received) == 2
                    fwd_msg, rev_msg = received[0], received[1]
                    assert fwd_msg.had_tsig and rev_msg.had_tsig
                    assert str(fwd_msg.question[0].name) == "kurum.local."
                    fwd_types = {rr.rdtype for rr in fwd_msg.authority}
                    assert dns.rdatatype.A in fwd_types and dns.rdatatype.DHCID in fwd_types
                    assert str(offered_ip) in " ".join(rr.to_text() for rr in fwd_msg.authority)
                    rev_types = {rr.rdtype for rr in rev_msg.authority}
                    assert dns.rdatatype.PTR in rev_types
                    assert "pc-muhasebe.kurum.local." in " ".join(rr.to_text() for rr in rev_msg.authority)

                    # 3) DHCPRELEASE -> Forward (A + DHCID) ve Reverse (PTR) silinmeli
                    rel = DHCPPacket(op=BOOTREQUEST, xid=0x55AA1235, ciaddr=offered_ip, chaddr=mac + b"\x00" * 10,
                                     options={OPT_MSG_TYPE: bytes([DHCPRELEASE]),
                                              OPT_SERVER_ID: tr.iface.address.packed})
                    await srv._handle(rel.build(), ("127.0.0.1", 6868), tr.iface)
                    if srv._pending:
                        await asyncio.gather(*list(srv._pending))

                    assert len(received) == 4
                    st2 = await (await cli.get("/api/v1/ddns", headers=headers)).json()
                    assert st2["stats"] == {"updates_ok": 1, "updates_fail": 0, "deletes_ok": 1, "deletes_fail": 0}

                    # 4) DNS sunucusu REFUSED döndüğünde hata sayaçları doğru artmalı
                    reply_rcode[0] = dns.rcode.REFUSED
                    ok_upd = await srv.ddns.update_async("reddedilen.kurum.local.", offered_ip, b"\x01\xaa")
                    ok_del = await srv.ddns.delete_async("reddedilen", offered_ip)
                    assert ok_upd is False and ok_del is False
                    assert srv.ddns.stats["updates_fail"] == 1
                    assert srv.ddns.stats["deletes_fail"] == 1

                    # 5) on_request modunda FLAG_N gönderen istemci için güncelleme yapılmamalı
                    srv.configure_ddns({"mode": "on_request"})
                    opt81_n = parse_option81(bytes([FLAG_N | FLAG_E, 0, 0]) + b"\x06client\x00")
                    do_upd, _, ans_n = srv.ddns.decide_update(opt81_n, "client")
                    assert do_upd is False
                    assert ans_n is not None and parse_option81(ans_n).flag_n is True
            finally:
                srv.store.close()
                dns_srv.close()
                await dns_srv.wait_closed()

    async def test_ddns_strict_rfc4701_and_adversarial_cases(self):
        """Katı RFC 2136 + RFC 4701 (DHCID) doğrulaması:
        isim gaspı engeli, statik kayıt koruması, büyük/küçük harf duyarsız yenileme,
        yanlış TSIG reddi, discard_on_expire=False, /16 ters bölge ve bozuk Option 81."""
        import asyncio
        import base64
        import dns.message
        import dns.rcode
        import dns.rdataclass
        import dns.rdatatype
        import dns.tsig
        import dns.tsigkeyring
        from pydhcpd.dhcp.ddns import FLAG_E, compute_dhcid, parse_option81, sanitize_hostname
        from pydhcpd.protocol.packet import DHCPRELEASE, OPT_CLIENT_FQDN, OPT_HOSTNAME

        secret_b64 = base64.b64encode(b"katitest-tsig-hmac-sha256-gizli!").decode("ascii")
        wrong_b64 = base64.b64encode(b"yanlis-tsig-anahtari-reddedilmeli").decode("ascii")
        keyring = dns.tsigkeyring.from_text({"dhcp-strict.": secret_b64})

        # Gerçekçi durumlu (stateful) RFC 2136 + RFC 4701 bellek içi DNS veritabanı
        # db[owner_lower][rdtype] = set[rdata_text]
        db: dict[str, dict[int, set[str]]] = {
            "dc01.kurum.local.": {dns.rdatatype.A: {"192.168.10.5"}},  # Statik AD DC kaydı (DHCID yok)
        }
        seen_zones: list[str] = []

        async def _stateful_dns_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            try:
                while True:
                    hdr = await reader.readexactly(2)
                    ln = struct.unpack("!H", hdr)[0]
                    wire = await reader.readexactly(ln)
                    try:
                        msg = dns.message.from_wire(wire, keyring=keyring)
                    except dns.tsig.BadSignature:
                        raw = dns.message.from_wire(wire, ignore_trailing=True)
                        resp = dns.message.make_response(raw)
                        resp.set_rcode(dns.rcode.NOTAUTH)
                        out = resp.to_wire()
                        writer.write(struct.pack("!H", len(out)) + out)
                        await writer.drain()
                        continue

                    seen_zones.append(str(msg.question[0].name).lower())
                    rcode = dns.rcode.NOERROR

                    # RFC 2136 Prerequisite (answer section) değerlendirmesi
                    for rr in msg.answer:
                        owner = str(rr.name).lower()
                        if rr.deleting == dns.rdataclass.NONE and rr.rdtype == dns.rdatatype.ANY:
                            # Name is NOT in use (absent(owner))
                            if owner in db and any(db[owner].values()):
                                rcode = dns.rcode.YXDOMAIN
                                break
                        elif rr.deleting is None and rr.rdclass == dns.rdataclass.IN:
                            # Specific RRset / RDATA must be present
                            existing = db.get(owner, {}).get(rr.rdtype, set())
                            if not rr:
                                if not existing:
                                    rcode = dns.rcode.NXRRSET
                                    break
                            else:
                                for item in rr:
                                    if item.to_text() not in existing:
                                        rcode = dns.rcode.NXRRSET
                                        break
                                if rcode != dns.rcode.NOERROR:
                                    break

                    # Prerequisite geçtiyse Update (authority section) uygula
                    if rcode == dns.rcode.NOERROR:
                        for rr in msg.authority:
                            owner = str(rr.name).lower()
                            if rr.deleting == dns.rdataclass.ANY:
                                if rr.rdtype == dns.rdatatype.ANY:
                                    db.pop(owner, None)
                                else:
                                    db.get(owner, {}).pop(rr.rdtype, None)
                            elif rr.deleting == dns.rdataclass.NONE:
                                existing = db.get(owner, {}).get(rr.rdtype)
                                if existing:
                                    for item in rr:
                                        existing.discard(item.to_text())
                                    if not existing:
                                        db[owner].pop(rr.rdtype, None)
                            elif rr.deleting is None and rr.rdclass == dns.rdataclass.IN:
                                bucket = db.setdefault(owner, {}).setdefault(rr.rdtype, set())
                                for item in rr:
                                    bucket.add(item.to_text())
                            if owner in db and not any(db[owner].values()):
                                db.pop(owner, None)

                    resp = dns.message.make_response(msg)
                    resp.set_rcode(rcode)
                    out = resp.to_wire()
                    writer.write(struct.pack("!H", len(out)) + out)
                    await writer.drain()
            except asyncio.IncompleteReadError:
                pass
            finally:
                writer.close()

        dns_srv = await asyncio.start_server(_stateful_dns_handler, "127.0.0.1", 0)
        dns_port = dns_srv.sockets[0].getsockname()[1]

        # 1) Bozuk Option 81 & tehlikeli hostname sanitizer kontrolleri
        assert parse_option81(bytes([FLAG_E, 0, 0, 0x30]) + b"short") is None  # Truncated label
        assert parse_option81(bytes([FLAG_E, 0, 0, 0xC0, 0x0C])) is None       # Compression pointer
        assert sanitize_hostname("___") == ""
        assert sanitize_hostname("../../evil;drop") == ""
        assert sanitize_hostname("evil;drop.kurum.local") == "evil-drop"
        # RFC 4701 canonicalize: büyük/küçük harf aynı DHCID üretmeli
        assert compute_dhcid(b"\x01\xaa\xbb", "PC-FINANS.KURUM.LOCAL.") == compute_dhcid(b"\x01\xaa\xbb", "pc-finans.kurum.local.")

        with tempfile.TemporaryDirectory() as td:
            srv, tr = _make_server(Path(td))
            try:
                # Trailing dot içeren zone + özel /16 ters bölge testi
                srv.configure_ddns({
                    "enabled": True, "server": "127.0.0.1", "port": dns_port,
                    "zone": "kurum.local.", "reverse_zone": "168.192.in-addr.arpa.",
                    "mode": "always", "name_protection": True, "discard_on_expire": True,
                    "ttl": 300, "tsig_key_name": "dhcp-strict", "tsig_secret": secret_b64,
                    "tsig_algorithm": "hmac-sha256",
                })
                assert srv.ddns.build_fqdn("PC-FINANS") == "PC-FINANS.kurum.local."

                async def _dora(mac: bytes, hostname: str, xid: int):
                    disc = DHCPPacket(op=BOOTREQUEST, xid=xid, chaddr=mac + b"\x00" * 10,
                                      options={OPT_MSG_TYPE: bytes([DHCPDISCOVER]),
                                               OPT_HOSTNAME: hostname.encode("ascii")})
                    await srv._handle(disc.build(), ("127.0.0.1", 6868), tr.iface)
                    offer = DHCPPacket.parse(tr.sent[-1])
                    req = DHCPPacket(op=BOOTREQUEST, xid=xid, chaddr=mac + b"\x00" * 10, options={
                        OPT_MSG_TYPE: bytes([DHCPREQUEST]),
                        OPT_REQUESTED_IP: offer.yiaddr.packed,
                        OPT_SERVER_ID: tr.iface.address.packed,
                        OPT_HOSTNAME: hostname.encode("ascii"),
                    })
                    await srv._handle(req.build(), ("127.0.0.1", 6868), tr.iface)
                    if srv._pending:
                        await asyncio.gather(*list(srv._pending))
                    return offer.yiaddr

                # 2) İstemci A (PC-FINANS) kaydı başarılı olmalı
                mac_a = b"\x00\x50\x56\xaa\xaa\x01"
                ip_a = await _dora(mac_a, "PC-FINANS", 0x1001)
                assert db["pc-finans.kurum.local."][dns.rdatatype.A] == {str(ip_a)}
                assert dns.rdatatype.DHCID in db["pc-finans.kurum.local."]
                dhcid_a = next(iter(db["pc-finans.kurum.local."][dns.rdatatype.DHCID]))
                assert "168.192.in-addr.arpa." in seen_zones

                # 3) İSİM GASPI DENEMESİ: İstemci B aynı adla (pc-finans) gelse bile DNS kaydını ezememeli!
                mac_b = b"\x00\x50\x56\xbb\xbb\x02"
                ip_b = await _dora(mac_b, "pc-finans", 0x1002)
                assert ip_b != ip_a
                assert db["pc-finans.kurum.local."][dns.rdatatype.A] == {str(ip_a)}  # Hâlâ A'ya ait!
                assert db["pc-finans.kurum.local."][dns.rdatatype.DHCID] == {dhcid_a}
                assert srv.ddns.stats["updates_fail"] == 1

                # 4) Gaspçı İstemci B kirasını bıraksa bile İstemci A'nın DNS kaydı SİLİNMEMELİ!
                rel_b = DHCPPacket(op=BOOTREQUEST, xid=0x1003, ciaddr=ip_b, chaddr=mac_b + b"\x00" * 10,
                                   options={OPT_MSG_TYPE: bytes([DHCPRELEASE]),
                                            OPT_SERVER_ID: tr.iface.address.packed})
                await srv._handle(rel_b.build(), ("127.0.0.1", 6868), tr.iface)
                if srv._pending:
                    await asyncio.gather(*list(srv._pending))
                assert db["pc-finans.kurum.local."][dns.rdatatype.A] == {str(ip_a)}
                assert db["pc-finans.kurum.local."][dns.rdatatype.DHCID] == {dhcid_a}
                assert srv.ddns.stats["deletes_fail"] == 1

                # 5) STATİK KAYIT KORUMASI: İstemci C 'dc01' adını alsa bile statik AD DC kaydını ezememeli!
                mac_c = b"\x00\x50\x56\xcc\xcc\x03"
                await _dora(mac_c, "dc01", 0x1004)
                assert db["dc01.kurum.local."][dns.rdatatype.A] == {"192.168.10.5"}
                assert dns.rdatatype.DHCID not in db["dc01.kurum.local."]

                # 6) İstemci A kendi adını küçük harfle (pc-finans) yenilediğinde DHCID eşleşip güncellenmeli
                ok_renew = await srv.ddns.update_async("pc-finans.kurum.local.", ipaddress.IPv4Address("192.168.10.99"), mac_a)
                assert ok_renew is True
                assert db["pc-finans.kurum.local."][dns.rdatatype.A] == {"192.168.10.99"}

                # 7) İstemci A kendi kirasını bıraktığında kayıt temizlenmeli (önce IP'yi geri alalım)
                assert await srv.ddns.update_async("pc-finans.kurum.local.", ip_a, mac_a) is True
                rel_a = DHCPPacket(op=BOOTREQUEST, xid=0x1005, ciaddr=ip_a, chaddr=mac_a + b"\x00" * 10,
                                   options={OPT_MSG_TYPE: bytes([DHCPRELEASE]),
                                            OPT_SERVER_ID: tr.iface.address.packed})
                await srv._handle(rel_a.build(), ("127.0.0.1", 6868), tr.iface)
                if srv._pending:
                    await asyncio.gather(*list(srv._pending))
                assert "pc-finans.kurum.local." not in db

                # 8) discard_on_expire=False iken DHCPRELEASE kaydı SİLMEMELİ
                srv.configure_ddns({"discard_on_expire": False})
                mac_d = b"\x00\x50\x56\xdd\xdd\x04"
                ip_d = await _dora(mac_d, "kalici-pc", 0x1006)
                assert db["kalici-pc.kurum.local."][dns.rdatatype.A] == {str(ip_d)}
                rel_d = DHCPPacket(op=BOOTREQUEST, xid=0x1007, ciaddr=ip_d, chaddr=mac_d + b"\x00" * 10,
                                   options={OPT_MSG_TYPE: bytes([DHCPRELEASE]),
                                            OPT_SERVER_ID: tr.iface.address.packed})
                await srv._handle(rel_d.build(), ("127.0.0.1", 6868), tr.iface)
                if srv._pending:
                    await asyncio.gather(*list(srv._pending))
                assert db["kalici-pc.kurum.local."][dns.rdatatype.A] == {str(ip_d)}

                # 9) Yanlış TSIG anahtarı ile güncelleme reddedilmeli ve veritabanına yazılmamalı
                srv.configure_ddns({"tsig_secret": wrong_b64})
                ok_bad_tsig = await srv.ddns.update_async("sahte-tsig.kurum.local.", ip_d, mac_d)
                assert ok_bad_tsig is False
                assert "sahte-tsig.kurum.local." not in db
                assert srv.ddns.stats["updates_fail"] == 1

                # 10) Erişilemeyen DNS sunucusu DHCP motorunu çökertmeden hata sayacını artırmalı
                srv.configure_ddns({"port": 1, "tsig_secret": secret_b64})
                ok_unreach = await srv.ddns.update_async("offline.kurum.local.", ip_d, mac_d)
                assert ok_unreach is False
                assert srv.ddns.stats["updates_fail"] == 1
            finally:
                srv.store.close()
                dns_srv.close()
                await dns_srv.wait_closed()

    async def test_enterprise_audit_syslog_nonblocking_and_reload(self):
        import time
        from pydhcpd.config.schema import SyslogSettings
        from pydhcpd.observability.syslog_fwd import SyslogForwarder

        # 1) Syslog enjeksiyon temizliği (\r, \n, ") ve erişilemeyen TCP SIEM'de olayı kilitlememe
        sl = SyslogForwarder(SyslogSettings(enabled=True, server="127.0.0.1", port=1, protocol="tcp"), "dhcp01")
        try:
            raw = sl.format_message(10, 'Assign "ok"', ip="10.0.0.5", hostname='pc01"\r\n<133>1 FAKE').decode("utf-8")
            assert "\r" not in raw and "\n" not in raw
            assert 'host="pc01\'  <133>1 FAKE"' in raw

            t0 = time.monotonic()
            assert sl.send(10, "Assign", ip="10.0.0.5", hostname="pc01") is True
            assert (time.monotonic() - t0) < 0.2  # Ana döngüyü asla kilitlemez
        finally:
            sl.close()

        # 2) SIGHUP / reload_config() syslog ve active_directory ayarlarını da canlı yenilemeli
        with tempfile.TemporaryDirectory() as td:
            srv, _ = _make_server(Path(td))
            try:
                srv.cfg.syslog.server = "10.99.0.50"
                srv.cfg.active_directory.domain = "yeni.kurum.local"
                save_config(srv.cfg)
                # Bellekte eskiye çekip reload_config() ile dosyadan geri yüklendiğini doğrula
                srv.cfg.syslog.server = "127.0.0.1"
                srv.cfg.active_directory.domain = "eski.local"
                srv.reload_config()
                assert srv.syslog.cfg.server == "10.99.0.50"
                assert srv.ad.cfg.domain == "yeni.kurum.local"
            finally:
                srv.syslog.close()
                srv.store.close()

    async def test_strict_adversarial_fuzz_recovery_and_api_hardening(self):
        import random
        import time
        from pydhcpd.protocol.packet import (
            DHCPDECLINE, DHCPINFORM, DHCPNAK, DHCPRELEASE, OPT_LEASE_TIME, PacketError,
        )
        from pydhcpd.protocol.packet_v6 import (
            IANA, IAAddr, OPT6_SERVERID, V6_RELEASE, V6_REQUEST,
        )
        from pydhcpd.storage.models import Lease, LeaseState
        from pydhcpd.storage.sqlite import LeaseStore

        # 1) DHCPv4 + DHCPv6 + Relay fuzzing (1.450+ bozuk/rastgele paket -> 0 çökme)
        rng = random.Random(2026)
        for sz in (0, 1, 10, 239, 240, 244, 300, 576):
            for _ in range(30):
                try:
                    DHCPPacket.parse(rng.randbytes(sz))
                except PacketError:
                    pass
        for sz in (0, 1, 3, 4, 34, 128):
            for _ in range(30):
                try:
                    DHCPv6Packet.parse(rng.randbytes(sz))
                except ValueError:
                    pass
                try:
                    RelayMessageV6.parse(rng.randbytes(sz))
                except ValueError:
                    pass
        # Kesilmiş Option 82 alt alanı taşmadan durmalı
        p82 = DHCPPacket.parse(b"\x01\x01\x06" + b"\x00" * 233 + b"\x63\x82\x53\x63\x52\x04\x01\x99\xaa\xbb\xff")
        assert p82.relay_circuit_id is None

        # 2) Bozuk SQLite veritabanından otomatik yedek kurtarma + dosya tanıtıcısı (FD) sızıntısız kapanış
        with tempfile.TemporaryDirectory() as td:
            db_p = Path(td) / "leases.db"
            bkp_dir = Path(td) / "backups"
            bkp_dir.mkdir()
            st = LeaseStore(str(db_p))
            now = time.time()
            st.save(Lease(ip="10.0.0.50", scope="LAN", mac="aa:bb:cc:dd:ee:01",
                          client_key="mac:aa:bb:cc:dd:ee:01", hostname="kurtarilan-pc",
                          state=LeaseState.ACTIVE, starts=now, expires=now + 3600, updated=now, owner="s1"))
            st.backup(str(bkp_dir / "leases-20261206.db"))
            st.close()
            db_p.write_bytes(b"CORRUPT_DB_BYTES" * 200)
            st2 = LeaseStore(str(db_p), backup_dir=str(bkp_dir))
            rec = st2.get("10.0.0.50")
            st2.close()
            assert rec is not None and rec.hostname == "kurtarilan-pc"

        # 3) DHCPv4/v6 protokol güvenliği + REST API katı girdi doğrulaması
        with tempfile.TemporaryDirectory() as td:
            cfg = parse_config({
                "server": {"name": "strict1", "transport": "udp",
                           "udp": {"listen": "127.0.0.1", "port": 16799, "interface_address": "192.168.50.1"},
                           "database": str(Path(td) / "leases.db"),
                           "backup_dir": str(Path(td) / "backups")},
                "logging": {"audit_enabled": False},
                "api": {"enabled": True, "listen": "127.0.0.1", "port": 18099, "token": "strict-tok-1234567890"},
                "scopes": [{
                    "name": "STRICT", "subnet": "192.168.50.0/24",
                    "ranges": ["192.168.50.10-192.168.50.12"],
                    "exclusions": ["192.168.50.11-192.168.50.11"],
                    "lease_time": "1h",
                    "options": {"3": ["192.168.50.1"], "6": ["192.168.50.10"]},
                }],
                "scopes_v6": [{"name": "V6-STRICT", "prefix": "fd00:50::/64", "ranges": ["fd00:50::10-fd00:50::11"]}],
            })
            class _LocalTr:
                def __init__(self):
                    self.iface = Interface("sim0", ipaddress.IPv4Address("192.168.50.1"))
                    self.sent: list[bytes] = []
                def send(self, _iface, data, _dest, source=None):
                    self.sent.append(data)

            tr = _LocalTr()
            srv = DHCPServer(cfg, transport=tr)
            srv.interfaces = {tr.iface.name: tr.iface}
            try:
                # DHCPINFORM kira oluşturmamalı ve OPT_LEASE_TIME göndermemeli
                inf = DHCPPacket(op=BOOTREQUEST, xid=1, ciaddr=ipaddress.IPv4Address("192.168.50.200"),
                                 chaddr=b"\x00\x11\x22\x33\x44\x55" + b"\x00" * 10,
                                 options={OPT_MSG_TYPE: bytes([DHCPINFORM])})
                await srv._handle(inf.build(), ("192.168.50.200", 68), tr.iface)
                ack_inf = DHCPPacket.parse(tr.sent[-1])
                assert ack_inf.msg_type == DHCPACK and OPT_LEASE_TIME not in ack_inf.options
                assert srv.store.get("192.168.50.200") is None

                # Hariç tutulan IP (.11) açıkça istense bile verilmemeli
                mac1 = b"\xaa\xbb\xcc\x00\x00\x01"
                d1 = DHCPPacket(op=BOOTREQUEST, xid=2, chaddr=mac1 + b"\x00" * 10,
                                options={OPT_MSG_TYPE: bytes([DHCPDISCOVER]),
                                         OPT_REQUESTED_IP: ipaddress.IPv4Address("192.168.50.11").packed})
                await srv._handle(d1.build(), ("127.0.0.1", 68), tr.iface)
                o1 = DHCPPacket.parse(tr.sent[-1])
                assert str(o1.yiaddr) != "192.168.50.11"
                r1 = DHCPPacket(op=BOOTREQUEST, xid=2, chaddr=mac1 + b"\x00" * 10,
                                options={OPT_MSG_TYPE: bytes([DHCPREQUEST]),
                                         OPT_REQUESTED_IP: o1.yiaddr.packed,
                                         OPT_SERVER_ID: o1.options[OPT_SERVER_ID]})
                await srv._handle(r1.build(), ("127.0.0.1", 68), tr.iface)
                ip1 = o1.yiaddr

                # Sahte REQUEST / RELEASE / DECLINE (farklı MAC) aktif kiraya zarar verememeli
                mac2 = b"\xaa\xbb\xcc\x00\x00\x02"
                steal = DHCPPacket(op=BOOTREQUEST, xid=3, chaddr=mac2 + b"\x00" * 10,
                                   options={OPT_MSG_TYPE: bytes([DHCPREQUEST]),
                                            OPT_REQUESTED_IP: ip1.packed,
                                            OPT_SERVER_ID: o1.options[OPT_SERVER_ID]})
                await srv._handle(steal.build(), ("127.0.0.1", 68), tr.iface)
                assert DHCPPacket.parse(tr.sent[-1]).msg_type == DHCPNAK

                spoof_rel = DHCPPacket(op=BOOTREQUEST, xid=4, ciaddr=ip1, chaddr=mac2 + b"\x00" * 10,
                                       options={OPT_MSG_TYPE: bytes([DHCPRELEASE]),
                                                OPT_SERVER_ID: o1.options[OPT_SERVER_ID]})
                await srv._handle(spoof_rel.build(), ("127.0.0.1", 68), tr.iface)
                assert srv.store.get(str(ip1)).state == LeaseState.ACTIVE

                spoof_dec = DHCPPacket(op=BOOTREQUEST, xid=5, chaddr=mac2 + b"\x00" * 10,
                                       options={OPT_MSG_TYPE: bytes([DHCPDECLINE]),
                                                OPT_REQUESTED_IP: ip1.packed,
                                                OPT_SERVER_ID: o1.options[OPT_SERVER_ID]})
                await srv._handle(spoof_dec.build(), ("127.0.0.1", 68), tr.iface)
                assert srv.store.get(str(ip1)).state == LeaseState.ACTIVE

                # DHCPv6 sahte RELEASE görmezden gelinmeli
                duid1 = b"\x00\x01\x00\x01\x11\x11\x11\x11\xaa\xbb\xcc\x00\x00\x01"
                duid2 = b"\x00\x01\x00\x01\x22\x22\x22\x22\xaa\xbb\xcc\x00\x00\x02"
                v6_req = DHCPv6Packet(V6_REQUEST, 0x111111, [(OPT6_CLIENTID, duid1), (OPT6_SERVERID, srv.v6.duid),
                                                             (OPT6_IA_NA, IANA(1).build())]).build()
                v6_ip1 = DHCPv6Packet.parse(await srv.v6._process_client_msg(v6_req)).ia_nas[0].addrs[0].ip
                v6_spoof = DHCPv6Packet(V6_RELEASE, 0x222222, [(OPT6_CLIENTID, duid2), (OPT6_SERVERID, srv.v6.duid),
                                                               (OPT6_IA_NA, IANA(1, addrs=[IAAddr(v6_ip1, 0, 0)]).build())]).build()
                await srv.v6._process_client_msg(v6_spoof)
                assert srv.v6.store.get(str(v6_ip1)).state == LeaseState.ACTIVE

                # REST API: geçersiz sayısal sorgular 500 yerine 200 dönmeli, bozuk JSON 400, path traversal bloklu, son admin korunmalı
                hdr = {"Authorization": f"Bearer {srv.cfg.api.token}"}
                async with TestClient(TestServer(create_app(srv))) as cli:
                    assert (await cli.get("/api/v1/audit?limit=notanumber", headers=hdr)).status == 200
                    assert (await cli.get("/api/v1/history?limit=abc&offset=xyz", headers=hdr)).status == 200
                    assert (await cli.get("/api/v1/packets?limit=nope", headers=hdr)).status == 200
                    assert (await cli.post("/api/v1/scopes", headers={**hdr, "Content-Type": "application/json"},
                                           data="{bozuk json")).status == 400
                    assert (await cli.post("/api/v1/backups/..%2F..%2Fetc%2Fpasswd/restore", headers=hdr)).status in (400, 404)
                    assert (await cli.delete("/api/v1/users/admin", headers=hdr)).status == 400
            finally:
                srv.store.close()

    async def test_windows_xml_dual_sccm_bios_and_uefi_policies(self):
        """Windows Export-DhcpServer XML'den 2 farklı SCCM (Eski BIOS + Yeni UEFI) aktarımı ve canlı PXE dağıtımı."""
        from pydhcpd.protocol.packet import OPT_VENDOR_CLASS

        bios_hex = "0x" + b"PXEClient:Arch:00000".hex().upper()
        uefi_hex = "0x" + b"PXEClient:Arch:00007".hex().upper()
        dual_sccm_xml = f"""<?xml version="1.0" encoding="utf-8"?>
<DHCPServer xmlns="http://schemas.microsoft.com/windows/2009/08/dhcp">
  <IPv4>
    <Classes>
      <Class>
        <Name>PXEClient (BIOS x86 &amp; x64)</Name>
        <Type>Vendor</Type>
        <Data>{bios_hex}</Data>
      </Class>
      <Class>
        <Name>PXEClient (UEFI x64)</Name>
        <Type>Vendor</Type>
        <Data>{uefi_hex}</Data>
      </Class>
    </Classes>
    <Policies>
      <Policy>
        <Name>SCCM-Eski-BIOS</Name>
        <ProcessingOrder>1</ProcessingOrder>
        <Enabled>true</Enabled>
        <Condition>OR</Condition>
        <VendorClass>
          <EQ>PXEClient (BIOS x86 &amp; x64)</EQ>
        </VendorClass>
        <OptionValues>
          <OptionValue><OptionId>66</OptionId><Value>10.10.0.51</Value></OptionValue>
          <OptionValue><OptionId>67</OptionId><Value>smsboot\\x64\\wdsnbp.com</Value></OptionValue>
        </OptionValues>
      </Policy>
      <Policy>
        <Name>SCCM-Yeni-UEFI</Name>
        <ProcessingOrder>2</ProcessingOrder>
        <Enabled>true</Enabled>
        <Condition>OR</Condition>
        <VendorClass>
          <EQ>PXEClient (UEFI x64)</EQ>
        </VendorClass>
        <OptionValues>
          <OptionValue><OptionId>66</OptionId><Value>10.10.0.52</Value></OptionValue>
          <OptionValue><OptionId>67</OptionId><Value>smsboot\\x64\\wdsmgfw.efi</Value></OptionValue>
        </OptionValues>
      </Policy>
    </Policies>
    <Scopes>
      <Scope>
        <ScopeId>10.60.0.0</ScopeId>
        <Name>OFIS-PXE</Name>
        <SubnetMask>255.255.255.0</SubnetMask>
        <StartRange>10.60.0.50</StartRange>
        <EndRange>10.60.0.200</EndRange>
        <LeaseDuration>8.00:00:00</LeaseDuration>
        <State>Active</State>
        <OptionValues>
          <OptionValue><OptionId>3</OptionId><Value>10.60.0.1</Value></OptionValue>
          <OptionValue><OptionId>81</OptionId><Value>35</Value></OptionValue>
        </OptionValues>
      </Scope>
    </Scopes>
  </IPv4>
</DHCPServer>"""

        with tempfile.TemporaryDirectory() as td:
            srv, tr = _make_server(Path(td))
            try:
                res = srv.import_windows_xml(dual_sccm_xml, dry_run=False)
                assert res["imported_scopes"] == 1
                assert res["imported_policies"] == 2
                assert len(srv.cfg.server_policies) == 2
                # Windows dahili DDNS bayrağı (Option 81 = 35) statik seçenek olarak aktarılmamalı
                assert 81 not in srv.scopes.get("OFIS-PXE").cfg.options

                # 1) Eski BIOS PXE istemcisi -> SCCM-1 (10.10.0.51 + wdsnbp.com)
                p_bios = DHCPPacket(
                    op=BOOTREQUEST, xid=0x7701, giaddr=ipaddress.IPv4Address("10.60.0.1"),
                    chaddr=b"\x00\x50\x56\x10\x00\x01" + b"\x00" * 10,
                    options={OPT_MSG_TYPE: bytes([DHCPDISCOVER]),
                             OPT_VENDOR_CLASS: b"PXEClient:Arch:00000:UNDI:002001"},
                )
                await srv._handle(p_bios.build(), ("10.60.0.1", 67), tr.iface)
                o_bios = DHCPPacket.parse(tr.sent[-1])
                assert o_bios.msg_type == DHCPOFFER
                assert o_bios.options[66] == b"10.10.0.51"
                assert o_bios.options[67] == b"smsboot\\x64\\wdsnbp.com"
                assert str(o_bios.siaddr) == "10.10.0.51"

                # 2) Yeni UEFI x64 PXE istemcisi -> SCCM-2 (10.10.0.52 + wdsmgfw.efi)
                p_uefi = DHCPPacket(
                    op=BOOTREQUEST, xid=0x7702, giaddr=ipaddress.IPv4Address("10.60.0.1"),
                    chaddr=b"\x00\x50\x56\x10\x00\x02" + b"\x00" * 10,
                    options={OPT_MSG_TYPE: bytes([DHCPDISCOVER]),
                             OPT_VENDOR_CLASS: b"PXEClient:Arch:00007:UNDI:003016"},
                )
                await srv._handle(p_uefi.build(), ("10.60.0.1", 67), tr.iface)
                o_uefi = DHCPPacket.parse(tr.sent[-1])
                assert o_uefi.msg_type == DHCPOFFER
                assert o_uefi.options[66] == b"10.10.0.52"
                assert o_uefi.options[67] == b"smsboot\\x64\\wdsmgfw.efi"
                assert str(o_uefi.siaddr) == "10.10.0.52"
            finally:
                srv.store.close()

    async def test_api_security_attack_matrix(self):
        """PUT /api/v1/failover, DELETE /api/v1/scopes/.../reservations/... ve tüm kritik uç noktalar
        için yetkisiz erişim, RBAC yetki yükseltme, bozuk payload ve IP-bazlı brute-force testi."""
        with tempfile.TemporaryDirectory() as td:
            srv, _ = _make_server(Path(td))
            try:
                adm_hdr = {"Authorization": f"Bearer {srv.cfg.api.token}"}
                tok_view, _ = srv.users.issue_session("izleyici", "Izleyici", "viewer", "local")
                tok_op, _ = srv.users.issue_session("operator", "Operator", "operator", "local")
                view_hdr = {"Authorization": f"Bearer {tok_view}"}
                op_hdr = {"Authorization": f"Bearer {tok_op}"}

                async with TestClient(TestServer(create_app(srv))) as cli:
                    # 1) Yetkisiz / sahte / boş Bearer token -> TÜM hassas uçlar 401
                    sensitive = [
                        ("PUT", "/api/v1/failover"),
                        ("DELETE", "/api/v1/scopes/LAN/reservations/02:00:00:00:00:99"),
                        ("PUT", "/api/v1/ddns"),
                        ("PUT", "/api/v1/ad"),
                        ("PUT", "/api/v1/syslog"),
                        ("POST", "/api/v1/users"),
                        ("DELETE", "/api/v1/scopes/LAN"),
                        ("GET", "/api/v1/config/export"),
                        ("GET", "/metrics"),
                    ]
                    for bad_hdr in ({}, {"Authorization": "Bearer "}, {"Authorization": "Bearer sahte.token.imza"}):
                        for method, path in sensitive:
                            r = await cli.request(method, path, headers=bad_hdr, json={})
                            assert r.status == 401, (bad_hdr, method, path, r.status)

                    # 2) Viewer rolü hiçbir yazma / kullanıcı / export ucuna erişememeli (403)
                    for method, path in [
                        ("PUT", "/api/v1/failover"),
                        ("DELETE", "/api/v1/scopes/LAN/reservations/02:00:00:00:00:99"),
                        ("PUT", "/api/v1/ddns"),
                        ("POST", "/api/v1/users"),
                        ("GET", "/api/v1/users"),
                        ("GET", "/api/v1/config/export"),
                        ("DELETE", "/api/v1/leases/192.168.10.50"),
                    ]:
                        r = await cli.request(method, path, headers=view_hdr, json={})
                        assert r.status == 403, (method, path, r.status)

                    # 3) Operator rolü kendi izin listesi dışına çıkamamalı (403)
                    for method, path in [
                        ("PUT", "/api/v1/failover"),
                        ("PUT", "/api/v1/ddns"),
                        ("PUT", "/api/v1/ad"),
                        ("PUT", "/api/v1/syslog"),
                        ("PUT", "/api/v1/server/settings"),
                        ("DELETE", "/api/v1/scopes/LAN"),
                        ("POST", "/api/v1/scopes/LAN/reservations/import-csv"),
                        ("DELETE", "/api/v1/leases/bad-addresses"),
                        ("POST", "/api/v1/users"),
                        ("GET", "/api/v1/config/export"),
                    ]:
                        r = await cli.request(method, path, headers=op_hdr, json={})
                        assert r.status == 403, (method, path, r.status)

                    # 4) PUT /api/v1/failover zararlı/bozuk payload'lar 500 değil 400 dönmeli
                    for bad_body in ("[]", "null", '"str"', '{"enabled":true,"port":99999,"peer":"1.2.3.4","shared_secret":"12345678"}',
                                     '{"enabled":true,"load_balance_percent":200,"peer":"1.2.3.4","shared_secret":"12345678"}',
                                     '{"enabled":true,"peer":"1.2.3.4","shared_secret":"kisa"}'):
                        r = await cli.put("/api/v1/failover",
                                          headers={**adm_hdr, "Content-Type": "application/json"},
                                          data=bad_body)
                        assert r.status == 400, (bad_body, r.status)

                    # 5) IP bazlı kullanıcı adı püskürtme (username-spray) brute-force kilidi (20 deneme -> 429)
                    for i in range(20):
                        r = await cli.post("/api/v1/auth/login", json={"username": f"spray{i}", "password": "wrong"})
                        assert r.status == 401
                    r_blocked = await cli.post("/api/v1/auth/login", json={"username": "spray_extra", "password": "wrong"})
                    assert r_blocked.status == 429
            finally:
                srv.store.close()

    async def test_deep_untested_production_scenarios(self):
        """Daha önce test edilmemiş 6 kritik üretim senaryosu:
        1) Superscope taşması (VLAN-A dolunca VLAN-B'den dağıtım)
        2) Tek IP hariç tutma + Option 61 Client-ID + INIT-REBOOT + RENEWING
        3) Rezervasyon düzenlemede özel seçenek korunması ve çakışmada geri alma (rollback)
        4) HA Split-Brain zaman damgası çözümü + 650 kiralı çok-parçalı (multi-chunk) TCP senkron
        5) Süre dolumunda (expiry) otomatik EXPIRE geçmişi + RFC 2136 DDNS silme
        6) Sürekli kira döngüsünde SQLite WAL checkpoint + önbellek tutarlılığı."""
        import asyncio
        import base64
        import time
        import dns.message
        import dns.rcode
        import dns.tsigkeyring
        from pydhcpd.config.schema import ConfigError, FailoverSettings
        from pydhcpd.ha.failover import FOState, FailoverManager
        from pydhcpd.protocol.packet import OPT_CLIENT_ID, OPT_HOSTNAME
        from pydhcpd.storage.models import Lease, LeaseState
        from pydhcpd.storage.sqlite import LeaseStore

        # --- Senaryo 1, 2, 3, 6: Superscope spillover, tek IP exclusion, Option 61 / INIT-REBOOT / RENEW, Res Edit, WAL ---
        with tempfile.TemporaryDirectory() as td:
            cfg = parse_config({
                "server": {"name": "deep1", "transport": "udp",
                           "udp": {"listen": "127.0.0.1", "port": 16798, "interface_address": "10.80.1.1"},
                           "database": str(Path(td) / "leases.db"),
                           "backup_dir": str(Path(td) / "backups"),
                           "expiry_interval": 1},
                "logging": {"audit_enabled": False},
                "api": {"enabled": True, "listen": "127.0.0.1", "port": 18098, "token": "deep-secret-token-123456"},
                "scopes": [
                    {"name": "VLAN-A", "subnet": "10.80.1.0/24", "ranges": ["10.80.1.10-10.80.1.10"],
                     "lease_time": "1h", "options": {"3": ["10.80.1.1"]}},
                    {"name": "VLAN-B", "subnet": "10.80.2.0/24", "ranges": ["10.80.2.10-10.80.2.20"],
                     "exclusions": ["10.80.2.10"],  # Tek IP hariç tutma (tiresiz!)
                     "lease_time": "1h", "options": {"3": ["10.80.2.1"]}},
                ],
                "superscopes": [{"name": "KAMPUS", "scopes": ["VLAN-A", "VLAN-B"]}],
            })
            class _Tr:
                def __init__(self):
                    self.iface = Interface("sim0", ipaddress.IPv4Address("10.80.1.1"))
                    self.sent: list[bytes] = []
                def send(self, _iface, data, _dest, source=None):
                    self.sent.append(data)

            tr = _Tr()
            srv = DHCPServer(cfg, transport=tr)
            srv.interfaces = {tr.iface.name: tr.iface}
            try:
                # 1) VLAN-A (1 IP) dolsun
                mac1 = b"\x00\x50\x56\x80\x00\x01"
                d1 = DHCPPacket(op=BOOTREQUEST, xid=0xA1, giaddr=ipaddress.IPv4Address("10.80.1.1"),
                                chaddr=mac1 + b"\x00" * 10, options={OPT_MSG_TYPE: bytes([DHCPDISCOVER])})
                await srv._handle(d1.build(), ("10.80.1.1", 67), tr.iface)
                o1 = DHCPPacket.parse(tr.sent[-1])
                assert str(o1.yiaddr) == "10.80.1.10"
                r1 = DHCPPacket(op=BOOTREQUEST, xid=0xA1, giaddr=ipaddress.IPv4Address("10.80.1.1"),
                                chaddr=mac1 + b"\x00" * 10,
                                options={OPT_MSG_TYPE: bytes([DHCPREQUEST]),
                                         OPT_REQUESTED_IP: o1.yiaddr.packed,
                                         OPT_SERVER_ID: o1.options[OPT_SERVER_ID]})
                await srv._handle(r1.build(), ("10.80.1.1", 67), tr.iface)
                assert DHCPPacket.parse(tr.sent[-1]).msg_type == DHCPACK

                # VLAN-A doldu -> aynı giaddr (10.80.1.1) ile gelen 2. istemci Superscope taşmasıyla VLAN-B'den almalı
                # ve tek IP hariç tutulan 10.80.2.10'u ATLAYIP 10.80.2.11 almalı!
                mac2 = b"\x00\x50\x56\x80\x00\x02"
                cid2 = b"\x01\xde\xad\xbe\xef\x00\x02"
                d2 = DHCPPacket(op=BOOTREQUEST, xid=0xA2, giaddr=ipaddress.IPv4Address("10.80.1.1"),
                                chaddr=mac2 + b"\x00" * 10,
                                options={OPT_MSG_TYPE: bytes([DHCPDISCOVER]), OPT_CLIENT_ID: cid2})
                await srv._handle(d2.build(), ("10.80.1.1", 67), tr.iface)
                o2 = DHCPPacket.parse(tr.sent[-1])
                assert str(o2.yiaddr) == "10.80.2.11", str(o2.yiaddr)
                r2 = DHCPPacket(op=BOOTREQUEST, xid=0xA2, giaddr=ipaddress.IPv4Address("10.80.1.1"),
                                chaddr=mac2 + b"\x00" * 10,
                                options={OPT_MSG_TYPE: bytes([DHCPREQUEST]), OPT_CLIENT_ID: cid2,
                                         OPT_REQUESTED_IP: o2.yiaddr.packed,
                                         OPT_SERVER_ID: o2.options[OPT_SERVER_ID]})
                await srv._handle(r2.build(), ("10.80.1.1", 67), tr.iface)
                assert DHCPPacket.parse(tr.sent[-1]).msg_type == DHCPACK

                # 2) INIT-REBOOT (server_id yok) + RENEWING (ciaddr dolu)
                reboot = DHCPPacket(op=BOOTREQUEST, xid=0xA3, giaddr=ipaddress.IPv4Address("10.80.2.1"),
                                    chaddr=mac2 + b"\x00" * 10,
                                    options={OPT_MSG_TYPE: bytes([DHCPREQUEST]), OPT_CLIENT_ID: cid2,
                                             OPT_REQUESTED_IP: o2.yiaddr.packed})
                await srv._handle(reboot.build(), ("10.80.2.1", 67), tr.iface)
                assert DHCPPacket.parse(tr.sent[-1]).msg_type == DHCPACK

                renew = DHCPPacket(op=BOOTREQUEST, xid=0xA4, ciaddr=o2.yiaddr,
                                   chaddr=mac2 + b"\x00" * 10,
                                   options={OPT_MSG_TYPE: bytes([DHCPREQUEST]), OPT_CLIENT_ID: cid2})
                await srv._handle(renew.build(), ("10.80.2.11", 68), tr.iface)
                assert DHCPPacket.parse(tr.sent[-1]).msg_type == DHCPACK

                # 3) Rezervasyon düzenleme: özel option korunmalı + çakışmada eski kayıt geri yüklenmeli
                srv.add_reservation("VLAN-B", "aa:bb:cc:11:11:01", "10.80.2.50", "pc1", "ilk", {"3": ["10.80.2.254"]})
                srv.add_reservation("VLAN-B", "aa:bb:cc:11:11:02", "10.80.2.51", "pc2", "iki")
                upd = srv.update_reservation("VLAN-B", "aa:bb:cc:11:11:01", "aa:bb:cc:11:11:09", "10.80.2.52", "pc1-yeni", "guncel")
                assert upd.mac == "aa:bb:cc:11:11:09" and str(upd.ip) == "10.80.2.52" and 3 in upd.options
                try:
                    srv.update_reservation("VLAN-B", "aa:bb:cc:11:11:09", "aa:bb:cc:11:11:09", "10.80.2.51", "cakis", "hata")
                    assert False, "Çakışan IP reddedilmeliydi"
                except ValueError:
                    pass
                # Rollback doğrula: aa:bb:cc:11:11:09 hâlâ 10.80.2.52'de durmalı!
                kept = srv.scopes.get("VLAN-B").reservation_for("aa:bb:cc:11:11:09")
                assert kept is not None and str(kept.ip) == "10.80.2.52"

                # 5) Süre dolumu (expiry) -> EXPIRE geçmişi + RFC 2136 DDNS otomatik silme
                ddns_deleted = []
                secret_b64 = base64.b64encode(b"expiry-ddns-secret-key-2026!").decode("ascii")
                kr = dns.tsigkeyring.from_text({"expkey.": secret_b64})

                async def _dns_h(reader, writer):
                    try:
                        while True:
                            ln = struct.unpack("!H", await reader.readexactly(2))[0]
                            msg = dns.message.from_wire(await reader.readexactly(ln), keyring=kr)
                            ddns_deleted.append(str(msg.question[0].name))
                            resp = dns.message.make_response(msg)
                            resp.set_rcode(dns.rcode.NOERROR)
                            out = resp.to_wire()
                            writer.write(struct.pack("!H", len(out)) + out)
                            await writer.drain()
                    except asyncio.IncompleteReadError:
                        pass
                    finally:
                        writer.close()

                dsrv = await asyncio.start_server(_dns_h, "127.0.0.1", 0)
                dport = dsrv.sockets[0].getsockname()[1]
                try:
                    srv.configure_ddns({
                        "enabled": True, "server": "127.0.0.1", "port": dport, "zone": "kurum.local",
                        "mode": "always", "discard_on_expire": True, "name_protection": True,
                        "tsig_key_name": "expkey", "tsig_secret": secret_b64,
                    })
                    l_exp = srv.store.get("10.80.1.10")
                    assert l_exp is not None
                    l_exp.hostname = "gecici-pc"
                    l_exp.expires = time.time() - 10
                    srv.store.save(l_exp, touch=False)
                    mt = asyncio.create_task(srv._maintenance_loop())
                    await asyncio.sleep(1.3)
                    mt.cancel()
                    await asyncio.gather(mt, return_exceptions=True)
                    if srv._pending:
                        await asyncio.gather(*list(srv._pending))
                    assert srv.store.get("10.80.1.10").state == LeaseState.EXPIRED
                    assert any(h["action"] == "EXPIRE" and h["ip"] == "10.80.1.10" for h in srv.store.query_history(ip="10.80.1.10"))
                    assert len(ddns_deleted) >= 2  # Forward + Reverse DELETE
                finally:
                    dsrv.close()
                    await dsrv.wait_closed()

                # 6) WAL checkpoint tutarlılığı
                srv.store.checkpoint()
                assert srv.store.wal_checkpoints >= 1
            finally:
                srv.store.close()

        # --- Senaryo 4: HA Split-Brain zaman damgası çözümü + 650 kiralı multi-chunk (>500) TCP tam senkron ---
        with tempfile.TemporaryDirectory() as td:
            st1 = LeaseStore(str(Path(td) / "p.db"))
            st2 = LeaseStore(str(Path(td) / "s.db"))
            try:
                now = time.time()
                # Split-brain: aynı IP'ye iki tarafta farklı zaman damgalı kayıt
                st1.save(Lease(ip="10.90.0.1", scope="LAN", mac="aa:00:00:00:00:01", client_key="mac:aa:00:00:00:00:01",
                               hostname="eski-kayit", state=LeaseState.ACTIVE, starts=now - 100, expires=now + 3600,
                               updated=now - 50, owner="p"), touch=False)
                st2.save(Lease(ip="10.90.0.1", scope="LAN", mac="aa:00:00:00:00:02", client_key="mac:aa:00:00:00:00:02",
                               hostname="yeni-kayit", state=LeaseState.ACTIVE, starts=now - 10, expires=now + 3600,
                               updated=now, owner="s"), touch=False)
                # 650 kira (> BULK_CHUNK=500) ekle
                for i in range(2, 652):
                    ip_s = f"10.90.{i // 250}.{i % 250 + 1}"
                    st1.save(Lease(ip=ip_s, scope="LAN", mac=f"aa:bb:00:00:{i//256:02x}:{i%256:02x}",
                                   client_key=f"mac:aa:bb:00:00:{i//256:02x}:{i%256:02x}", hostname=f"pc-{i}",
                                   state=LeaseState.ACTIVE, starts=now, expires=now + 3600, updated=now, owner="p"), touch=False)

                fo_sec = FailoverManager(FailoverSettings(enabled=True, name="deep-ha", mode="hot_standby", role="secondary",
                                                          peer="127.0.0.1", listen="127.0.0.1", port=0,
                                                          shared_secret="deep-ha-secret-12345"), st2, "sec")
                await fo_sec.start()
                port = fo_sec._server.sockets[0].getsockname()[1]
                fo_pri = FailoverManager(FailoverSettings(enabled=True, name="deep-ha", mode="hot_standby", role="primary",
                                                          peer="127.0.0.1", listen="127.0.0.1", port=port,
                                                          shared_secret="deep-ha-secret-12345"), st1, "pri")
                await fo_pri.start()
                try:
                    for _ in range(40):
                        if fo_pri.state == FOState.NORMAL and fo_sec.state == FOState.NORMAL:
                            break
                        await asyncio.sleep(0.1)
                    assert fo_pri.state == FOState.NORMAL and fo_sec.state == FOState.NORMAL
                    # Her iki düğümde de 651 kira eksiksiz olmalı ve split-brain'de yeni zaman damgası kazanmalı!
                    assert len(st1.all()) == 651 and len(st2.all()) == 651
                    assert st1.get("10.90.0.1").hostname == "yeni-kayit"
                    assert st2.get("10.90.0.1").hostname == "yeni-kayit"
                finally:
                    await fo_pri.stop()
                    await fo_sec.stop()
            finally:
                st1.close()
                st2.close()

    async def test_tls_cert_upload_and_rbac(self):
        import shutil
        import subprocess
        openssl = shutil.which("openssl") or r"C:\Program Files\Git\usr\bin\openssl.exe"
        if not Path(openssl).exists():
            pytest.skip("openssl bulunamadı")
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            cert1, key1 = tdp / "c1.pem", tdp / "k1.pem"
            cert2, key2 = tdp / "c2.pem", tdp / "k2.pem"
            for c, k, cn in ((cert1, key1, "dhcp.kurum.local"), (cert2, key2, "other.kurum.local")):
                subprocess.run([
                    openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", str(k), "-out", str(c), "-days", "365",
                    "-subj", f"/CN={cn}/O=PyDHCPdTest",
                ], check=True, capture_output=True)

            srv, _ = _make_server(tdp)
            srv.cfg.path = str(tdp / "config.yaml")
            headers = {"Authorization": f"Bearer {srv.cfg.api.token}"}
            try:
                async with TestClient(TestServer(create_app(srv))) as cli:
                    # 1) İlk durum: TLS kapalı
                    r0 = await cli.get("/api/v1/tls", headers=headers)
                    assert r0.status == 200
                    d0 = await r0.json()
                    assert d0["enabled"] is False

                    # 2) Bozuk PEM veya uyumsuz anahtar -> 400
                    r_bad = await cli.post("/api/v1/tls/upload", headers=headers, json={
                        "cert_pem": "not a cert", "key_pem": "not a key",
                    })
                    assert r_bad.status == 400
                    r_mis = await cli.post("/api/v1/tls/upload", headers=headers, json={
                        "cert_pem": cert1.read_text(encoding="utf-8"),
                        "key_pem": key2.read_text(encoding="utf-8"),
                    })
                    assert r_mis.status == 400

                    # 3) Geçerli sertifika + uyumlu anahtar -> 200 ve bilgiler parse edilmeli
                    r_ok = await cli.post("/api/v1/tls/upload", headers=headers, json={
                        "cert_pem": cert1.read_text(encoding="utf-8"),
                        "key_pem": key1.read_text(encoding="utf-8"),
                    })
                    assert r_ok.status == 200
                    d_ok = await r_ok.json()
                    assert d_ok["enabled"] is True
                    assert d_ok["subject"] == "dhcp.kurum.local"
                    assert d_ok["restart_required"] is True
                    assert d_ok["days_left"] is not None and d_ok["days_left"] >= 360
                    assert Path(d_ok["cert_path"]).exists()
                    assert Path(d_ok["key_path"]).exists()

                    # 4) RBAC: operatör ve izleyici /api/v1/tls'e erişememeli (403)
                    srv.users.create_user("op_tls", display_name="Operatör TLS", role="operator", password="OpPass123!")
                    srv.users.create_user("vw_tls", display_name="İzleyici TLS", role="viewer", password="VwPass123!")
                    for uname, pw in (("op_tls", "OpPass123!"), ("vw_tls", "VwPass123!")):
                        rl = await cli.post("/api/v1/auth/login", json={"username": uname, "password": pw})
                        tok = (await rl.json())["token"]
                        uh = {"Authorization": f"Bearer {tok}"}
                        assert (await cli.get("/api/v1/tls", headers=uh)).status == 403
                        assert (await cli.post("/api/v1/tls/upload", headers=uh, json={
                            "cert_pem": cert1.read_text(encoding="utf-8"),
                            "key_pem": key1.read_text(encoding="utf-8"),
                        })).status == 403
            finally:
                srv.store.close()

    async def test_policy_range_enforced_on_init_reboot_and_renew_request(self):
        import time
        from pydhcpd.protocol.packet import DHCPNAK, OPT_REQUESTED_IP, OPT_VENDOR_CLASS
        from pydhcpd.storage.models import Lease, LeaseState
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            cfg = parse_config({
                "server": {"name": "pol-nak", "interfaces": ["eth0"], "database": str(tdp / "db.sqlite"),
                           "audit_dir": str(tdp / "audit"), "authoritative": True, "ping_check_enabled": False},
                "scopes": [{
                    "name": "LAN",
                    "subnet": "172.16.0.0/16",
                    "ranges": ["172.16.0.50-172.16.0.200"],
                    "lease_time": "8d",
                    "policies": [{
                        "name": "PXE-UEFI",
                        "order": 1,
                        "conditions": [{"field": "vendor_class", "operator": "equals", "values": ["PXEClient:Arch:00007*"]}],
                        "ranges": ["172.16.0.50-172.16.0.60"],
                        "lease_time": "2h",
                    }],
                }],
            })
            class _Tr:
                def __init__(self):
                    self.iface = Interface(name="eth0", address=ipaddress.IPv4Address("172.16.0.1"))
                    self.sent: list[bytes] = []

                def send(self, iface, data, dest, source=None):
                    self.sent.append(data)

            tr = _Tr()
            srv = DHCPServer(cfg, transport=tr)
            srv.interfaces = {"eth0": tr.iface}
            try:
                pc_mac = bytes.fromhex("021122334455")
                # 1) Normal Windows PC, INIT-REBOOT ile doğrudan PXE aralığındaki 172.16.0.51'i isterse -> NAK!
                req_init = DHCPPacket(
                    op=BOOTREQUEST, xid=0x101, chaddr=pc_mac,
                    options={OPT_MSG_TYPE: bytes([DHCPREQUEST]),
                             OPT_REQUESTED_IP: ipaddress.IPv4Address("172.16.0.51").packed},
                )
                tr.sent.clear()
                await srv._handle(req_init.build(), ("0.0.0.0", 68), tr.iface)
                assert len(tr.sent) == 1
                assert DHCPPacket.parse(tr.sent[0]).msg_type == DHCPNAK

                # 2) Daha önceden 172.16.0.51 kirası olan normal PC RENEW gönderirse -> NAK (aralık dışına taşınmalı)!
                now = time.time()
                srv.store.save(Lease(ip="172.16.0.51", scope="LAN", mac="02:11:22:33:44:55",
                                     client_key="mac:02:11:22:33:44:55", hostname="PC-TEST-01",
                                     state=LeaseState.ACTIVE, starts=now - 100, expires=now + 3600,
                                     updated=now - 100, owner="pol-nak"))
                req_renew = DHCPPacket(
                    op=BOOTREQUEST, xid=0x102, chaddr=pc_mac,
                    ciaddr=ipaddress.IPv4Address("172.16.0.51"),
                    options={OPT_MSG_TYPE: bytes([DHCPREQUEST])},
                )
                tr.sent.clear()
                await srv._handle(req_renew.build(), ("172.16.0.51", 68), tr.iface)
                assert len(tr.sent) == 1
                assert DHCPPacket.parse(tr.sent[0]).msg_type == DHCPNAK

                # 3) Gerçek PXE istemcisi 172.16.0.52 için INIT-REBOOT/REQUEST gönderirse -> ACK!
                pxe_mac = bytes.fromhex("88aeddf04b89")
                req_pxe = DHCPPacket(
                    op=BOOTREQUEST, xid=0x103, chaddr=pxe_mac,
                    options={OPT_MSG_TYPE: bytes([DHCPREQUEST]),
                             OPT_REQUESTED_IP: ipaddress.IPv4Address("172.16.0.52").packed,
                             OPT_VENDOR_CLASS: b"PXEClient:Arch:00007:UNDI:003016"},
                )
                tr.sent.clear()
                await srv._handle(req_pxe.build(), ("0.0.0.0", 68), tr.iface)
                assert len(tr.sent) == 1
                assert DHCPPacket.parse(tr.sent[0]).msg_type == DHCPACK
            finally:
                srv.store.close()
                srv.v6.store.close()
                srv.audit.close()

    async def test_windows_xml_export_roundtrip_and_rbac(self):
        import xml.etree.ElementTree as ET
        from pydhcpd.tools.win_import import parse_windows_dhcp_xml
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            cfg = parse_config({
                "server": {"name": "exp-srv", "interfaces": ["eth0"], "database": str(tdp / "db.sqlite"),
                           "audit_dir": str(tdp / "audit")},
                "api": {"token": "exp-tok-123"},
                "server_options": {"dns_servers": ["172.16.0.10", "172.16.0.11"], "domain_name": "kurum.local"},
                "filters": {"allow": {"enabled": True, "macs": ["aa:bb:cc:11:22:33"]}, "deny": {"enabled": True, "macs": ["de:ad:be:ef:00:01"]}},
                "scopes": [{
                    "name": "Kullanici",
                    "description": "Merkez VLAN",
                    "subnet": "172.16.0.0/16",
                    "ranges": ["172.16.0.50-172.16.2.254"],
                    "exclusions": ["172.16.0.100-172.16.0.110"],
                    "lease_time": "8d",
                    "options": {"router": "172.16.0.1"},
                    "reservations": [
                        {"mac": "00:11:22:33:44:55", "ip": "172.16.0.20", "hostname": "yazici1", "description": "Kat1"},
                    ],
                    "policies": [{
                        "name": "PXE-UEFI",
                        "order": 1,
                        "conditions": [{"field": "vendor_class", "operator": "equals", "values": ["PXEClient:Arch:00007*"]}],
                        "ranges": ["172.16.0.50-172.16.0.60"],
                        "lease_time": "2h",
                        "options": {66: "172.16.0.25", 67: r"smsboot\x64\wdsmgfw.efi"},
                    }],
                }],
            })
            srv = DHCPServer(cfg)
            hdr = {"Authorization": f"Bearer {cfg.api.token}"}
            try:
                async with TestClient(TestServer(create_app(srv))) as cli:
                    r = await cli.get("/api/v1/export/windows-xml?leases=1", headers=hdr)
                    assert r.status == 200
                    assert "xml" in r.headers.get("Content-Type", "")
                    xml_txt = await r.text()
                    # Geçerli XML ve Microsoft şeması
                    root = ET.fromstring(xml_txt)
                    assert root.tag.endswith("DHCPServer")
                    # Geri ayrıştırma (round-trip) kayıpsız olmalı
                    parsed = parse_windows_dhcp_xml(xml_txt)
                    assert parsed["summary"]["scopes"] == 1
                    assert parsed["summary"]["reservations"] == 1
                    assert parsed["summary"]["exclusions"] == 1
                    assert parsed["summary"]["scope_policies"] == 1
                    assert parsed["summary"]["filters_allow"] == 1
                    assert parsed["summary"]["filters_deny"] == 1
                    sc0 = parsed["scopes"][0]
                    assert sc0["name"] == "Kullanici"
                    assert sc0["lease_time"] == 8 * 86400
                    assert sc0["reservations"][0]["mac"] == "00:11:22:33:44:55"
                    assert sc0["policies"][0]["name"] == "PXE-UEFI"
                    assert sc0["policies"][0]["ranges"] == ["172.16.0.50-172.16.0.60"]
                    assert sc0["policies"][0]["lease_time"] == 7200

                    # RBAC: operatör ve izleyici 403 almalı
                    srv.users.create_user("op_exp", display_name="Op", role="operator", password="OpPass123!")
                    rl = await cli.post("/api/v1/auth/login", json={"username": "op_exp", "password": "OpPass123!"})
                    tok = (await rl.json())["token"]
                    assert (await cli.get("/api/v1/export/windows-xml", headers={"Authorization": f"Bearer {tok}"})).status == 403
            finally:
                srv.store.close()
                srv.v6.store.close()
                srv.audit.close()

    async def test_reservation_pulls_live_hostname_from_dhcp(self):
        from pydhcpd.protocol.packet import OPT_HOSTNAME, OPT_REQUESTED_IP, OPT_SERVER_ID
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            cfg = parse_config({
                "server": {"name": "host-sync", "interfaces": ["eth0"], "database": str(tdp / "db.sqlite"),
                           "audit_dir": str(tdp / "audit"), "ping_check": {"enabled": False}},
                "api": {"token": "sync-tok-1234567890"},
                "scopes": [{
                    "name": "LAN",
                    "subnet": "172.16.0.0/16",
                    "ranges": ["172.16.0.50-172.16.0.200"],
                    "reservations": [
                        {"mac": "aa:bb:cc:11:22:33", "ip": "172.16.0.25", "hostname": "ilk-ad"},
                    ],
                }],
            })
            cfg.path = str(tdp / "config.yaml")

            class _Tr:
                def __init__(self):
                    self.iface = Interface(name="eth0", address=ipaddress.IPv4Address("172.16.0.1"))
                    self.sent = []

                def send(self, iface, data, dest, source=None):
                    self.sent.append(data)

            tr = _Tr()
            srv = DHCPServer(cfg, transport=tr)
            srv.interfaces = {"eth0": tr.iface}
            hdr = {"Authorization": f"Bearer {cfg.api.token}"}
            try:
                mac_b = bytes.fromhex("aabbcc112233")
                # 1) Cihaz gerçek adıyla ("GERCEK-PC-01") DISCOVER + REQUEST yaparsa rezervasyon adı da güncellenmeli
                await srv._handle(DHCPPacket(
                    op=BOOTREQUEST, xid=1, chaddr=mac_b,
                    options={OPT_MSG_TYPE: bytes([DHCPDISCOVER]), OPT_HOSTNAME: b"GERCEK-PC-01"},
                ).build(), ("0.0.0.0", 68), tr.iface)
                await srv._handle(DHCPPacket(
                    op=BOOTREQUEST, xid=2, chaddr=mac_b,
                    options={OPT_MSG_TYPE: bytes([DHCPREQUEST]),
                             OPT_REQUESTED_IP: ipaddress.IPv4Address("172.16.0.25").packed,
                             OPT_SERVER_ID: ipaddress.IPv4Address("172.16.0.1").packed,
                             OPT_HOSTNAME: b"GERCEK-PC-01"},
                ).build(), ("0.0.0.0", 68), tr.iface)

                res_obj = srv.scopes.get("LAN").reservation_for("aa:bb:cc:11:22:33")
                assert res_obj is not None and res_obj.hostname == "GERCEK-PC-01"

                async with TestClient(TestServer(create_app(srv))) as cli:
                    r_all = await cli.get("/api/v1/reservations", headers=hdr)
                    assert r_all.status == 200
                    items = await r_all.json()
                    assert items[0]["hostname"] == "GERCEK-PC-01"

                    # 2) Yönetici adını düzenlerse hem rezervasyon hem kira anında güncellenmeli
                    r_up = await cli.put("/api/v1/scopes/LAN/reservations/aa:bb:cc:11:22:33", headers=hdr, json={
                        "mac": "aa:bb:cc:11:22:33", "ip": "172.16.0.25", "hostname": "MUHASEBE-01", "description": "Test",
                    })
                    assert r_up.status == 200
                    items2 = await (await cli.get("/api/v1/reservations", headers=hdr)).json()
                    assert items2[0]["hostname"] == "MUHASEBE-01"

                    # 3) Option 12 göndermeden yeni sabit IP alan cihaz da rezervasyon adını kiradan göstermeli
                    r_add = await cli.post("/api/v1/scopes/LAN/reservations", headers=hdr, json={
                        "mac": "aa:bb:cc:11:22:44", "ip": "172.16.0.26", "hostname": "YAZICI-KAT3",
                    })
                    assert r_add.status == 201
                    await srv._handle(DHCPPacket(
                        op=BOOTREQUEST, xid=3, chaddr=bytes.fromhex("aabbcc112244"),
                        options={OPT_MSG_TYPE: bytes([DHCPREQUEST]),
                                 OPT_REQUESTED_IP: ipaddress.IPv4Address("172.16.0.26").packed,
                                 OPT_SERVER_ID: ipaddress.IPv4Address("172.16.0.1").packed},
                    ).build(), ("0.0.0.0", 68), tr.iface)
                    leases = await (await cli.get("/api/v1/leases", headers=hdr)).json()
                    prn = [l for l in leases if l["ip"] == "172.16.0.26"][0]
                    assert prn["hostname"] == "YAZICI-KAT3"
            finally:
                srv.store.close()
                srv.v6.store.close()
                srv.audit.close()
