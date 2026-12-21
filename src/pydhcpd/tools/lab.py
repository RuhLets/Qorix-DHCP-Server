"""Qorix DHCP — Sanal Makine / İstemci Test Laboratuvarı (http://127.0.0.1:8090/).

Özellikler:
- Gerçek VLAN / DHCP Relay (giaddr) simülasyonu (her VLAN kendi havuzundan IP çeker)
- Tekli, VLAN bazlı veya tüm makineleri tek tıkla silme (opsiyonel DHCPRELEASE ile)
- Otomatik İstek / Canlı Trafik Simülatörü (cihazlar kullanıcıyı beklemeden otomatik DORA & Renew atar)
- Gerçek UDP DHCPv4 (Primary :6767 / Secondary :6768) ve DHCPv6 (:5471) paketleri
"""
from __future__ import annotations

import asyncio
import random
import socket
import time
from dataclasses import asdict, dataclass, field
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path

from aiohttp import ClientSession, ClientTimeout, web
import yaml

from ..protocol.options import decode_option, option_name
from ..protocol.packet import (BOOTREQUEST, DHCPACK, DHCPDECLINE, DHCPDISCOVER, DHCPNAK,
                               DHCPRELEASE, DHCPREQUEST, OPT_HOSTNAME, OPT_MSG_TYPE, OPT_PRL,
                               OPT_RELAY_AGENT, OPT_REQUESTED_IP, OPT_SERVER_ID, OPT_VENDOR_CLASS,
                               RAI_CIRCUIT_ID, RAI_REMOTE_ID, ZERO_IP, DHCPPacket)
from .simulator import _mac_bytes, _send_and_recv, sar_v6

TARGETS_V4 = [("127.0.0.1", 6767), ("127.0.0.1", 6768)]
TARGET_V6 = ("::1", 5471)
PRIMARY_API = "http://127.0.0.1:8067"


def _read_primary_token() -> str:
    for p in (Path("config/dev-ha-primary.yaml"), Path("config/dev-windows.yaml"), Path("config/demo.yaml")):
        if p.exists():
            try:
                data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
                tok = str((data.get("api") or {}).get("token", ""))
                if tok:
                    return tok
            except Exception:  # noqa: BLE001
                pass
    return "dev-super-secret-token-123456"


async def _fetch_live_vlans() -> list[dict]:
    """Qorix birincil sunucusundaki aktif IPv4 havuzlarını otomatik VLAN olarak çeker."""
    tok = _read_primary_token()
    try:
        async with ClientSession(timeout=ClientTimeout(total=2.0)) as sess:
            async with sess.get(f"{PRIMARY_API}/api/v1/scopes",
                                headers={"Authorization": f"Bearer {tok}"}) as resp:
                if resp.status != 200:
                    return []
                scopes = await resp.json()
        out: list[dict] = []
        for sc in scopes:
            net = IPv4Network(sc["subnet"], strict=False)
            opts = sc.get("options") or {}
            router = opts.get("router")
            if isinstance(router, list) and router:
                gw = str(router[0])
            elif isinstance(router, str) and router:
                gw = router
            else:
                gw = str(net.network_address + 1)
            out.append({
                "name": sc["name"],
                "label": f"{sc['name']} — {sc['subnet']} (Relay: {gw})",
                "giaddr": gw,
                "live": True,
            })
        return out
    except Exception:  # noqa: BLE001
        return []


@dataclass
class CiscoSwitch:
    id: str
    name: str
    model: str = "Cisco Catalyst 9200L-24P"
    mac: str = "00:1b:d5:10:01:01"     # Gerçek Cisco Systems OUI
    ports: int = 24
    vlan: str = "VLAN-10"
    mgmt_ip: str = ""
    mgmt_state: str = "offline"


@dataclass
class VirtualMachine:
    id: str
    hostname: str
    mac: str
    kind: str                          # pc | phone | printer | pxe_uefi | pxe_bios | switch
    vendor_class: str = ""
    client_arch: int | None = None     # 0=BIOS, 7=UEFI x64
    vlan: str = "VLAN-10"
    giaddr: str = "192.168.10.1"       # Boş ise yerel arayüz; dolu ise DHCP Relay (VLAN ağ geçidi)
    switch_id: str = ""                # Bağlı olduğu Cisco Switch ID
    switch_name: str = ""              # Option 82 Remote-ID (Switch Adı)
    switch_port: str = ""              # Option 82 Circuit-ID (örn: Gi1/0/5)
    state: str = "offline"             # offline | online | declined | error
    ip: str = ""
    ipv6: str = ""
    server_port: int | None = None
    server_id: str = ""
    router: str = ""
    dns: str = ""
    lease_time: int = 0
    leased_at: float = 0.0
    pxe_server: str = ""
    pxe_file: str = ""
    rtt_ms: float = 0.0
    last_event: str = "Bağlanmayı bekliyor..."
    logs: list[str] = field(default_factory=list)


def _seed_switches() -> dict[str, CiscoSwitch]:
    return {
        "sw-1": CiscoSwitch(
            id="sw-1", name="SW-KAT1-C9200", model="Cisco Catalyst 9200L-24P",
            mac="00:1b:d5:10:01:01", ports=24, vlan="VLAN-10",
        ),
    }


def _encode_opt82(circuit_id: str, remote_id: str) -> bytes | None:
    parts = bytearray()
    if circuit_id:
        c = circuit_id.encode("ascii", errors="ignore")[:64]
        parts += bytes([RAI_CIRCUIT_ID, len(c)]) + c
    if remote_id:
        r = remote_id.encode("ascii", errors="ignore")[:64]
        parts += bytes([RAI_REMOTE_ID, len(r)]) + r
    return bytes(parts) if parts else None


def _default_vlans() -> list[dict]:
    return [
        {"name": "VLAN-10", "label": "VLAN 10 — Merkez (192.168.10.0/24)", "giaddr": "192.168.10.1"},
        {"name": "VLAN-20", "label": "VLAN 20 — Personel (192.168.20.0/24)", "giaddr": "192.168.20.1"},
        {"name": "VLAN-30", "label": "VLAN 30 — Misafir (192.168.30.0/24)", "giaddr": "192.168.30.1"},
        {"name": "VLAN-40", "label": "VLAN 40 — VoIP / Kamera (10.40.0.0/24)", "giaddr": "10.40.0.1"},
    ]


def _seed_machines() -> dict[str, VirtualMachine]:
    presets = [
        VirtualMachine("vm-1", "MUHASEBE-PC-01", "02:10:aa:00:00:01", "pc", "MSFT 5.0",
                       vlan="VLAN-10", giaddr="192.168.10.1", switch_id="sw-1", switch_name="SW-KAT1-C9200", switch_port="Gi1/0/1"),
        VirtualMachine("vm-2", "IK-LAPTOP-02", "02:10:aa:00:00:02", "pc", "MSFT 5.0",
                       vlan="VLAN-10", giaddr="192.168.10.1", switch_id="sw-1", switch_name="SW-KAT1-C9200", switch_port="Gi1/0/2"),
        VirtualMachine("vm-3", "YAZICI-KAT2", "aa:bb:cc:dd:ee:01", "printer", "HP LaserJet",
                       vlan="VLAN-10", giaddr="192.168.10.1", switch_id="sw-1", switch_name="SW-KAT1-C9200", switch_port="Gi1/0/3"),
        VirtualMachine("vm-4", "YEALINK-TEL-01", "00:15:65:10:00:04", "phone", "Yealink SIP-T54W",
                       vlan="VLAN-10", giaddr="192.168.10.1", switch_id="sw-1", switch_name="SW-KAT1-C9200", switch_port="Gi1/0/4"),
        VirtualMachine("vm-5", "SCCM-UEFI-PC", "02:10:aa:00:00:05", "pxe_uefi",
                       "PXEClient:Arch:00007:UNDI:003016", client_arch=7,
                       vlan="VLAN-10", giaddr="192.168.10.1", switch_id="sw-1", switch_name="SW-KAT1-C9200", switch_port="Gi1/0/5"),
        VirtualMachine("vm-6", "SCCM-BIOS-PC", "02:10:aa:00:00:06", "pxe_bios",
                       "PXEClient:Arch:00000:UNDI:002001", client_arch=0,
                       vlan="VLAN-10", giaddr="192.168.10.1", switch_id="sw-1", switch_name="SW-KAT1-C9200", switch_port="Gi1/0/6"),
    ]
    return {m.id: m for m in presets}


def _relay_ip(vm: VirtualMachine) -> IPv4Address:
    try:
        return IPv4Address(vm.giaddr.strip()) if vm.giaddr and vm.giaddr.strip() else ZERO_IP
    except ValueError:
        return ZERO_IP


def _vm_dora(vm: VirtualMachine) -> VirtualMachine:
    t0 = time.perf_counter()
    xid = random.randint(1, 0xFFFFFFFF)
    chaddr = _mac_bytes(vm.mac)
    giaddr = _relay_ip(vm)
    prl = bytes([1, 3, 6, 15, 42, 51, 58, 59, 66, 67])
    opts: dict[int, bytes] = {OPT_MSG_TYPE: bytes([DHCPDISCOVER]), OPT_PRL: prl,
                              OPT_HOSTNAME: vm.hostname.encode()}
    if vm.vendor_class:
        opts[OPT_VENDOR_CLASS] = vm.vendor_class.encode()
    if vm.client_arch is not None:
        opts[93] = vm.client_arch.to_bytes(2, "big")
    opt82 = _encode_opt82(vm.switch_port, vm.switch_name)
    if opt82:
        opts[OPT_RELAY_AGENT] = opt82

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    try:
        disc = DHCPPacket(op=BOOTREQUEST, xid=xid, chaddr=chaddr, giaddr=giaddr, options=opts)
        res = _send_and_recv(sock, disc, TARGETS_V4, 3.5, xid)
        if res is None:
            vm.state = "error"
            vm.last_event = f"OFFER gelmedi ({vm.vlan} havuzu tanımlı/aktif mi?)"
            vm.logs.insert(0, f"[{time.strftime('%H:%M:%S')}] HATA ({vm.vlan}): OFFER yanıtı yok")
            vm.logs = vm.logs[:8]
            return vm
        offer, srv_addr = res
        sid = offer.server_id
        req_opts = dict(opts)
        req_opts[OPT_MSG_TYPE] = bytes([DHCPREQUEST])
        req_opts[OPT_REQUESTED_IP] = offer.yiaddr.packed
        if sid:
            req_opts[OPT_SERVER_ID] = sid.packed
        req = DHCPPacket(op=BOOTREQUEST, xid=xid, chaddr=chaddr, giaddr=giaddr, options=req_opts)
        res2 = _send_and_recv(sock, req, TARGETS_V4, 1.5, xid)
        if res2 is None:
            vm.state = "error"
            vm.last_event = "ACK yanıtı gelmedi"
            return vm
        ack, srv_addr = res2
        if ack.msg_type == DHCPNAK:
            vm.state = "error"
            vm.last_event = "DHCPNAK: " + ack.options.get(56, b"").decode(errors="replace")
            return vm
        decoded = {option_name(c): decode_option(c, v) for c, v in ack.options.items()}
        vm.state = "online"
        vm.ip = str(ack.yiaddr)
        vm.server_port = srv_addr[1]
        vm.server_id = str(ack.server_id or "")
        vm.router = ", ".join(decoded.get("router", [])) if isinstance(decoded.get("router"), list) else str(decoded.get("router", ""))
        vm.dns = ", ".join(decoded.get("dns_servers", [])) if isinstance(decoded.get("dns_servers"), list) else ""
        vm.lease_time = int(decoded.get("lease_time", 0))
        vm.leased_at = time.time()
        vm.pxe_server = str(ack.siaddr) if ack.siaddr != ZERO_IP else str(decoded.get("tftp_server_name", ""))
        vm.pxe_file = ack.file.decode(errors="ignore") or str(decoded.get("bootfile_name", ""))
        vm.rtt_ms = round((time.perf_counter() - t0) * 1000, 2)
        srv_lbl = "Primary" if vm.server_port == 6767 else "Secondary"
        vm.last_event = f"IP alındı: {vm.ip} ({srv_lbl}, {vm.rtt_ms} ms)"
        vm.logs.insert(0, f"[{time.strftime('%H:%M:%S')}] DORA OK [{vm.vlan}] -> {vm.ip} ({srv_lbl})")
        vm.logs = vm.logs[:8]
        return vm
    finally:
        sock.close()


def _vm_action(vm: VirtualMachine, action: str) -> VirtualMachine:
    if action == "connect":
        return _vm_dora(vm)
    if action == "v6":
        try:
            r = sar_v6(TARGET_V6[0], TARGET_V6[1])
            vm.ipv6 = r["ip"]
            vm.last_event = f"IPv6 alındı: {vm.ipv6} ({r['rtt_ms']} ms)"
            vm.logs.insert(0, f"[{time.strftime('%H:%M:%S')}] DHCPv6 OK -> {vm.ipv6}")
        except Exception as e:  # noqa: BLE001
            vm.last_event = f"IPv6 hatası: {e}"
        vm.logs = vm.logs[:8]
        return vm
    if not vm.ip or not vm.server_port:
        vm.last_event = "Önce IP almanız gerekiyor"
        return vm
    target = ("127.0.0.1", vm.server_port)
    chaddr = _mac_bytes(vm.mac)
    ip = IPv4Address(vm.ip)
    giaddr = _relay_ip(vm)
    sid = IPv4Address(vm.server_id) if vm.server_id else IPv4Address("192.168.10.1")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    try:
        xid = random.randint(1, 0xFFFFFFFF)
        if action == "renew":
            ropts = {OPT_MSG_TYPE: bytes([DHCPREQUEST]), OPT_HOSTNAME: vm.hostname.encode()}
            opt82 = _encode_opt82(vm.switch_port, vm.switch_name)
            if opt82:
                ropts[OPT_RELAY_AGENT] = opt82
            pkt = DHCPPacket(op=BOOTREQUEST, xid=xid, chaddr=chaddr, ciaddr=ip, giaddr=giaddr,
                             options=ropts)
            res = _send_and_recv(sock, pkt, [target], 1.5, xid)
            if res and res[0].msg_type == DHCPACK:
                vm.leased_at = time.time()
                vm.last_event = f"Kira yenilendi ({vm.ip})"
                vm.logs.insert(0, f"[{time.strftime('%H:%M:%S')}] RENEW OK -> {vm.ip}")
            else:
                vm.state = "offline"
                vm.ip = ""
                vm.last_event = "Yenileme başarısız, yeniden bağlanacak"
        elif action == "release":
            pkt = DHCPPacket(op=BOOTREQUEST, xid=xid, chaddr=chaddr, ciaddr=ip,
                             options={OPT_MSG_TYPE: bytes([DHCPRELEASE]), OPT_SERVER_ID: sid.packed})
            sock.sendto(pkt.build(), target)
            old = vm.ip
            vm.state = "offline"
            vm.ip = ""
            vm.last_event = f"IP bırakıldı ({old})"
            vm.logs.insert(0, f"[{time.strftime('%H:%M:%S')}] RELEASE -> {old}")
        elif action == "decline":
            pkt = DHCPPacket(op=BOOTREQUEST, xid=xid, chaddr=chaddr,
                             options={OPT_MSG_TYPE: bytes([DHCPDECLINE]),
                                      OPT_REQUESTED_IP: ip.packed, OPT_SERVER_ID: sid.packed})
            sock.sendto(pkt.build(), target)
            old = vm.ip
            vm.state = "declined"
            vm.ip = ""
            vm.last_event = f"Çakışma bildirildi (DECLINE -> {old} BAD_ADDRESS)"
            vm.logs.insert(0, f"[{time.strftime('%H:%M:%S')}] DECLINE -> {old}")
        vm.logs = vm.logs[:8]
        return vm
    finally:
        sock.close()


LAB_HTML = """<!DOCTYPE html>
<html lang="tr">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Qorix — VLAN & Sanal Makine Test Laboratuvarı</title>
<style>
  :root { --bg:#090f1d; --card:#10182b; --card2:#152038; --b:#1f2e4d; --t:#f1f5f9; --m:#94a3b8; --acc:#3b82f6; --ok:#10b981; --warn:#f59e0b; --err:#ef4444; }
  *{box-sizing:border-box;margin:0;padding:0}
  body{font-family:"Inter","Segoe UI",sans-serif;background:var(--bg);color:var(--t);padding:22px 26px;font-size:13.5px}
  .top{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;margin-bottom:18px;padding-bottom:14px;border-bottom:1px solid var(--b)}
  h1{font-size:20px;font-weight:800;letter-spacing:-.3px} .sub{color:var(--m);font-size:12.5px;margin-top:3px}
  .bar{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
  .btn{background:linear-gradient(135deg,#2563eb,#4f46e5);color:#fff;border:none;padding:8px 14px;border-radius:9px;cursor:pointer;font-weight:600;font-size:12.5px;transition:.15s}
  .btn:hover{filter:brightness(1.08);transform:translateY(-1px)}
  .btn-g{background:var(--card2);border:1px solid var(--b);color:var(--t)}
  .btn-ok{background:rgba(16,185,129,.18);color:#34d399;border:1px solid rgba(16,185,129,.35)}
  .btn-w{background:rgba(245,158,11,.18);color:#fbbf24;border:1px solid rgba(245,158,11,.35)}
  .btn-d{background:rgba(239,68,68,.18);color:#f87171;border:1px solid rgba(239,68,68,.35)}
  .btn-d:hover{background:#dc2626;color:#fff}
  .btn-sm{padding:5px 10px;font-size:11.5px;border-radius:7px}
  .stats{display:flex;gap:10px;flex-wrap:wrap;margin-bottom:14px;align-items:center}
  .stat-pill{background:var(--card);border:1px solid var(--b);border-radius:10px;padding:7px 14px;font-size:12.5px;display:inline-flex;align-items:center;gap:8px}
  .dot{width:8px;height:8px;border-radius:50%;display:inline-block}
  .pulse{animation:pulse 1.5s infinite}
  @keyframes pulse{0%,100%{opacity:1}50%{opacity:.35}}
  .panel{background:var(--card);border:1px solid var(--b);border-radius:12px;padding:13px 15px;margin-bottom:14px;display:flex;gap:8px;flex-wrap:wrap;align-items:center}
  .grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(335px,1fr));gap:14px}
  .vm{background:var(--card);border:1px solid var(--b);border-radius:14px;padding:16px;display:flex;flex-direction:column;gap:9px;transition:.15s}
  .vm.online{border-color:rgba(16,185,129,.42)} .vm.error{border-color:rgba(239,68,68,.48)}
  .vm-h{display:flex;justify-content:space-between;align-items:flex-start;gap:8px}
  .vm-name{font-size:14.5px;font-weight:700} .mono{font-family:ui-monospace,Consolas,monospace;font-size:12px}
  .badge{padding:3px 9px;border-radius:99px;font-size:11px;font-weight:700;display:inline-flex;align-items:center;gap:4px}
  .b-on{background:rgba(16,185,129,.16);color:#34d399} .b-off{background:var(--card2);color:var(--m)} .b-err{background:rgba(239,68,68,.16);color:#f87171}
  .b-vlan{background:rgba(59,130,246,.16);color:#60a5fa;border:1px solid rgba(59,130,246,.3)}
  .info{background:var(--card2);border:1px solid var(--b);border-radius:10px;padding:9px 11px;line-height:1.75;font-size:12px;color:var(--m)}
  .info b{color:var(--t)}
  .acts{display:flex;gap:6px;flex-wrap:wrap}
  .log{font-size:11px;color:var(--m);max-height:56px;overflow-y:auto;line-height:1.55}
  input,select{background:var(--card2);border:1px solid var(--b);color:var(--t);padding:7px 10px;border-radius:8px;font-size:12.5px}
  .toast{position:fixed;bottom:20px;right:20px;background:#1e293b;color:#fff;border-left:4px solid #10b981;padding:11px 16px;border-radius:9px;font-size:13px;display:none;z-index:99;box-shadow:0 12px 30px rgba(0,0,0,.4)}
  .toast.show{display:block}
  .sw-wrap{display:flex;flex-direction:column;gap:12px;margin-bottom:14px}
  .sw-chassis{background:linear-gradient(180deg,#162033,#0e1626);border:1px solid #2b3f66;border-radius:12px;padding:12px 14px}
  .sw-hdr{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:10px}
  .sw-brand{display:inline-flex;align-items:center;gap:8px;font-weight:800;font-size:13.5px;color:#38bdf8}
  .sw-ports{display:grid;grid-template-columns:repeat(auto-fill,minmax(54px,1fr));gap:5px}
  .sw-port{background:#0b1120;border:1px solid #233354;border-radius:6px;padding:4px 3px;text-align:center;cursor:pointer;transition:.12s;font-family:ui-monospace,Consolas,monospace;font-size:10.5px;color:var(--m)}
  .sw-port:hover{border-color:#60a5fa;transform:translateY(-1px)}
  .sw-port.on{border-color:rgba(16,185,129,.65);background:rgba(16,185,129,.12);color:#34d399}
  .sw-port.off{border-color:rgba(245,158,11,.55);background:rgba(245,158,11,.1);color:#fbbf24}
  .sw-port .led{width:6px;height:6px;border-radius:50%;margin:0 auto 3px;background:#334155}
  .sw-port.on .led{background:#10b981;box-shadow:0 0 6px #10b981}
  .sw-port.off .led{background:#f59e0b}
</style>
</head>
<body>
  <div class="top">
    <div>
      <h1>Qorix — VLAN & Sanal Makine DHCP Test Laboratuvarı</h1>
      <div class="sub">Her VLAN kendi DHCP Relay (giaddr) adresiyle ilgili havuzdan IP çeker • Cihazlar otomatik istek atar</div>
    </div>
    <div class="bar">
      <button class="btn btn-ok" id="autoBtn" onclick="toggleAuto()">Otomatik Trafik: AÇIK</button>
      <select id="autoInt" onchange="setAutoInterval()" title="Otomatik istek aralığı">
        <option value="1.5">Her 1.5 sn</option>
        <option value="3" selected>Her 3 sn</option>
        <option value="5">Her 5 sn</option>
      </select>
      <button class="btn" onclick="bulkConnect()">Tümünü Bağla</button>
      <button class="btn btn-d" onclick="clearAll()">Tümünü Sil</button>
      <a class="btn btn-g" href="http://127.0.0.1:8067/" target="_blank" style="text-decoration:none">Primary Panel</a>
      <a class="btn btn-g" href="http://127.0.0.1:8068/" target="_blank" style="text-decoration:none">Secondary Panel</a>
    </div>
  </div>

  <div class="stats" id="statsBar"></div>

  <!-- VLAN YÖNETİMİ & TOPLU EKLEME -->
  <div class="panel">
    <b style="font-size:12px;color:var(--m);text-transform:uppercase">VLAN Tanımla:</b>
    <input id="vName" placeholder="VLAN Adı (örn: VLAN-50)" style="width:155px">
    <input id="vGw" placeholder="Relay / Ağ Geçidi IP (örn: 10.50.0.1)" style="width:225px">
    <button class="btn btn-g btn-sm" onclick="addVlan()">+ VLAN Ekle</button>
    <span style="margin-left:auto;display:flex;gap:8px;align-items:center;flex-wrap:wrap">
      <b style="font-size:12px;color:var(--m)">Filtre:</b>
      <select id="vlanFilter" onchange="renderVms()"></select>
      <input id="vmSearch" placeholder="Makine, MAC veya IP ara..." oninput="renderVms()" style="width:190px">
      <button class="btn btn-d btn-sm" onclick="clearFilteredVlan()">Bu VLAN'ı Temizle</button>
    </span>
  </div>

  <!-- CISCO SWITCH YÖNETİMİ -->
  <div class="panel">
    <b style="font-size:12px;color:#38bdf8;text-transform:uppercase">Cisco Switch:</b>
    <input id="swName" placeholder="Switch Adı (örn: SW-KAT2-C9200)" style="width:190px">
    <select id="swModel">
      <option value="Cisco Catalyst 9200L-24P">Cisco Catalyst 9200L-24P (24 Port)</option>
      <option value="Cisco Catalyst 2960X-48">Cisco Catalyst 2960X-48 (48 Port)</option>
      <option value="Cisco Catalyst 9300-48P">Cisco Catalyst 9300-48P (48 Port)</option>
    </select>
    <select id="swAddVlan" title="Switch Yönetim VLAN'ı" style="min-width:170px"></select>
    <button class="btn btn-sm" onclick="addSwitch()">+ Cisco Switch Ekle</button>
    <span style="margin-left:auto;font-size:11.5px;color:var(--m)">Boş porta tıklayarak o porta makine bağlayabilirsiniz</span>
  </div>
  <div class="sw-wrap" id="swWrap"></div>

  <!-- TEKLİ / TOPLU MAKİNE EKLEME -->
  <div class="panel">
    <select id="nvlan" style="min-width:210px"></select>
    <select id="nsw" style="min-width:170px" title="Bağlanacak Cisco Switch"></select>
    <input id="nport" placeholder="Port (boş=oto Gi1/0/x)" style="width:140px">
    <input id="nhost" placeholder="Makine Adı (boş=oto)" style="width:155px">
    <input id="nmac" placeholder="MAC (boş=oto)" style="width:130px">
    <select id="nkind">
      <option value="pc">Windows PC</option>
      <option value="phone">Yealink IP Telefon</option>
      <option value="pxe_uefi">SCCM UEFI x64 PC</option>
      <option value="pxe_bios">SCCM Legacy BIOS PC</option>
      <option value="printer">Ağ Yazıcısı</option>
    </select>
    <button class="btn btn-sm" onclick="addVm()">+ Tek Makine Ekle</button>
    <span style="margin-left:auto;display:flex;gap:6px;align-items:center">
      <input id="spawnCnt" type="number" min="1" max="100" value="5" style="width:68px" title="Eklenecek makine sayısı">
      <button class="btn btn-g btn-sm" onclick="spawnBatch()">Seçili VLAN/Switch'e Toplu Ekle</button>
    </span>
  </div>

  <div class="grid" id="grid"></div>
  <div class="toast" id="toast"></div>

<script>
const KIND_LBL = { pc:'Windows PC', phone:'IP Telefon', printer:'Ağ Yazıcısı', pxe_uefi:'UEFI x64 PXE', pxe_bios:'Legacy BIOS PXE', switch:'Cisco Switch' };
let STATE = { vms: [], vlans: [], switches: [], auto: { enabled: true, interval: 3 } };

function toast(msg, err=false) {
  const el = document.getElementById('toast');
  el.textContent = msg; el.style.borderLeftColor = err ? '#ef4444' : '#10b981';
  el.classList.add('show'); clearTimeout(el._t); el._t = setTimeout(() => el.classList.remove('show'), 2800);
}

async function load() {
  STATE = await (await fetch('/api/state')).json();
  syncVlanSelects();
  syncSwitchSelect();
  syncAutoBtn();
  renderStats();
  renderSwitches();
  renderVms();
}

function syncSwitchSelect() {
  const ns = document.getElementById('nsw');
  if (!ns) return;
  const prev = ns.value;
  const opts = '<option value="">Switch Yok (Doğrudan)</option>' + (STATE.switches || []).map(s => `<option value="${s.id}">${s.name} (${s.ports}P)</option>`).join('');
  if (ns.innerHTML !== opts) {
    ns.innerHTML = opts;
    if (prev && [...ns.options].some(o => o.value === prev)) ns.value = prev;
    else if ((STATE.switches || []).length) ns.value = STATE.switches[0].id;
  }
}

function renderSwitches() {
  const wrap = document.getElementById('swWrap');
  if (!wrap) return;
  const sws = STATE.switches || [];
  wrap.innerHTML = sws.map(sw => {
    const portMap = {};
    STATE.vms.filter(v => v.switch_id === sw.id && v.switch_port).forEach(v => { portMap[v.switch_port] = v; });
    const used = Object.keys(portMap).length;
    let portsHtml = '';
    for (let i = 1; i <= sw.ports; i++) {
      const pname = `Gi1/0/${i}`;
      const vm = portMap[pname];
      const cls = vm ? (vm.state === 'online' ? 'on' : 'off') : '';
      const tip = vm ? `${pname} — ${vm.hostname} (${vm.ip || 'IP yok'}) [${vm.vlan}]` : `${pname} — Boş (tıkla ve makine bağla)`;
      const click = vm ? `toast('${tip.replace(/'/g,"")}')` : `plugToPort('${sw.id}','${pname}')`;
      portsHtml += `<div class="sw-port ${cls}" title="${tip}" onclick="${click}"><div class="led"></div>G${i}</div>`;
    }
    const vlanOpts = (STATE.vlans || []).map(v => `<option value="${v.name}" ${sw.vlan===v.name?'selected':''}>${v.name}</option>`).join('');
    return `<div class="sw-chassis">
      <div class="sw-hdr">
        <div class="sw-brand">⚡ ${sw.name} <span style="font-weight:500;color:var(--m);font-size:12px">(${sw.model})</span></div>
        <div class="mono" style="font-size:12px;color:var(--m)">MAC: <b style="color:var(--t)">${sw.mac}</b> • Yönetim IP: <b style="color:${sw.mgmt_ip?'#34d399':'var(--m)'}">${sw.mgmt_ip || 'Alınmadı'}</b>${sw.mgmt_ip?` (${sw.vlan})`:''} • Port: <b style="color:var(--t)">${used}/${sw.ports}</b></div>
        <div style="display:flex;gap:6px;align-items:center">
          <select id="swVlan-${sw.id}" onchange="swSetVlan('${sw.id}',this.value)" title="Switch Yönetim VLAN'ı" style="padding:4px 8px;font-size:11.5px">${vlanOpts}</select>
          <button class="btn btn-ok btn-sm" onclick="swGetMgmtIp('${sw.id}')">Yönetim IP Al</button>
          <button class="btn btn-d btn-sm" onclick="delSwitch('${sw.id}')">Sil</button>
        </div>
      </div>
      <div class="sw-ports">${portsHtml}</div>
    </div>`;
  }).join('');
}

function syncVlanSelects() {
  const nv = document.getElementById('nvlan');
  const swv = document.getElementById('swAddVlan');
  const vf = document.getElementById('vlanFilter');
  const prevN = nv.value, prevSw = swv ? swv.value : '', prevF = vf.value;
  const opts = STATE.vlans.map(v => `<option value="${v.name}">${v.label || (v.name + ' (' + v.giaddr + ')')}</option>`).join('');
  if (nv.innerHTML !== opts) { nv.innerHTML = opts; if (prevN) nv.value = prevN; }
  if (swv && swv.innerHTML !== opts) { swv.innerHTML = opts; if (prevSw) swv.value = prevSw; }
  const fOpts = `<option value="">Tüm VLAN'lar (${STATE.vms.length})</option>` + STATE.vlans.map(v => {
    const cnt = STATE.vms.filter(m => m.vlan === v.name).length;
    return `<option value="${v.name}">${v.name} — ${v.giaddr} (${cnt})</option>`;
  }).join('');
  if (vf.innerHTML !== fOpts) { vf.innerHTML = fOpts; vf.value = prevF; }
}

function syncAutoBtn() {
  const btn = document.getElementById('autoBtn');
  const on = STATE.auto.enabled;
  btn.textContent = on ? 'Otomatik Trafik: AÇIK' : 'Otomatik Trafik: KAPALI';
  btn.className = on ? 'btn btn-ok' : 'btn btn-g';
  document.getElementById('autoInt').value = String(STATE.auto.interval);
}

function renderStats() {
  const tot = STATE.vms.length;
  const on = STATE.vms.filter(v => v.state === 'online').length;
  const off = STATE.vms.filter(v => v.state === 'offline').length;
  const err = STATE.vms.filter(v => v.state === 'error' || v.state === 'declined').length;
  document.getElementById('statsBar').innerHTML = `
    <div class="stat-pill"><span class="dot ${STATE.auto.enabled?'pulse':''}" style="background:${STATE.auto.enabled?'#10b981':'#64748b'}"></span>Otomatik İstek: <b>${STATE.auto.enabled ? 'Aktif (' + STATE.auto.interval + ' sn)' : 'Durduruldu'}</b></div>
    <div class="stat-pill">Toplam Makine: <b>${tot}</b></div>
    <div class="stat-pill"><span class="dot" style="background:#10b981"></span>Çevrimiçi: <b>${on}</b></div>
    <div class="stat-pill"><span class="dot" style="background:#64748b"></span>Bekleyen: <b>${off}</b></div>
    <div class="stat-pill"><span class="dot" style="background:#ef4444"></span>Hata / Çakışma: <b>${err}</b></div>
  `;
}

function renderVms() {
  const vf = document.getElementById('vlanFilter').value;
  const q = (document.getElementById('vmSearch').value || '').toLowerCase().trim();
  const list = STATE.vms.filter(v => (!vf || v.vlan === vf) && (!q || `${v.hostname} ${v.mac} ${v.ip} ${v.vlan}`.toLowerCase().includes(q)));
  document.getElementById('grid').innerHTML = list.map(v => `
    <div class="vm ${v.state}">
      <div class="vm-h">
        <div>
          <div class="vm-name">${v.hostname}</div>
          <div class="mono" style="color:var(--m)">${v.mac} • ${KIND_LBL[v.kind] || v.kind}</div>
        </div>
        <div style="display:flex;gap:5px;align-items:center">
          <span class="badge b-vlan" title="Relay: ${v.giaddr || 'Yerel'}">${v.vlan}</span>
          <span class="badge ${v.state==='online'?'b-on':v.state==='error'||v.state==='declined'?'b-err':'b-off'}">${v.state.toUpperCase()}</span>
        </div>
      </div>
      <div class="info mono">
        IPv4: <b>${v.ip || '-'}</b> ${v.server_port ? `(${v.server_port===6767?'Primary':'Secondary'} • ${v.rtt_ms}ms)` : ''}<br>
        Relay (VLAN): <b>${v.giaddr || 'Yerel'}</b> • Ağ Geçidi: <b>${v.router || '-'}</b><br>
        ${v.switch_name ? `Switch / Port: <b style="color:#38bdf8">${v.switch_name} / ${v.switch_port || '-'}</b><br>` : ''}
        IPv6: <b>${v.ipv6 || '-'}</b> • DNS: <b>${v.dns || '-'}</b><br>
        ${v.pxe_file ? `PXE Boot: <b style="color:#60a5fa">${v.pxe_server} / ${v.pxe_file}</b><br>` : ''}
        Durum: <b style="color:var(--t)">${v.last_event}</b>
      </div>
      <div class="acts">
        <button class="btn btn-ok btn-sm" onclick="act('${v.id}','connect')">IP Al</button>
        <button class="btn btn-g btn-sm" onclick="act('${v.id}','renew')">Yenile</button>
        <button class="btn btn-g btn-sm" onclick="act('${v.id}','v6')">IPv6</button>
        <button class="btn btn-w btn-sm" onclick="act('${v.id}','decline')">Çakışma</button>
        <button class="btn btn-g btn-sm" onclick="act('${v.id}','release')">Bırak</button>
        <button class="btn btn-d btn-sm" onclick="delVm('${v.id}')" style="margin-left:auto">Sil</button>
      </div>
      <div class="log mono">${v.logs.join('<br>')}</div>
    </div>
  `).join('') || '<div style="color:var(--m);padding:30px;text-align:center;grid-column:1/-1">Bu filtrede sanal makine bulunmuyor. Yukarıdan yeni makine ekleyebilirsiniz.</div>';
}

async function act(id, action) { await fetch(`/api/vms/${id}/${action}`, { method: 'POST' }); load(); }
async function delVm(id) { await fetch(`/api/vms/${id}?release=1`, { method: 'DELETE' }); toast('Makine silindi'); load(); }
async function clearAll() {
  const r = await (await fetch('/api/vms?all=1&release=1', { method: 'DELETE' })).json();
  toast(`${r.deleted} makine temizlendi`); load();
}
async function clearFilteredVlan() {
  const vf = document.getElementById('vlanFilter').value;
  if (!vf) { await clearAll(); return; }
  const r = await (await fetch(`/api/vms?vlan=${encodeURIComponent(vf)}&release=1`, { method: 'DELETE' })).json();
  toast(`${vf} içindeki ${r.deleted} makine silindi`); load();
}
async function addVlan() {
  const name = document.getElementById('vName').value.trim();
  const giaddr = document.getElementById('vGw').value.trim();
  if (!name || !giaddr) { toast('VLAN adı ve Relay IP gerekli', true); return; }
  const res = await fetch('/api/vlans', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({ name, giaddr }) });
  if (!res.ok) { const d = await res.json(); toast(d.error || 'Hata', true); return; }
  document.getElementById('vName').value = ''; document.getElementById('vGw').value = '';
  toast(`VLAN eklendi: ${name} (${giaddr})`); load();
}
async function addSwitch() {
  const name = document.getElementById('swName').value.trim();
  const model = document.getElementById('swModel').value;
  const ports = model.includes('48') ? 48 : 24;
  const vlan = (document.getElementById('swAddVlan')?.value) || document.getElementById('nvlan').value;
  const res = await fetch('/api/switches', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({ name, model, ports, vlan }) });
  if (!res.ok) { const d = await res.json(); toast(d.error || 'Hata', true); return; }
  document.getElementById('swName').value = '';
  toast(`Cisco Switch eklendi (Yönetim VLAN: ${vlan})`); load();
}
async function delSwitch(id) {
  await fetch(`/api/switches/${id}`, { method: 'DELETE' });
  toast('Cisco Switch silindi'); load();
}
async function swSetVlan(id, vlan) {
  await fetch(`/api/switches/${id}/mgmt-ip`, { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({ vlan, only_set: true }) });
  toast(`Yönetim VLAN'ı değiştirildi: ${vlan}`); load();
}
async function swGetMgmtIp(id) {
  const sel = document.getElementById(`swVlan-${id}`);
  const vlan = sel ? sel.value : document.getElementById('nvlan').value;
  const r = await (await fetch(`/api/switches/${id}/mgmt-ip`, { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({ vlan }) })).json();
  toast(r.mgmt_ip ? `${r.name} (${r.vlan}) yönetim IP aldı: ${r.mgmt_ip}` : `${vlan} üzerinden yönetim IP alınamadı`, !r.mgmt_ip);
  load();
}
async function plugToPort(switch_id, switch_port) {
  const vlan = document.getElementById('nvlan').value;
  const kind = document.getElementById('nkind').value;
  await fetch('/api/vms', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({
    kind, vlan, switch_id, switch_port, auto_connect: true,
  })});
  toast(`${switch_port} portuna makine bağlandı ve IP istedi`); load();
}
async function addVm() {
  const vlan = document.getElementById('nvlan').value;
  const switch_id = document.getElementById('nsw').value;
  const switch_port = document.getElementById('nport').value.trim();
  await fetch('/api/vms', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({
    hostname: document.getElementById('nhost').value.trim(),
    mac: document.getElementById('nmac').value.trim(),
    kind: document.getElementById('nkind').value,
    vlan, switch_id, switch_port, auto_connect: true,
  })});
  document.getElementById('nhost').value = ''; document.getElementById('nmac').value = ''; document.getElementById('nport').value = '';
  toast('Makine eklendi ve otomatik IP istedi'); load();
}
async function bulkConnect() { await fetch('/api/vms/bulk-connect', { method:'POST' }); toast('Tüm makineler bağlandı'); load(); }
async function spawnBatch() {
  const n = Math.max(1, Math.min(100, Number(document.getElementById('spawnCnt').value || 5)));
  const vlan = document.getElementById('nvlan').value;
  const kind = document.getElementById('nkind').value;
  const switch_id = document.getElementById('nsw').value;
  await fetch(`/api/vms/spawn?count=${n}&vlan=${encodeURIComponent(vlan)}&kind=${encodeURIComponent(kind)}&switch_id=${encodeURIComponent(switch_id)}`, { method:'POST' });
  toast(`${vlan} ağına ${n} makine eklendi (otomatik bağlanıyor)`); load();
}
async function toggleAuto() {
  await fetch('/api/auto', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({ enabled: !STATE.auto.enabled }) });
  load();
}
async function setAutoInterval() {
  const interval = Number(document.getElementById('autoInt').value || 3);
  await fetch('/api/auto', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({ interval }) });
  load();
}
load();
setInterval(load, 2500);
</script>
</body></html>"""


def create_lab_app() -> web.Application:
    vms = _seed_machines()
    vlans = _default_vlans()
    switches = _seed_switches()
    sw_counter = [len(switches)]
    counter = [len(vms)]
    auto_cfg = {"enabled": True, "interval": 3.0}

    def _next_free_port(sw_id: str) -> str:
        sw = switches.get(sw_id)
        if not sw:
            return ""
        used = {m.switch_port for m in vms.values() if m.switch_id == sw_id and m.switch_port}
        for i in range(1, sw.ports + 1):
            p = f"Gi1/0/{i}"
            if p not in used:
                return p
        return f"Gi1/0/{sw.ports}"

    def _giaddr_for(vlan_name: str) -> str:
        for v in vlans:
            if v["name"] == vlan_name:
                return v["giaddr"]
        return "192.168.10.1"

    async def _sync_vlans_from_server() -> int:
        live = await _fetch_live_vlans()
        if not live:
            return 0
        # Canlı sunucudaki havuzları listenin en başına koy (elle eklenenleri koru)
        manual = [v for v in vlans if not v.get("live") and not any(lv["name"] == v["name"] for lv in live)]
        vlans[:] = live + manual
        return len(live)

    async def _auto_traffic_loop(app: web.Application):
        """Gerçek DHCP istemcisi gibi T1 (%50 kira süresi) geldiğinde otomatik yeniler ve offline cihazları bağlar."""
        tick = 0
        try:
            while True:
                await asyncio.sleep(1.0)
                tick += 1
                if tick % 8 == 0:
                    await _sync_vlans_from_server()
                if not auto_cfg["enabled"] or not vms:
                    continue
                now = time.time()
                snapshot = list(vms.values())
                # 1) RFC 2131 T1 (%50 kira süresi) dolan tüm online cihazları otomatik yenile
                due_renew = [
                    m for m in snapshot
                    if m.state == "online" and m.lease_time > 0
                    and (now - m.leased_at) >= max(2.0, m.lease_time * 0.5)
                ]
                if due_renew:
                    await asyncio.gather(*(asyncio.to_thread(_vm_action, m, "renew") for m in due_renew if m.id in vms))
                    # Yenilemesi reddedilen (süresi geçmiş) cihazları tekrar DORA ile bağla
                    expired_now = [m for m in due_renew if m.id in vms and m.state == "offline"]
                    if expired_now:
                        await asyncio.gather(*(asyncio.to_thread(_vm_action, m, "connect") for m in expired_now))
                # 2) Offline durumundaki cihazları bağla
                pending = [m for m in snapshot if m.state == "offline"]
                if pending:
                    await asyncio.gather(*(asyncio.to_thread(_vm_action, m, "connect") for m in pending[:10] if m.id in vms))
        except asyncio.CancelledError:
            pass

    async def _start_bg(app: web.Application):
        if await _sync_vlans_from_server() > 0:
            # Açılışta örnek makineleri ve switch'i sunucudaki ilk aktif havuza bağla
            first = vlans[0]
            for m in vms.values():
                m.vlan = first["name"]
                m.giaddr = first["giaddr"]
            for sw in switches.values():
                sw.vlan = first["name"]
        app["auto_task"] = asyncio.create_task(_auto_traffic_loop(app))

    async def _stop_bg(app: web.Application):
        t = app.get("auto_task")
        if t:
            t.cancel()
            try:
                await t
            except asyncio.CancelledError:
                pass

    async def index(_req):
        return web.Response(text=LAB_HTML, content_type="text/html")

    async def get_state(_req):
        return web.json_response({
            "vms": [asdict(v) for v in vms.values()],
            "vlans": vlans,
            "switches": [asdict(s) for s in switches.values()],
            "auto": auto_cfg,
        })

    async def add_switch(req):
        body = await req.json()
        sw_counter[0] += 1
        sid = f"sw-{sw_counter[0]}"
        name = str(body.get("name", "")).strip() or f"SW-KAT{sw_counter[0]}-C9200"
        model = str(body.get("model", "Cisco Catalyst 9200L-24P")).strip()
        ports = 48 if int(body.get("ports", 24)) >= 48 else 24
        vlan = str(body.get("vlan") or (vlans[0]["name"] if vlans else "VLAN-10"))
        mac = f"00:1b:d5:10:{(sw_counter[0]>>8)&0xff:02x}:{sw_counter[0]&0xff:02x}"
        sw = CiscoSwitch(id=sid, name=name, model=model, mac=mac, ports=ports, vlan=vlan)
        switches[sid] = sw
        return web.json_response(asdict(sw), status=201)

    async def del_switch(req):
        sid = req.match_info["id"]
        if sid not in switches:
            return web.json_response({"error": "not found"}, status=404)
        del switches[sid]
        for m in vms.values():
            if m.switch_id == sid:
                m.switch_id = ""
                m.switch_name = ""
                m.switch_port = ""
        return web.json_response({"deleted": sid})

    async def sw_mgmt_ip(req):
        sid = req.match_info["id"]
        sw = switches.get(sid)
        if not sw:
            return web.json_response({"error": "not found"}, status=404)
        body = await req.json() if req.can_read_body else {}
        vlan = str(body.get("vlan") or sw.vlan or (vlans[0]["name"] if vlans else "VLAN-10"))
        sw.vlan = vlan
        if body.get("only_set"):
            return web.json_response(asdict(sw))
        sw.mgmt_ip = ""
        sw.mgmt_state = "offline"
        probe_vm = VirtualMachine(
            id=f"mgmt-{sw.id}", hostname=sw.name, mac=sw.mac, kind="switch",
            vendor_class="Cisco IOS Catalyst", vlan=vlan, giaddr=_giaddr_for(vlan),
        )
        await asyncio.to_thread(_vm_dora, probe_vm)
        if probe_vm.ip:
            sw.mgmt_ip = probe_vm.ip
            sw.mgmt_state = "online"
        return web.json_response(asdict(sw))

    async def list_vms(_req):
        return web.json_response([asdict(v) for v in vms.values()])

    async def add_vlan(req):
        body = await req.json()
        name = str(body.get("name", "")).strip()
        gw = str(body.get("giaddr", "")).strip()
        if not name or not gw:
            return web.json_response({"error": "VLAN adı ve Relay IP gerekli"}, status=400)
        try:
            IPv4Address(gw)
        except ValueError:
            return web.json_response({"error": f"Geçersiz IPv4 adresi: {gw}"}, status=400)
        for v in vlans:
            if v["name"] == name:
                v["giaddr"] = gw
                v["label"] = f"{name} — Relay {gw}"
                return web.json_response(v)
        entry = {"name": name, "label": f"{name} — Relay {gw}", "giaddr": gw}
        vlans.append(entry)
        return web.json_response(entry, status=201)

    async def add_vm(req):
        body = await req.json()
        counter[0] += 1
        vid = f"vm-{counter[0]}"
        kind = body.get("kind", "pc")
        vlan = str(body.get("vlan") or (vlans[0]["name"] if vlans else "VLAN-10"))
        giaddr = str(body.get("giaddr") or _giaddr_for(vlan))
        host = body.get("hostname") or f"{vlan}-PC-{counter[0]:02d}"
        mac = body.get("mac") or f"02:10:aa:{random.randint(1,254):02x}:{(counter[0]>>8)&0xff:02x}:{counter[0]&0xff:02x}"
        vc_map = {
            "pc": ("MSFT 5.0", None),
            "phone": ("Yealink SIP-T54W", None),
            "printer": ("HP LaserJet", None),
            "pxe_uefi": ("PXEClient:Arch:00007:UNDI:003016", 7),
            "pxe_bios": ("PXEClient:Arch:00000:UNDI:002001", 0),
        }
        vc, arch = vc_map.get(kind, ("MSFT 5.0", None))
        sw_id = str(body.get("switch_id", "")).strip()
        sw_obj = switches.get(sw_id) if sw_id else None
        sw_name = sw_obj.name if sw_obj else ""
        sw_port = str(body.get("switch_port", "")).strip() or (_next_free_port(sw_id) if sw_obj else "")
        vm = VirtualMachine(vid, host, mac.lower(), kind, vc, arch, vlan=vlan, giaddr=giaddr,
                            switch_id=sw_id if sw_obj else "", switch_name=sw_name, switch_port=sw_port)
        vms[vid] = vm
        if body.get("auto_connect", True):
            await asyncio.to_thread(_vm_action, vm, "connect")
        return web.json_response(asdict(vm), status=201)

    async def delete_vm(req):
        vid = req.match_info["id"]
        vm = vms.pop(vid, None)
        if not vm:
            return web.json_response({"error": "not found"}, status=404)
        if req.query.get("release") == "1" and vm.ip and vm.server_port:
            await asyncio.to_thread(_vm_action, vm, "release")
        return web.json_response({"deleted": vid})

    async def bulk_delete_vms(req):
        release = req.query.get("release", "1") == "1"
        target_vlan = req.query.get("vlan", "").strip()
        if target_vlan:
            to_del = [vid for vid, m in vms.items() if m.vlan == target_vlan]
        else:
            to_del = list(vms.keys())
        removed = 0
        for vid in to_del:
            vm = vms.pop(vid, None)
            if vm:
                if release and vm.ip and vm.server_port:
                    await asyncio.to_thread(_vm_action, vm, "release")
                removed += 1
        return web.json_response({"deleted": removed})

    async def vm_act(req):
        vid, action = req.match_info["id"], req.match_info["action"]
        vm = vms.get(vid)
        if not vm:
            return web.json_response({"error": "not found"}, status=404)
        await asyncio.to_thread(_vm_action, vm, action)
        return web.json_response(asdict(vm))

    async def bulk_connect(_req):
        for vm in list(vms.values()):
            await asyncio.to_thread(_vm_action, vm, "connect")
        return web.json_response({"ok": True})

    async def spawn(req):
        n = min(100, max(1, int(req.query.get("count", "5"))))
        vlan = req.query.get("vlan") or (vlans[0]["name"] if vlans else "VLAN-10")
        kind = req.query.get("kind") or "pc"
        giaddr = _giaddr_for(vlan)
        vc_map = {
            "pc": ("MSFT 5.0", None),
            "phone": ("Yealink SIP-T54W", None),
            "printer": ("HP LaserJet", None),
            "pxe_uefi": ("PXEClient:Arch:00007:UNDI:003016", 7),
            "pxe_bios": ("PXEClient:Arch:00000:UNDI:002001", 0),
        }
        vc, arch = vc_map.get(kind, ("MSFT 5.0", None))
        sw_id = req.query.get("switch_id", "").strip()
        sw_obj = switches.get(sw_id) if sw_id else None
        created = []
        for _ in range(n):
            counter[0] += 1
            vid = f"vm-{counter[0]}"
            sw_port = _next_free_port(sw_id) if sw_obj else ""
            vm = VirtualMachine(
                vid, f"{vlan}-{kind.upper()}-{counter[0]:02d}",
                f"02:10:{random.randint(1,254):02x}:{random.randint(1,254):02x}:{(counter[0]>>8)&0xff:02x}:{counter[0]&0xff:02x}",
                kind, vc, arch, vlan=vlan, giaddr=giaddr,
                switch_id=sw_id if sw_obj else "", switch_name=sw_obj.name if sw_obj else "", switch_port=sw_port,
            )
            vms[vid] = vm
            created.append(vm)
        # İlk 10 tanesini hemen bağla, kalanları otomatik trafik döngüsü hızla bağlasın (UI donmaz)
        for m in created[:10]:
            await asyncio.to_thread(_vm_action, m, "connect")
        return web.json_response({"spawned": n, "vlan": vlan})

    async def set_auto(req):
        body = await req.json()
        if "enabled" in body:
            auto_cfg["enabled"] = bool(body["enabled"])
        if "interval" in body:
            auto_cfg["interval"] = max(0.8, min(60.0, float(body["interval"])))
        return web.json_response(auto_cfg)

    app = web.Application()
    app.on_startup.append(_start_bg)
    app.on_cleanup.append(_stop_bg)
    app.add_routes([
        web.get("/", index),
        web.get("/api/state", get_state),
        web.get("/api/vms", list_vms),
        web.post("/api/vms", add_vm),
        web.delete("/api/vms", bulk_delete_vms),
        web.delete("/api/vms/{id}", delete_vm),
        web.post("/api/vms/bulk-connect", bulk_connect),
        web.post("/api/vms/spawn", spawn),
        web.post("/api/vms/{id}/{action}", vm_act),
        web.post("/api/vlans", add_vlan),
        web.post("/api/switches", add_switch),
        web.delete("/api/switches/{id}", del_switch),
        web.post("/api/switches/{id}/mgmt-ip", sw_mgmt_ip),
        web.post("/api/auto", set_auto),
    ])
    return app


def main() -> None:
    web.run_app(create_lab_app(), host="127.0.0.1", port=8090, print=lambda s: print(s, flush=True))


if __name__ == "__main__":
    main()
