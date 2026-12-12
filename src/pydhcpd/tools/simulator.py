"""DHCP istemci simülatörü (Windows / Linux / macOS'ta gerçek UDP üzerinden test).

Kullanım:
    pydhcpd-sim --server 127.0.0.1:6767 --mac aa:bb:cc:dd:ee:01 --hostname pc-1
    pydhcpd-sim --server 127.0.0.1:6767 --count 10 --release
    pydhcpd-sim --server 127.0.0.1:6767 --server 127.0.0.1:6768 --count 20   # HA test!
"""
from __future__ import annotations

import argparse
import random
import socket
import sys
import time
from dataclasses import dataclass
from ipaddress import IPv4Address

from ..protocol.options import decode_option, option_name
from ..protocol.packet import (BOOTREQUEST, DHCPACK, DHCPDECLINE, DHCPDISCOVER, DHCPNAK, DHCPOFFER,
                               DHCPRELEASE, DHCPREQUEST, OPT_HOSTNAME, OPT_MSG_TYPE, OPT_PRL,
                               OPT_REQUESTED_IP, OPT_SERVER_ID, OPT_VENDOR_CLASS, ZERO_IP,
                               DHCPPacket)
from ..protocol.packet_v6 import (IANA, OPT6_CLIENTID, OPT6_IA_NA, OPT6_SERVERID, V6_ADVERTISE,
                                  V6_REPLY, V6_REQUEST, V6_SOLICIT, DHCPv6Packet, generate_duid_llt)


@dataclass
class LeaseResult:
    mac: str
    ip: IPv4Address
    server_id: IPv4Address
    server_addr: tuple[str, int]
    lease_time: int
    options: dict[str, object]
    rtt_ms: float


def _mac_bytes(mac: str) -> bytes:
    h = mac.replace(":", "").replace("-", "")
    return bytes.fromhex(h)


def _rand_mac(idx: int) -> str:
    return f"02:de:ad:{(idx >> 16) & 0xff:02x}:{(idx >> 8) & 0xff:02x}:{idx & 0xff:02x}"


def _send_and_recv(sock: socket.socket, pkt: DHCPPacket, targets: list[tuple[str, int]],
                   timeout: float, xid: int) -> tuple[DHCPPacket, tuple[str, int]] | None:
    raw = pkt.build()
    for t in targets:
        sock.sendto(raw, t)
    deadline = time.monotonic() + timeout
    while True:
        rem = deadline - time.monotonic()
        if rem <= 0:
            return None
        sock.settimeout(rem)
        try:
            data, src = sock.recvfrom(4096)
        except socket.timeout:
            return None
        try:
            reply = DHCPPacket.parse(data)
        except ValueError:
            continue
        if reply.xid == xid:
            return reply, src


def dora(targets: list[tuple[str, int]], mac: str, hostname: str | None = None,
         vendor_class: str | None = None, giaddr: str | None = None,
         timeout: float = 2.0, renew: bool = False, release: bool = False,
         decline: bool = False) -> LeaseResult:
    """Tam DORA (Discover -> Offer -> Request -> Ack) (+ isteğe bağlı Renew/Release/Decline)."""
    t0 = time.perf_counter()
    xid = random.randint(1, 0xFFFFFFFF)
    chaddr = _mac_bytes(mac)
    gi = IPv4Address(giaddr) if giaddr else ZERO_IP
    prl = bytes([1, 3, 6, 15, 42, 51, 58, 59, 66, 67, 119, 121])

    opts: dict[int, bytes] = {OPT_MSG_TYPE: bytes([DHCPDISCOVER]), OPT_PRL: prl}
    if hostname:
        opts[OPT_HOSTNAME] = hostname.encode()
    if vendor_class:
        opts[OPT_VENDOR_CLASS] = vendor_class.encode()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    try:
        # 1) DISCOVER -> OFFER
        disc = DHCPPacket(op=BOOTREQUEST, xid=xid, chaddr=chaddr, giaddr=gi, options=opts)
        res = _send_and_recv(sock, disc, targets, timeout, xid)
        if res is None:
            raise TimeoutError(f"OFFER gelmedi ({mac})")
        offer, srv_addr = res
        if offer.msg_type != DHCPOFFER:
            raise RuntimeError(f"OFFER beklendi, gelen: {offer.msg_type_name}")
        sid = offer.server_id
        if sid is None:
            raise RuntimeError("OFFER içinde Server ID (option 54) yok")

        # 2) REQUEST -> ACK
        req_opts = dict(opts)
        req_opts[OPT_MSG_TYPE] = bytes([DHCPREQUEST])
        req_opts[OPT_REQUESTED_IP] = offer.yiaddr.packed
        req_opts[OPT_SERVER_ID] = sid.packed
        req = DHCPPacket(op=BOOTREQUEST, xid=xid, chaddr=chaddr, giaddr=gi, options=req_opts)
        res = _send_and_recv(sock, req, targets, timeout, xid)
        if res is None:
            raise TimeoutError(f"ACK gelmedi ({mac}, ip={offer.yiaddr})")
        ack, srv_addr = res
        if ack.msg_type == DHCPNAK:
            msg = ack.options.get(56, b"").decode(errors="replace")
            raise RuntimeError(f"DHCPNAK: {msg}")
        if ack.msg_type != DHCPACK:
            raise RuntimeError(f"ACK beklendi, gelen: {ack.msg_type_name}")

        ip = ack.yiaddr
        rtt = (time.perf_counter() - t0) * 1000

        # 3) İsteğe bağlı RENEW
        if renew:
            rxid = random.randint(1, 0xFFFFFFFF)
            r_pkt = DHCPPacket(op=BOOTREQUEST, xid=rxid, chaddr=chaddr, ciaddr=ip, giaddr=gi,
                               options={OPT_MSG_TYPE: bytes([DHCPREQUEST]), OPT_PRL: prl})
            r_res = _send_and_recv(sock, r_pkt, [srv_addr], timeout, rxid)
            if r_res is None or r_res[0].msg_type != DHCPACK:
                raise RuntimeError(f"RENEW başarısız ({ip})")

        # 4) İsteğe bağlı DECLINE
        if decline:
            dxid = random.randint(1, 0xFFFFFFFF)
            d_pkt = DHCPPacket(op=BOOTREQUEST, xid=dxid, chaddr=chaddr, giaddr=gi,
                               options={OPT_MSG_TYPE: bytes([DHCPDECLINE]),
                                        OPT_REQUESTED_IP: ip.packed, OPT_SERVER_ID: sid.packed})
            sock.sendto(d_pkt.build(), srv_addr)

        # 5) İsteğe bağlı RELEASE
        if release:
            lxid = random.randint(1, 0xFFFFFFFF)
            l_pkt = DHCPPacket(op=BOOTREQUEST, xid=lxid, chaddr=chaddr, ciaddr=ip, giaddr=gi,
                               options={OPT_MSG_TYPE: bytes([DHCPRELEASE]), OPT_SERVER_ID: sid.packed})
            sock.sendto(l_pkt.build(), srv_addr)

        decoded = {option_name(c): decode_option(c, v) for c, v in ack.options.items()
                   if c not in (53, 54)}
        lt = int(decoded.get("lease_time", 0))
        return LeaseResult(mac=mac, ip=ip, server_id=sid, server_addr=srv_addr,
                           lease_time=lt, options=decoded, rtt_ms=round(rtt, 2))
    finally:
        sock.close()


def sar_v6(host: str, port: int, duid: bytes | None = None, iaid: int = 1, timeout: float = 2.0) -> dict:
    """DHCPv6 4-mesaj akışı: SOLICIT -> ADVERTISE -> REQUEST -> REPLY."""
    t0 = time.perf_counter()
    cid = duid or generate_duid_llt()
    txid = random.randint(1, 0xFFFFFF)
    sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    sock.bind(("::1", 0))
    sock.settimeout(timeout)
    try:
        sol = DHCPv6Packet(V6_SOLICIT, txid, [(OPT6_CLIENTID, cid), (OPT6_IA_NA, IANA(iaid).build())])
        sock.sendto(sol.build(), (host, port))
        adv = DHCPv6Packet.parse(sock.recvfrom(4096)[0])
        if adv.msg_type != V6_ADVERTISE:
            raise RuntimeError(f"ADVERTISE beklendi, gelen: {adv.msg_name}")
        sid = adv.server_id
        ia = adv.ia_nas[0]
        if not ia.addrs:
            raise RuntimeError("ADVERTISE içinde IPv6 adresi yok")
        offered_ip = ia.addrs[0].ip

        req = DHCPv6Packet(V6_REQUEST, txid, [
            (OPT6_CLIENTID, cid), (OPT6_SERVERID, sid), (OPT6_IA_NA, ia.build()),
        ])
        sock.sendto(req.build(), (host, port))
        rep = DHCPv6Packet.parse(sock.recvfrom(4096)[0])
        if rep.msg_type != V6_REPLY:
            raise RuntimeError(f"REPLY beklendi, gelen: {rep.msg_name}")
        assigned = rep.ia_nas[0].addrs[0]
        return {
            "duid": cid.hex(), "ip": str(assigned.ip), "preferred": assigned.preferred,
            "valid": assigned.valid, "rtt_ms": round((time.perf_counter() - t0) * 1000, 2),
        }
    finally:
        sock.close()


def _parse_target(s: str) -> tuple[str, int]:
    host, port = s.rsplit(":", 1)
    return host, int(port)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="pydhcpd-sim", description="PyDHCPd istemci simülatörü")
    ap.add_argument("-s", "--server", action="append", required=True,
                    help="hedef sunucu host:port (HA testi için birden fazla verilebilir)")
    ap.add_argument("--mac", help="istemci MAC adresi (count=1 için)")
    ap.add_argument("--hostname", help="option 12 hostname")
    ap.add_argument("--vendor-class", help="option 60 vendor class (policy testi için)")
    ap.add_argument("--giaddr", help="simüle relay adresi (şube scope testi için)")
    ap.add_argument("--count", type=int, default=1, help="simüle edilecek istemci sayısı")
    ap.add_argument("--renew", action="store_true", help="ACK sonrası RENEW gönder")
    ap.add_argument("--release", action="store_true", help="sonunda RELEASE gönder")
    ap.add_argument("--decline", action="store_true", help="sonunda DECLINE gönder")
    ap.add_argument("--timeout", type=float, default=2.0)
    args = ap.parse_args(argv)

    targets = [_parse_target(t) for t in args.server]
    ok, fail = 0, 0
    by_srv: dict[str, int] = {}

    for i in range(1, args.count + 1):
        mac = args.mac if (args.mac and args.count == 1) else _rand_mac(i)
        host = args.hostname or f"client-{i}"
        try:
            r = dora(targets, mac, hostname=host, vendor_class=args.vendor_class,
                     giaddr=args.giaddr, timeout=args.timeout,
                     renew=args.renew, release=args.release, decline=args.decline)
            ok += 1
            skey = f"{r.server_addr[0]}:{r.server_addr[1]} (id={r.server_id})"
            by_srv[skey] = by_srv.get(skey, 0) + 1
            print(f"[OK] {r.mac} -> {str(r.ip):<15} srv={r.server_addr[1]} lease={r.lease_time}s "
                  f"rtt={r.rtt_ms}ms router={r.options.get('router')} dns={r.options.get('dns_servers')}")
        except Exception as e:  # noqa: BLE001
            fail += 1
            print(f"[HATA] {mac}: {e}", file=sys.stderr)

    print(f"\nÖzet: {ok} başarılı, {fail} başarısız | dağılım={by_srv}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
