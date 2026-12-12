"""PyDHCPd Mesai Başlangıcı Yük / Stres Testi (DORA Benchmark).

Kullanım:
  python -m pydhcpd.tools.benchmark --clients 2000 --concurrency 100
"""
from __future__ import annotations

import argparse
import asyncio
import statistics
import tempfile
import time
from ipaddress import IPv4Address
from pathlib import Path

from ..config.schema import parse_config
from ..dhcp.engine import DHCPServer
from ..protocol.packet import (BOOTREQUEST, DHCPACK, DHCPDISCOVER, DHCPOFFER, DHCPREQUEST,
                               OPT_HOSTNAME, OPT_MSG_TYPE, OPT_RELAY_AGENT, OPT_REQUESTED_IP,
                               OPT_SERVER_ID, RAI_CIRCUIT_ID, RAI_REMOTE_ID, DHCPPacket)
from ..transport import Address, Interface, Transport


def _encode_opt82(circuit: str, remote: str) -> bytes:
    c = circuit.encode("ascii")
    r = remote.encode("ascii")
    return bytes([RAI_CIRCUIT_ID, len(c)]) + c + bytes([RAI_REMOTE_ID, len(r)]) + r


class _BenchTransport(Transport):
    """Sıfır ağ gecikmeli bellek içi transport: saf motor + SQLite + Option82 + 5651 hızını ölçer."""

    def __init__(self, iface_ip: str = "10.200.0.1"):
        self.iface = Interface(name="bench0", address=IPv4Address(iface_ip))
        self._cb = None
        self._waiters: dict[int, asyncio.Future[DHCPPacket]] = {}

    async def start(self, on_datagram):
        self._cb = on_datagram
        return [self.iface]

    async def stop(self) -> None:
        for f in self._waiters.values():
            if not f.done():
                f.cancel()
        self._waiters.clear()

    def send(self, iface: Interface, data: bytes, dest: Address, source: Address | None = None) -> None:
        pkt = DHCPPacket.parse(data)
        fut = self._waiters.pop(pkt.xid, None)
        if fut is not None and not fut.done():
            fut.set_result(pkt)

    async def exchange(self, pkt: DHCPPacket, timeout: float = 5.0) -> DHCPPacket:
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[DHCPPacket] = loop.create_future()
        self._waiters[pkt.xid] = fut
        assert self._cb is not None
        self._cb(pkt.build(), ("127.0.0.1", 68), self.iface)
        return await asyncio.wait_for(fut, timeout=timeout)


async def run_benchmark(clients: int = 2000, concurrency: int = 100, use_disk_db: bool = True) -> dict:
    """Belirtilen sayıda istemciyle paralel tam DORA (DISCOVER->OFFER->REQUEST->ACK) testi."""
    tmpdir = tempfile.TemporaryDirectory(prefix="pydhcpd-bench-")
    try:
        db_path = str(Path(tmpdir.name) / "bench.db") if use_disk_db else ":memory:"
        cfg = parse_config({
            "server": {
                "name": "bench-dhcp",
                "transport": "udp",
                "database": db_path,
                "backup_dir": str(Path(tmpdir.name) / "backups"),
            },
            "logging": {"level": "WARNING", "audit_enabled": False},
            "scopes": [{
                "name": "BENCH-VLAN",
                "subnet": "10.200.0.0/16",
                "ranges": ["10.200.1.1-10.200.250.254"],
                "lease_time": "8h",
                "options": {"router": "10.200.0.1", "dns_servers": ["10.200.0.10"]},
            }],
        })
        tr = _BenchTransport("10.200.0.1")
        srv = DHCPServer(cfg, transport=tr)
        srv.rate_limiter.enabled = False  # Benchmark'ta DoS sınırını devre dışı bırak
        await srv.start()

        sem = asyncio.Semaphore(max(1, concurrency))
        latencies_ms: list[float] = []
        assigned_ips: list[str] = []
        failures = 0

        async def _one_client(idx: int) -> None:
            nonlocal failures
            mac_bytes = bytes([0x02, 0xBE, 0x00, (idx >> 16) & 0xFF, (idx >> 8) & 0xFF, idx & 0xFF])
            xid = 0x10000000 + idx
            host = f"PC-{idx:05d}".encode()
            opt82 = _encode_opt82(f"Gi1/0/{(idx % 48) + 1}", f"SW-{(idx // 48) + 1:02d}")
            async with sem:
                t0 = time.perf_counter()
                try:
                    disc = DHCPPacket(
                        op=BOOTREQUEST, xid=xid, chaddr=mac_bytes,
                        options={
                            OPT_MSG_TYPE: bytes([DHCPDISCOVER]),
                            OPT_HOSTNAME: host,
                            OPT_RELAY_AGENT: opt82,
                        },
                    )
                    offer = await tr.exchange(disc)
                    if offer.msg_type != DHCPOFFER or offer.yiaddr == IPv4Address(0):
                        failures += 1
                        return

                    req = DHCPPacket(
                        op=BOOTREQUEST, xid=xid, chaddr=mac_bytes,
                        options={
                            OPT_MSG_TYPE: bytes([DHCPREQUEST]),
                            OPT_REQUESTED_IP: offer.yiaddr.packed,
                            OPT_SERVER_ID: offer.server_id.packed if offer.server_id else IPv4Address("10.200.0.1").packed,
                            OPT_HOSTNAME: host,
                            OPT_RELAY_AGENT: opt82,
                        },
                    )
                    ack = await tr.exchange(req)
                    if ack.msg_type != DHCPACK or ack.yiaddr != offer.yiaddr:
                        failures += 1
                        return
                    latencies_ms.append((time.perf_counter() - t0) * 1000.0)
                    assigned_ips.append(str(ack.yiaddr))
                except Exception:  # noqa: BLE001
                    failures += 1

        t_start = time.perf_counter()
        await asyncio.gather(*(_one_client(i) for i in range(1, clients + 1)))
        elapsed = time.perf_counter() - t_start

        unique_ips = len(set(assigned_ips))
        hist_cnt = srv.store.history_count() if hasattr(srv.store, "history_count") else 0
        await srv.stop()

        lat_sorted = sorted(latencies_ms) or [0.0]
        p50 = statistics.median(lat_sorted)
        p95 = lat_sorted[min(len(lat_sorted) - 1, int(len(lat_sorted) * 0.95))]
        p99 = lat_sorted[min(len(lat_sorted) - 1, int(len(lat_sorted) * 0.99))]
        return {
            "clients": clients,
            "concurrency": concurrency,
            "disk_db": use_disk_db,
            "succeeded": len(assigned_ips),
            "failed": failures,
            "unique_ips": unique_ips,
            "duplicate_ips": len(assigned_ips) - unique_ips,
            "history_records": hist_cnt,
            "elapsed_sec": round(elapsed, 3),
            "leases_per_sec": round(len(assigned_ips) / elapsed, 1) if elapsed > 0 else 0.0,
            "packets_per_sec": round((len(assigned_ips) * 4) / elapsed, 1) if elapsed > 0 else 0.0,
            "latency_ms": {
                "p50": round(p50, 2),
                "p95": round(p95, 2),
                "p99": round(p99, 2),
                "max": round(max(lat_sorted), 2),
            },
        }
    finally:
        tmpdir.cleanup()


def main() -> None:
    p = argparse.ArgumentParser(description="PyDHCPd Mesai Başlangıcı DORA Yük Testi")
    p.add_argument("--clients", type=int, default=2000, help="Eşzamanlı istemci sayısı (varsayılan: 2000)")
    p.add_argument("--concurrency", type=int, default=100, help="Paralellik seviyesi (varsayılan: 100)")
    p.add_argument("--memory", action="store_true", help="Disk yerine :memory: SQLite kullan")
    args = p.parse_args()
    res = asyncio.run(run_benchmark(clients=args.clients, concurrency=args.concurrency, use_disk_db=not args.memory))
    print("=== PyDHCPd DORA Yük Testi Sonuçları ===")
    print(f"  İstemci Sayısı   : {res['succeeded']}/{res['clients']} başarılı (Hata: {res['failed']}, Çakışan IP: {res['duplicate_ips']})")
    print(f"  Toplam Süre      : {res['elapsed_sec']} sn (SQLite Disk: {res['disk_db']})")
    print(f"  Kira Hızı        : {res['leases_per_sec']} kira/sn ({res['packets_per_sec']} paket/sn)")
    print(f"  Gecikme (DORA)   : p50={res['latency_ms']['p50']} ms | p95={res['latency_ms']['p95']} ms | p99={res['latency_ms']['p99']} ms | max={res['latency_ms']['max']} ms")
    print(f"  5651 Tarihçe     : {res['history_records']} kayıt yazıldı")


if __name__ == "__main__":
    main()
