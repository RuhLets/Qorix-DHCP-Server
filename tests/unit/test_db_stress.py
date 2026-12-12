"""5.000 kira stres, eşzamanlılık (IPv4+IPv6+Backup) ve Write-Through Cache hız testi."""
from __future__ import annotations

import tempfile
import threading
import time
import unittest
from ipaddress import IPv4Address, IPv6Address
from pathlib import Path

from pydhcpd.storage.models import Lease, LeaseState
from pydhcpd.storage.sqlite import LeaseStore
from pydhcpd.storage.sqlite_v6 import LeaseV6, LeaseV6Store


class DatabaseStressTests(unittest.TestCase):
    def test_5000_leases_cache_and_concurrent_v4_v6_backup(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = str(Path(tmp) / "stress.db")
            store = LeaseStore(db_path)
            v6 = LeaseV6Store(db_path, db=store._db, lock=store._lock)
            try:
                self.assertEqual(store.integrity, "ok")
                now = time.time()
                base_ip = int(IPv4Address("10.10.0.1"))

                # 1) 5.000 IPv4 kirasını toplu ekle (HA bulk merge simülasyonu)
                batch = [
                    Lease(ip=str(IPv4Address(base_ip + i)), scope="CORP",
                          mac=f"02:00:00:{(i >> 16) & 0xff:02x}:{(i >> 8) & 0xff:02x}:{i & 0xff:02x}",
                          client_key=f"c{i}", hostname=f"pc-{i}", state=LeaseState.ACTIVE,
                          starts=now, expires=now + 86400, updated=now, owner="dhcp1")
                    for i in range(5000)
                ]
                t0 = time.perf_counter()
                merged = store.merge_many(batch)
                t_merge = (time.perf_counter() - t0) * 1000
                self.assertEqual(merged, 5000)

                # 2) Write-Through önbellek okuma hızı (5.000 kayıt içinde 1.000 kez get + 100 kez scope_leases)
                t1 = time.perf_counter()
                for i in range(1000):
                    self.assertIsNotNone(store.get(str(IPv4Address(base_ip + i))))
                t_get = (time.perf_counter() - t1) * 1000
                self.assertLess(t_get, 250.0, f"1000 önbellek okuması çok yavaş: {t_get:.1f}ms")

                # 3) Eşzamanlı IPv4 yazma + IPv6 yazma + Online Backup (database is locked OLMAMALI)
                errors: list[Exception] = []

                def write_v4():
                    try:
                        for i in range(50):
                            store.save(Lease(ip=str(IPv4Address(base_ip + 6000 + i)), scope="CORP",
                                             mac=f"02:aa:00:00:00:{i:02x}", client_key=f"w{i}",
                                             hostname=f"w-{i}", state=LeaseState.ACTIVE,
                                             starts=now, expires=now + 3600, updated=now, owner="dhcp1"))
                    except Exception as e:  # noqa: BLE001
                        errors.append(e)

                def write_v6():
                    try:
                        b6 = int(IPv6Address("fd00:10::1"))
                        for i in range(50):
                            v6.save(LeaseV6(ip=str(IPv6Address(b6 + i)), scope="V6",
                                            duid=f"00010001{i:08x}", iaid=1, hostname=None,
                                            state=LeaseState.ACTIVE, starts=now, preferred=now + 3600,
                                            expires=now + 7200, updated=now, owner="dhcp1"))
                    except Exception as e:  # noqa: BLE001
                        errors.append(e)

                def do_backup():
                    try:
                        store.backup(str(Path(tmp) / "online.bak.db"))
                        store.checkpoint()
                    except Exception as e:  # noqa: BLE001
                        errors.append(e)

                threads = [threading.Thread(target=fn) for fn in (write_v4, write_v6, do_backup)]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join()

                self.assertEqual(errors, [], f"Eşzamanlılık hatası: {errors}")
                self.assertEqual(len(store.all()), 5050)
                self.assertEqual(len(v6.all()), 50)
                self.assertEqual(store.health()["cached_leases"], 5050)
                self.assertGreaterEqual(store.health()["wal_checkpoints"], 1)
                print(f"\n[STRESS OK] 5000 merge={t_merge:.1f}ms | 1000 cache get={t_get:.2f}ms | 0 lock error")
            finally:
                v6.close()
                store.close()
