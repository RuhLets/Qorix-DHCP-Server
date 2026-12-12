"""DHCP Starvation / DoS Koruması (Token-Bucket + Geçici Karantina).

Arızalı bir cihazın veya saldırganın saniyede yüzlerce paketle IP havuzunu
tüketmesini (DHCP Starvation) ve CPU'yu boğmasını engeller.
  - MAC başına hız limiti (varsayılan: 10 sn pencerede en fazla 15 paket)
  - Arayüz/genel yeni-DISCOVER hız limiti (varsayılan: 10 sn pencerede 200 yeni MAC)
  - Limiti aşan MAC adresi geçici karantinaya alınır (varsayılan: 60 sn)
"""
from __future__ import annotations

import time
from collections import defaultdict, deque


class DhcpRateLimiter:
    def __init__(
        self,
        enabled: bool = True,
        per_mac_limit: int = 15,
        window_sec: float = 10.0,
        ban_sec: float = 60.0,
        global_discover_limit: int = 250,
    ):
        self.enabled = enabled
        self.per_mac_limit = per_mac_limit
        self.window_sec = window_sec
        self.ban_sec = ban_sec
        self.global_discover_limit = global_discover_limit
        self._mac_hits: defaultdict[str, deque[float]] = defaultdict(deque)
        self._banned_until: dict[str, float] = {}
        self._global_discovers: deque[float] = deque()
        self.blocked_total = 0

    def allow(self, mac: str, is_discover: bool = False) -> tuple[bool, str]:
        """Paket izinliyse (True, ''), engellendiyse (False, sebep) döndürür."""
        if not self.enabled:
            return True, ""
        now = time.monotonic()

        # 1) Karantina kontrolü
        until = self._banned_until.get(mac)
        if until is not None:
            if now < until:
                self.blocked_total += 1
                return False, f"rate_limit_banned({int(until - now)}s)"
            del self._banned_until[mac]

        # 2) MAC başına pencere kontrolü
        q = self._mac_hits[mac]
        cutoff = now - self.window_sec
        while q and q[0] < cutoff:
            q.popleft()
        q.append(now)
        if len(q) > self.per_mac_limit:
            self._banned_until[mac] = now + self.ban_sec
            q.clear()
            self.blocked_total += 1
            return False, f"mac_flood(>{self.per_mac_limit}/{int(self.window_sec)}s)"

        # 3) Genel DISCOVER flood (rastgele sahte MAC starvation) kontrolü
        if is_discover:
            while self._global_discovers and self._global_discovers[0] < cutoff:
                self._global_discovers.popleft()
            self._global_discovers.append(now)
            if len(self._global_discovers) > self.global_discover_limit:
                self.blocked_total += 1
                return False, f"global_discover_flood(>{self.global_discover_limit}/{int(self.window_sec)}s)"

        # Eski girişleri periyodik temizle (bellek büyümesini önle)
        if len(self._mac_hits) > 4096:
            stale = [m for m, dq in self._mac_hits.items() if not dq or dq[-1] < cutoff]
            for m in stale:
                del self._mac_hits[m]

        return True, ""

    def active_bans(self) -> list[dict]:
        now = time.monotonic()
        expired = [m for m, u in self._banned_until.items() if u <= now]
        for m in expired:
            del self._banned_until[m]
        return [{"mac": m, "remaining_sec": int(u - now)} for m, u in sorted(self._banned_until.items())]

    def unban(self, mac: str) -> bool:
        return self._banned_until.pop(mac.lower(), None) is not None

    def status(self) -> dict:
        return {
            "enabled": self.enabled,
            "per_mac_limit": self.per_mac_limit,
            "window_sec": int(self.window_sec),
            "ban_sec": int(self.ban_sec),
            "global_discover_limit": self.global_discover_limit,
            "blocked_total": self.blocked_total,
            "active_bans": self.active_bans(),
        }
