"""MAC adresi filtreleri (Windows: Filters > Allow / Deny). Deny her zaman önceliklidir."""
from __future__ import annotations

from fnmatch import fnmatchcase

from ..config.schema import MacFilterSettings


class MacFilter:
    def __init__(self, cfg: MacFilterSettings):
        self.cfg = cfg

    @staticmethod
    def _match(mac: str, patterns: list[str]) -> bool:
        return any(fnmatchcase(mac, p) for p in patterns)

    def is_allowed(self, mac: str) -> bool:
        if self.cfg.deny_enabled and self._match(mac, self.cfg.deny):
            return False
        if self.cfg.allow_enabled:
            return self._match(mac, self.cfg.allow)
        return True
