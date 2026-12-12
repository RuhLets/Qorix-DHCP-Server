"""Windows DHCP 'Audit Logging' benzeri günlük CSV denetim kaydı.

Dosyalar: DhcpSrvLog-Mon.log ... DhcpSrvLog-Sun.log (haftalık döngü; Windows gibi
dosya bir önceki haftadan kalmışsa üzerine yazılır). Olay kodları 0-36 arası
Windows ile aynıdır; 40+ PyDHCPd'ye özeldir.
"""
from __future__ import annotations

import csv
import logging
import os
from datetime import date, datetime
from pathlib import Path
from typing import TextIO

log = logging.getLogger("pydhcpd.audit")

EVENTS = {
    0: "Kayıt Başlatıldı",
    1: "Kayıt Durduruldu",
    10: "Yeni Kira",
    11: "Kira Yenileme",
    12: "Kira Bırakıldı",
    13: "IP Çakışması",
    14: "Havuz Dolu",
    15: "Reddedildi (NAK)",
    16: "Kira Silindi",
    17: "Süresi Doldu",
    18: "Süresi Doldu (Silindi)",
    36: "HA Yedek Düşürme",
    40: "MAC Filtresi Engelledi",
    41: "HA Durum Değişikliği",
    42: "Hız Limiti / Karantina",
    43: "Yetkisiz (Rogue) DHCP",
    50: "Oturum / Syslog",
    51: "Giriş Kilidi (Brute-Force)",
    52: "Yönetim İşlemi",
}

_DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
_HEADER = ["ID", "Date", "Time", "Description", "IP Address", "Host Name", "MAC Address", "Scope"]
MAX_AUDIT_FILE_BYTES = 50 * 1024 * 1024  # Günlük dosya 50 MB'ı aşarsa rotasyon


class AuditLog:
    def __init__(self, directory: str, enabled: bool = True, syslog=None, max_age_days: int = 90):
        self.enabled = enabled
        self.dir = Path(directory)
        self.syslog = syslog
        self.max_age_days = max(7, int(max_age_days))
        self._fh: TextIO | None = None
        self._writer = None
        self._day: date | None = None
        self._path: Path | None = None

    def _prune_old(self) -> None:
        if not self.dir.exists():
            return
        cutoff = datetime.now().timestamp() - self.max_age_days * 86400
        for p in self.dir.glob("DhcpSrvLog-*.log"):
            try:
                if p.stat().st_mtime < cutoff:
                    p.unlink(missing_ok=True)
            except OSError:
                pass

    def _ensure(self, now: datetime) -> None:
        if self._day == now.date() and self._fh:
            if self._path and self._path.exists() and self._path.stat().st_size < MAX_AUDIT_FILE_BYTES:
                return
            # 50 MB boyut sınırı aşıldıysa döndür
            self.close()
            if self._path and self._path.exists():
                rotated = self._path.with_name(self._path.stem + ".1.log")
                try:
                    self._path.replace(rotated)
                except OSError:
                    pass
        else:
            self.close()
            self._prune_old()
        self.dir.mkdir(parents=True, exist_ok=True)
        path = self.dir / f"DhcpSrvLog-{_DAYS[now.weekday()]}.log"
        mode = "a"
        if path.exists() and datetime.fromtimestamp(os.path.getmtime(path)).date() != now.date():
            mode = "w"
        new = mode == "w" or not path.exists() or path.stat().st_size == 0
        self._fh = open(path, mode, newline="", encoding="utf-8")
        self._writer = csv.writer(self._fh)
        if new:
            self._writer.writerow(_HEADER)
        self._day = now.date()
        self._path = path

    def log(self, event_id: int, ip: str = "", hostname: str = "", mac: str = "", scope: str = "",
            description: str | None = None) -> None:
        desc = description or EVENTS.get(event_id, str(event_id))
        if self.syslog is not None and self.syslog.enabled:
            self.syslog.send(event_id, desc, ip=ip, hostname=hostname or "", mac=mac, scope=scope)
        if not self.enabled:
            return
        now = datetime.now()
        try:
            self._ensure(now)
            self._writer.writerow([event_id, now.strftime("%m/%d/%y"), now.strftime("%H:%M:%S"),
                                   desc, ip, hostname or "", mac, scope])
            self._fh.flush()
        except OSError as e:
            log.error("Audit log yazılamadı: %s", e)

    def tail(self, limit: int = 200) -> list[dict]:
        """Web paneli / API için son denetim kayıtlarını döndürür."""
        if not self.dir.exists():
            return []
        files = sorted(self.dir.glob("DhcpSrvLog-*.log"), key=lambda p: p.stat().st_mtime, reverse=True)
        rows: list[dict] = []
        for path in files:
            try:
                with open(path, "r", encoding="utf-8", newline="") as fh:
                    reader = list(csv.DictReader(fh))
                for r in reversed(reader):
                    rows.append(dict(r))
                    if len(rows) >= limit:
                        return rows
            except OSError:
                continue
        return rows

    def close(self) -> None:
        if self._fh:
            try:
                self._fh.close()
            finally:
                self._fh = None
                self._writer = None
