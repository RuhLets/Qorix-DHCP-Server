"""Tam çevrimdışı resmi IEEE OUI üretici (Vendor) veritabanı (40.600+ önek, 20.100+ üretici).

Gömülü `oui_db.txt.gz` dosyasından resmi IEEE MA-L / MA-M / MA-S öneklerini bellek içi
sözlüğe yükler (internet bağlantısı gerektirmez). Bilinen kurumsal/sanallaştırma önekleri
için kısa okunabilir adlar da desteklenir.
"""
from __future__ import annotations

import gzip
from pathlib import Path

_DB_PATH = Path(__file__).resolve().parent / "oui_db.txt.gz"
_IEEE_DB: dict[str, str] | None = None

# Sık kullanılan kurumsal donanımlar için kısa/net etiketler
OUI_SHORT: dict[str, str] = {
    "000569": "VMware",
    "000c29": "VMware",
    "001c14": "VMware",
    "005056": "VMware",
    "00155d": "Microsoft Hyper-V",
    "080027": "Oracle VirtualBox",
    "525400": "QEMU / KVM",
    "00163e": "Xen / XCP-ng",
    "bc2411": "Proxmox VE",
    "001565": "Yealink VoIP",
    "805ec0": "Yealink VoIP",
    "805e0c": "Yealink VoIP",
    "0004f2": "Polycom VoIP",
    "64167f": "Polycom VoIP",
}


def _load_db() -> dict[str, str]:
    global _IEEE_DB
    if _IEEE_DB is not None:
        return _IEEE_DB
    db: dict[str, str] = {}
    if _DB_PATH.exists():
        with gzip.open(_DB_PATH, "rt", encoding="utf-8") as fh:
            for line in fh:
                parts = line.rstrip("\n").split("\t", 1)
                if len(parts) == 2:
                    db[parts[0]] = parts[1]
    _IEEE_DB = db
    return db


def oui_db_stats() -> dict[str, int]:
    db = _load_db()
    return {"prefixes": len(db), "vendors": len(set(db.values()))}


def lookup_vendor(mac: str | None) -> str:
    """MAC adresinden resmi IEEE donanım üreticisini döndürür."""
    if not mac:
        return ""
    hex_str = "".join(c for c in mac.strip().lower() if c in "0123456789abcdef")
    if len(hex_str) < 6:
        return ""
    p6 = hex_str[:6]
    if p6 in OUI_SHORT:
        return OUI_SHORT[p6]
    db = _load_db()
    # Önce uzun önekleri (MA-S: 9 hex, MA-M: 7 hex), sonra standart MA-L (6 hex) kontrol et
    for ln in (9, 7, 6):
        if len(hex_str) >= ln:
            hit = db.get(hex_str[:ln])
            if hit:
                return hit
    try:
        if int(hex_str[:2], 16) & 0x02:
            return "Sanal / Özel MAC"
    except ValueError:
        pass
    return "Bilinmeyen"
