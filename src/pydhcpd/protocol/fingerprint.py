"""DHCP Cihaz ve İşletim Sistemi Parmak İzi (Fingerprinting — tamamen çevrimdışı).

Option 55 (Parameter Request List), Option 60 (Vendor Class), Option 93 (PXE Mimari)
ve IEEE OUI üretici bilgisini birleştirerek istemcinin işletim sistemi / cihaz tipini tanır.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

from .oui import lookup_vendor

if TYPE_CHECKING:
    from .packet import DHCPPacket

# Yaygın Option 55 (PRL) imzaları -> (cihaz/OS etiketi)
_PRL_EXACT: dict[tuple[int, ...], str] = {
    # Windows 10 / 11 / Server 2019-2025
    (1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 119, 121, 249, 252): "Windows 10 / 11",
    (1, 15, 3, 6, 44, 46, 47, 31, 33, 121, 249, 43): "Windows 10 / 11",
    (1, 15, 3, 6, 44, 46, 47, 31, 33, 121, 249, 252, 43): "Windows 10 / 11",
    # macOS / iOS / iPadOS
    (1, 121, 3, 6, 15, 119, 252): "Apple macOS / iOS",
    (1, 121, 3, 6, 15, 114, 119, 252): "Apple macOS / iOS",
    (1, 3, 6, 15, 119, 252): "Apple macOS / iOS",
    (1, 121, 3, 6, 15, 108, 114, 119, 252): "Apple iOS / macOS",
    # Android
    (1, 3, 6, 15, 26, 28, 51, 58, 59, 43): "Android",
    (1, 3, 6, 15, 26, 28, 51, 58, 59, 43, 108): "Android",
    (1, 3, 6, 15, 26, 28, 51, 58, 59): "Android",
    # Linux (systemd-networkd / NetworkManager / dhclient / udhcpc)
    (1, 28, 2, 3, 15, 6, 119, 12, 44, 47, 26, 121, 42): "Linux (Ubuntu / Debian)",
    (1, 2, 6, 12, 15, 26, 28, 121, 3, 33, 40, 41, 42, 119, 249, 252, 17): "Linux (NetworkManager)",
    (1, 3, 6, 12, 15, 28, 42): "Linux / Gömülü Sistem",
    (1, 3, 6, 15, 28, 51, 58, 59): "Linux (systemd-networkd)",
    # Cisco IOS / Catalyst
    (1, 6, 15, 44, 3, 33, 150, 43): "Cisco Ağ Cihazı",
    (1, 3, 6, 15, 42, 66, 67, 150): "Cisco Ağ Cihazı",
}

_ARCH_NAMES = {
    0: "PXE İstemci (BIOS)",
    6: "PXE İstemci (UEFI x86)",
    7: "PXE İstemci (UEFI x64)",
    9: "PXE İstemci (UEFI x64)",
    11: "PXE İstemci (UEFI ARM64)",
}


def fingerprint_packet(pkt: "DHCPPacket") -> str:
    """DHCP paketinden istemcinin işletim sistemi / cihaz türünü belirler."""
    vc = (pkt.vendor_class or "").strip()
    vc_l = vc.lower()
    prl = pkt.parameter_request_list or []
    prl_t = tuple(prl)
    vendor = lookup_vendor(pkt.mac) or ""
    vendor_l = vendor.lower()
    host_l = (pkt.hostname or "").lower()

    # 1) Option 93 (PXE Mimari) veya PXEClient Vendor Class
    arch_raw = pkt.options.get(93)
    if arch_raw and len(arch_raw) >= 2:
        arch = int.from_bytes(arch_raw[:2], "big")
        return _ARCH_NAMES.get(arch, f"PXE İstemci (Arch {arch})")
    if "pxeclient" in vc_l:
        if "00007" in vc_l or "00009" in vc_l:
            return "PXE İstemci (UEFI x64)"
        if "00011" in vc_l:
            return "PXE İstemci (UEFI ARM64)"
        return "PXE İstemci (BIOS)"

    # 2) Option 60 (Vendor Class Identifier) — en güvenilir kurumsal işaret
    if vc_l:
        if "cisco" in vc_l:
            if "phone" in vc_l or "cp-" in vc_l or "spa" in vc_l:
                return "Cisco IP Telefon"
            if "ap" in vc_l or "aironet" in vc_l:
                return "Cisco Access Point"
            return "Cisco Switch / Router"
        if any(k in vc_l for k in ("yealink", "polycom", "avaya", "grandstream", "snom", "fanvil", "mitel", "sip-")):
            return "IP Telefon (VoIP)"
        if any(k in vc_l for k in ("laserjet", "officejet", "hp ", "canon", "xerox", "brother", "kyocera", "epson", "ricoh", "lexmark", "konica", "print")):
            return "Ağ Yazıcısı"
        if any(k in vc_l for k in ("hikvision", "dahua", "axis", "hanwha", "bosch", "uniview", "ipcam")):
            return "IP Kamera"
        if "msft 5.0" in vc_l or "msft" in vc_l:
            return "Windows PC"
        if "android-dhcp" in vc_l or "android" in vc_l:
            return "Android"
        if "vmware" in vc_l or "esxi" in vc_l:
            return "VMware ESXi"
        if "aruba" in vc_l or "juniper" in vc_l or "fortinet" in vc_l or "mikrotik" in vc_l or "ubiquiti" in vc_l or "unifi" in vc_l:
            return "Ağ Cihazı (Switch/AP)"
        if any(k in vc_l for k in ("udhcp", "dhcpcd", "dhclient", "linux", "ubuntu", "debian", "anaconda")):
            return "Linux"

    # 3) Option 55 (Parameter Request List) tam veya karakteristik imza eşleşmesi
    if prl_t in _PRL_EXACT:
        return _PRL_EXACT[prl_t]
    if prl:
        prl_set = set(prl)
        if 249 in prl_set and 44 in prl_set and 46 in prl_set:
            return "Windows PC"
        if 114 in prl_set and 119 in prl_set and 252 in prl_set and 121 in prl_set:
            return "Apple macOS / iOS"
        if 150 in prl_set and 43 in prl_set:
            return "Cisco Ağ Cihazı"
        if 26 in prl_set and 28 in prl_set and 51 in prl_set and 58 in prl_set and 59 in prl_set:
            return "Android"

    # 4) IEEE OUI üretici ve hostname ipuçları
    if "apple" in vendor_l or host_l.startswith(("iphone", "ipad", "macbook", "imac")):
        return "Apple macOS / iOS"
    if "cisco" in vendor_l:
        return "Cisco Switch / Router"
    if any(k in vendor_l for k in ("yealink", "polycom", "grandstream", "snom", "avaya", "fanvil")):
        return "IP Telefon (VoIP)"
    if any(k in vendor_l for k in ("hewlett", "hp inc", "canon", "brother", "epson", "kyocera", "xerox", "ricoh", "lexmark", "konica")):
        return "Ağ Yazıcısı"
    if any(k in vendor_l for k in ("hikvision", "dahua", "axis communications", "hanwha", "vivotek")):
        return "IP Kamera"
    if any(k in vendor_l for k in ("aruba", "juniper", "fortinet", "mikrotik", "routerboard", "ubiquiti", "huawei", "planet technology", "tp-link", "netgear", "d-link")):
        return "Ağ Cihazı (Switch/AP)"
    if any(k in vendor_l for k in ("vmware", "xen", "qemu", "virtualbox", "proxmox")):
        return "Sanal Makine"
    if any(k in vendor_l for k in ("samsung", "xiaomi", "oppo", "oneplus", "vivo")):
        return "Mobil Cihaz (Android)"
    if "sanal" in vendor_l:
        return "Sanal / Özel Cihaz"
    if vendor:
        return "Bilgisayar / İstemci"
    return "Bilinmeyen Cihaz"
