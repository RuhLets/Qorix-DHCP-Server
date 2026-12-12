# pydhcpd-server

Ubuntu Linux (22.04 / 24.04) üzerinde çalışan; ağdaki tüm istemcilere (Windows, Linux, macOS, VoIP, PXE/SCCM ve ağ cihazları) yönelik yüksek erişilebilirlikli (HA) **DHCPv4 ve DHCPv6 sunucusu** ve yerleşik **Web Yönetim Konsolu**.

## Özellikler
- **DHCPv4 & DHCPv6 (20.000+ İstemci Ölçeği):** Çoklu VLAN/havuz (scope), tekil ve aralık hariç tutma (exclusions), sabit MAC/DUID rezervasyonları, rezervasyona özel seçenekler, superscope, DHCP Relay (`giaddr`, Cisco/Aruba Option 82 Switch/Port çözümleme, Option 118/82.5), BOOTP ve çift SCCM/WDS PXE (UEFI + BIOS) politikaları.
- **Yüksek Erişilebilirlik (HA):** Load Balance (RFC 3074) ve Hot Standby modları, HMAC-SHA256 imzalı partner replikasyonu, canlı yapılandırma senkronizasyonu ve salt okunur yedek düğüm koruması.
- **Güvenlik ve İzleme:** ICMP çakışma algılama (`BAD_ADDRESS`), MAC izin/engel filtreleri, DHCP DoS/Flood hız sınırlama, yetkisiz (Rogue) DHCP taraması, yerel RBAC kullanıcı yönetimi (Yönetici/Operatör/İzleyici), Active Directory (LDAP/LDAPS) girişi, Web arayüzünden PEM TLS sertifika yükleme, Türkçe denetim kayıtları, 5651 IP dağıtım geçmişi ve CSV dışa aktarım.
- **Entegrasyon & Çift Yönlü Windows Geçişi:** Dinamik DNS (RFC 2136 + RFC 4701 DHCID + TSIG), RFC 5424/3164 Syslog (SIEM), Prometheus `/metrics`, Windows Server `Export-DhcpServer` / `Import-DhcpServer` uyumlu **XML İçe & Dışa Aktarım** ve CSV toplu rezervasyon içe aktarım.
- **Web Yönetim Paneli:** Yerleşik HTTPS yönetim arayüzü (açık/koyu tema), yüksek kontrastlı görsel IP haritası, canlı paket izleyici, IEEE OUI üretici çözümleme ve cihaz/işletim sistemi parmak izi.

## GitHub Codespaces ile Tek Tıkla Canlı Dene

[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/RuhLets/pydhcpd-server)

Codespace açıldığında demo DHCP sunucusu (**Port 8067**) ve Sanal Lab (**Port 8090**) otomatik başlar:
- **Yönetici:** `admin` / `admin123`
- **Operatör:** `operator` / `Operator123!`
- **İzleyici:** `izleyici` / `Izleyici123!`

## Kurulum (Ubuntu 22.04 / 24.04)

```bash
git clone https://github.com/RuhLets/pydhcpd-server.git
cd pydhcpd-server
sudo bash deploy/install-ubuntu.sh
```

Kurulum sonrası yönetim paneli `https://<SUNUCU_IP>/` adresinden açılır (`http://` istekleri otomatik olarak HTTPS'e yönlendirilir).

## Geliştirme ve Testler

```bash
python -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/pytest -q
```

## Servis Komutları

```bash
sudo systemctl status pydhcpd
sudo systemctl reload pydhcpd
sudo systemctl restart pydhcpd
sudo journalctl -u pydhcpd -f
```
