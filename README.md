# Qorix DHCP Server

![Version](https://img.shields.io/badge/version-1.0.2-blue)
![Python](https://img.shields.io/badge/python-3.10%2B-3776AB)
![Platform](https://img.shields.io/badge/Ubuntu-22.04%20%7C%2024.04-E95420)
[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/RuhLets/Qorix-DHCP-Server)

Ubuntu Linux (22.04 / 24.04) üzerinde çalışan; ağdaki tüm istemcilere (**Windows, Linux, macOS, VoIP telefonlar, PXE/SCCM ve ağ cihazları**) hizmet veren yüksek erişilebilirlikli (HA) **DHCPv4 & DHCPv6 sunucusu** ve yerleşik **Web Yönetim Konsolu**.

Windows Server DHCP'nin gelişmiş özellik setini (politikalar, çift SCCM/PXE, failover, rezervasyon seçenekleri, filtreler, XML aktarım) hafif, tek servisli ve modern bir Linux çözümüne taşır.

---

## GitHub Codespaces ile Tek Tıkla Canlı Dene

[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/RuhLets/Qorix-DHCP-Server)

Codespace açıldığında örnek bir demo DHCP sunucusu (**Port 8067**) ve Sanal Ağ Laboratuvarı (**Port 8090**) otomatik başlar:

> **Web Paneline Erişim:** Codespace açıldığında sol alttaki **Ports (Bağlantı Noktaları)** sekmesinden **8067** portunun yanındaki tarayıcı/dünya simgesine tıklayın (veya otomatik açılan önizleme sekmesini kullanın).

| Rol | Kullanıcı Adı | Parola | Yetki |
|---|---|---|---|
| **Yönetici** | `admin` | `admin123` | Tüm sunucu, havuz, politika, HA, DDNS, TLS ve kullanıcı ayarları |
| **Operatör** | `operator` | `Operator123!` | Sabit IP rezervasyonu ekleme/düzenleme/silme ve kira yönetimi |
| **İzleyici** | `izleyici` | `Izleyici123!` | Yalnızca okuma (havuzlar, kiralar, IP haritası, canlı paketler) |

---

## Özellikler

### 1. DHCPv4 & DHCPv6 Motoru (20.000+ İstemci Ölçeği)
- **Çoklu VLAN & Havuz (Scope) Yönetimi:** `/16` dahil büyük alt ağlarda O(1) imleçli yüksek hızlı IP tahsisi.
- **Hariç Tutma (Exclusions) & Sabit Rezervasyonlar:** Tekil IP veya aralık hariç tutma, MAC (IPv4) / DUID (IPv6) sabit rezervasyonları, rezervasyona özel DHCP seçenekleri, aktif kirayı tek tıkla rezervasyona çevirme, Excel/CSV toplu rezervasyon içe aktarma.
- **Politikalar & Çift SCCM / WDS PXE (UEFI + BIOS):** `Vendor Class (Opt 60)`, `Client Arch (Opt 93)`, `MAC`, `User Class (Opt 77)`, `Hostname`, `Client ID` ve `Option 82` koşullarıyla özel IP aralığı, özel kira süresi ve Option 66/67 dağıtımı. Politika aralıkları `DISCOVER`, `INIT-REBOOT` ve `RENEW` aşamalarının tamamında sıkı şekilde korunur.
- **DHCPv6 (RFC 8415):** `SOLICIT / ADVERTISE / REQUEST / REPLY / RENEW / REBIND / RELEASE / DECLINE / INFO-REQ`, `RELAY-FORW / RELAY-REPL` (Interface-ID yansıtmalı) ve bellek önbellekli SQLite kalıcılığı.
- **Relay & Switch/Port Görünürlüğü:** `giaddr`, `Option 118 / 82.5` (Subnet Selection) ve **Cisco / Aruba Option 82** (`Remote-ID` + ikili `Circuit-ID` VLAN/Port çözümleme), Superscope grupları ve BOOTP desteği.

### 2. Yüksek Erişilebilirlik (HA Failover)
- **Hot Standby (Sıcak Yedek)** ve **Load Balance (RFC 3074 Yük Dengeleme)** modları.
- **HMAC-SHA256** imzalı TCP partner replikasyonu, havuz bazlı seçici failover (`failover.scopes`).
- **Canlı Yapılandırma Senkronizasyonu:** Birincil düğümde yapılan havuz/rezervasyon/politika değişiklikleri ikincil düğüme otomatik aktarılır.
- **Split-Brain Koruması & Salt-Okunur Yedek:** Hot Standby modunda yedek düğümde yanlışlıkla yapılan yapılandırma değişiklikleri (`409`) engellenir; eş bağlantı geri geldiğinde zaman damgasına göre tutarlı tam senkron yapılır.

### 3. Çift Yönlü Windows Server DHCP Geçişi
- **Windows XML İçe Aktar:** `Export-DhcpServer` çıktısından havuzları, aralıkları, hariç tutmaları, rezervasyonları, seçenekleri, MAC filtrelerini ve çift SCCM/PXE (BIOS + UEFI) politikalarını önizlemeli olarak aktarır.
- **Windows XML Dışa Aktar:** İstediğiniz zaman Microsoft `Import-DhcpServer` şemasına uyumlu `.xml` dosyasını (aktif kiralar dahil) indirip tek PowerShell komutuyla Windows Server'a geri dönebilirsiniz:
  ```powershell
  Import-DhcpServer -ComputerName localhost -File C:\pydhcpd-windows-dhcp.xml -Leases -ScopeOverwrite -Force
  ```

### 4. Güvenlik, Yetkilendirme (RBAC) & HTTPS/TLS
- **3 Rol RBAC + Active Directory (LDAP/LDAPS):** Yerel kullanıcılar veya AD güvenlik grubu üzerinden oturum açma, kaba kuvvet (brute-force) kilidi, güvenlik HTTP başlıkları (CSP, HSTS, X-Frame-Options).
- **Web Arayüzünden TLS Sertifikası Yükleme:** Aktif HTTPS sertifikasının CN, veren kurum, SAN ve kalan gün bilgisini görüntüleme; yeni PEM sertifika + özel anahtarı kriptografik olarak doğrulayıp atomik kaydetme.
- **Ağ Koruma Mekanizmaları:**
  - **ICMP Ping Çakışma Tespiti (`BAD_ADDRESS`):** Dağıtmadan önce IP'yi yoklar, yanıt veren veya `DHCPDECLINE` alan adresleri karantinaya alır.
  - **DHCP DoS / Flood Hız Sınırlama:** Aşırı istek gönderen MAC adreslerini geçici karantinaya alır.
  - **Yetkisiz (Rogue) DHCP Tarayıcı:** Ağdaki yetkisiz DHCP sunucularını tespit edip alarm üretir.
  - **MAC Erişim Filtreleri:** Joker (`*`) destekli İzin (Allow) ve Engel (Deny) listeleri.

### 5. Web Yönetim Konsolu, İzleme & Entegrasyonlar
- **Masaüstü Tarzı Web Paneli:** Açık ve koyu tema, sol ağaç menüsü, hızlı global arama, ayraçsız MAC arama (`aabbcc` / `aa:bb:cc` / `aa-bb-cc`), titreşimsiz canlı yenileme.
- **Yüksek Kontrastlı Görsel IP Haritası (IPAM):** `/24` blok gruplu, Boş / Aktif DHCP / Sabit Rezervasyon / Hariç / Çakışma renk ayrımlı harita ve harita içi anlık vurgulama.
- **Canlı Paket İzleyici & Cihaz Tanıma:** İstemci bazlı gruplanmış paket akışı (`DISCOVER → OFFER → REQUEST → ACK`), IEEE OUI üretici çözümleme ve DHCP parmak iziyle OS/cihaz tipi tespiti.
- **Dinamik DNS (RFC 2136 + RFC 4701):** `Option 81` + `DHCID` isim koruması, TSIG doğrulaması, kira bitişi ve `DHCPDECLINE` sırasında otomatik DNS kaydı temizleme.
- **SIEM, 5651 & Metrikler:** Arka plan kuyruklu RFC 5424 / RFC 3164 **Syslog** (UDP/TCP), tarih/saat sorgulanabilir **5651 IP Dağıtım Geçmişi** (CSV dışa aktarım), günlük döngülü denetim kayıtları, **Prometheus `/metrics`** ve sıcak SQLite yedekleme/geri yükleme.

---

## Performans & Doğrulama

| Test Senaryosu | Sonuç |
|---|---|
| **Otomatik Birim & Entegrasyon Testleri (`pytest`)** | **56 / 56 geçti** |
| **IPv4 20.000 İstemci + Dual-SCCM PXE Stres Testi** | **20.000 / 20.000** başarılı · **0 sızıntı** · ~910+ kira/sn |
| **DHCPv6 20.000 İstemci + Relay + RENEW/RELEASE/DECLINE** | **20.000 / 20.000** başarılı · **0 hata** · ~3.550+ kira/sn |
| **HA Failover Split-Brain & Çoklu Parça Senkron** | 651 kiralı canlı TCP senkron ve zaman damgası çözümü doğrulandı |

---

## Kurulum (Ubuntu 22.04 / 24.04)

```bash
git clone https://github.com/RuhLets/Qorix-DHCP-Server.git
cd Qorix-DHCP-Server
sudo bash deploy/install-qorixdhcp.sh
```

- Tek ağ arayüzü belirtmek için: `sudo bash deploy/install-qorixdhcp.sh ens192`
- Çoklu arayüz (VLAN) için: `sudo bash deploy/install-qorixdhcp.sh ens192,ens192.110`

Kurulum sonrası Web Yönetim Paneli **`https://<SUNUCU_IP>/`** adresinden açılır (`http://` istekleri otomatik olarak HTTPS'e yönlendirilir).  
Varsayılan giriş: **`admin` / `admin123`** *(ilk girişte kullanıcılar ekranından değiştirmeniz önerilir).*

### Mevcut Kurulumu Güncelleme
`/etc/pydhcpd/config.yaml`, `/etc/pydhcpd/tls/` sertifikalarınız, `/var/lib/pydhcpd/leases.db` veritabanınız ve `/var/log/pydhcpd/` loglarınız korunarak yalnızca uygulama kodunu güncellemek için:

```bash
sudo bash deploy/update-qorixdhcp.sh
```

### Sistemden Tamamen Kaldırma
Kurulu Qorix DHCP servisini, uygulama dosyalarını, yapılandırmayı, veritabanını, logları, sistem kullanıcısını ve UFW kurallarını tamamen kaldırmak için:

```bash
sudo bash deploy/uninstall-qorixdhcp.sh --yes
```

*(Ayar ve veritabanını koruyarak yalnızca servisi kaldırmak için `--keep-data` ekleyin. Betik olmadan tek komutla manuel kaldırmak için: `sudo systemctl disable --now pydhcpd; sudo rm -rf /etc/systemd/system/pydhcpd.service /usr/local/bin/pydhcpd /opt/pydhcpd /etc/pydhcpd /var/lib/pydhcpd /var/log/pydhcpd; sudo systemctl daemon-reload; sudo userdel pydhcpd 2>/dev/null || true`)*

---

## Servis ve CLI Komutları

```bash
# systemd servis yönetimi
sudo systemctl status pydhcpd
sudo systemctl reload pydhcpd      # Yapılandırmayı kesintisiz yeniden yükle (SIGHUP)
sudo systemctl restart pydhcpd
sudo journalctl -u pydhcpd -f

# Yapılandırma doğrulama ve test araçları
pydhcpd --check -c /etc/pydhcpd/config.yaml
pydhcpd-sim --help                 # DHCP istemci simülatörü
pydhcpd-bench --help               # Performans ölçüm aracı
```

---

## Yerel Geliştirme ve Testler

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/pytest -v
```
