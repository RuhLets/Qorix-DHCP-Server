# Qorix Sistem Yöneticisi Kullanım Kılavuzu

Bu doküman, Ubuntu Server (22.04 / 24.04) üzerinde çalışan Qorix DHCP sunucusunun kurulumu, günlük yönetimi, yüksek erişilebilirlik (HA) yapılandırması ve sorun giderme adımlarını kapsar.

---

## 1. Kurulum ve İlk Giriş

### 1.1. Sunucuya Kurulum
Kurulum paketini (`pydhcpd-ubuntu.tar.gz`) Ubuntu sunucuya kopyaladıktan sonra aşağıdaki komutları çalıştırın:

```bash
tar -xzf pydhcpd-ubuntu.tar.gz
cd pydhcpd
sudo bash deploy/install-qorixdhcp.sh
```

- Varsayılan ağ arayüzü otomatik algılanır. Arayüzü elle belirtmek için:
  ```bash
  sudo bash deploy/install-qorixdhcp.sh ens192
  ```
- Birden fazla ağ kartı veya VLAN arayüzü dinlemek için virgülle ayırın:
  ```bash
  sudo bash deploy/install-qorixdhcp.sh ens192,ens192.110,ens192.120
  ```
- Aynı komut mevcut bir kurulumun üzerinde tekrar çalıştırıldığında `/etc/pydhcpd/config.yaml` ve `/var/lib/pydhcpd/leases.db` dosyalarına dokunulmadan yalnızca uygulama güncellenir.

### 1.2. İlk Giriş ve Parola Değişimi
1. Tarayıcıdan `https://<SUNUCU_IP>/` adresine gidin (`http://<SUNUCU_IP>` istekleri otomatik olarak HTTPS'e yönlendirilir).
2. Varsayılan yönetici bilgileriyle giriş yapın:
   - **Kullanıcı adı:** `admin`
   - **Parola:** `admin123`
3. İlk girişten sonra sol menüden **Sistem ve Entegrasyon > Kullanıcılar & Roller** bölümüne girerek `admin` kullanıcısının parolasını değiştirin. Parola değiştirildiğinde üstteki güvenlik hatırlatması kalkar.

### 1.3. Kullanılan Portlar ve Dosya Yolları

| Bileşen | Port / Yol | Açıklama |
| :--- | :--- | :--- |
| DHCPv4 | `67/udp` | İstemci ve Relay (`giaddr`) trafiği |
| DHCPv6 | `547/udp` | IPv6 istemci ve Relay trafiği |
| Yönetim Paneli | `443/tcp` (`80/tcp` yönlendirme) | HTTPS Web arayüzü ve REST API |
| HA Replikasyon | `647/tcp` | Primary–Secondary senkronizasyon kanalı |
| Yapılandırma | `/etc/pydhcpd/config.yaml` | Sunucu, havuz ve entegrasyon ayarları (`chmod 600`) |
| TLS Sertifikası | `/etc/pydhcpd/tls/cert.pem`, `key.pem` | HTTPS sertifika ve özel anahtar |
| Veritabanı | `/var/lib/pydhcpd/leases.db` | Kiralar, kullanıcılar ve IP dağıtım geçmişi |
| Yedekler | `/var/lib/pydhcpd/backups/` | 6 saatte bir otomatik alınan yedekler (son 14 saklanır) |
| Denetim Logları | `/var/log/pydhcpd/` | Günlük CSV denetim kayıtları (90 gün saklanır) |

---

## 2. IPv4 Havuz (VLAN) Yönetimi

### 2.1. Yeni Havuz Oluşturma
1. Sol ağaçtan **IPv4** seçin ve üst çubuktan **+ Yeni Havuz** butonuna tıklayın.
2. Havuz adını (örn. `VLAN110-PERSONEL`), alt ağı (`172.16.10.0/24`), dağıtım aralığını (`172.16.10.20-172.16.10.250`), ağ geçidini (`172.16.10.1`) ve kira süresini (`8h`, `1d`, `7d` vb.) girin.
3. Ağ geçidi veya statik sunucular için dağıtım dışı bırakılacak IP'ler varsa havuzu oluşturduktan sonra **Özellikler / Aralıklar** üzerinden **Hariç Tutulan (Exclusion)** aralığı ekleyin.

> **Not:** Switch üzerinden farklı VLAN'lara IP dağıtılacaksa ilgili VLAN arayüzünde (SVI) `ip helper-address <DHCP_SUNUCU_IP>` tanımlı olmalıdır. Switch üzerinde `ip dhcp snooping information option` etkinse cihazın bağlı olduğu **Switch / Port** bilgisi otomatik olarak kira tablosuna yansır.

### 2.2. VLAN Özet Ekranı ve IP Haritası
- Sol ağaçta herhangi bir havuz adına tıklandığında o VLAN'ın doluluk oranı, dağıtılabilir boş IP sayısı, aktif seçenekleri ve son bağlanan 10 cihazı tek ekranda görüntülenir.
- **IP Haritası** altında `/16` büyüklüğüne kadar tüm alt ağ `/24` bloklar halinde renkli kutucuklarla listelenir. Boş bir IP kutusuna tıklanarak doğrudan sabit rezervasyon oluşturulabilir.

### 2.3. Seçenek Öncelik Sırası
DHCP seçenekleri (Router, DNS, Domain, NTP, PXE vb.) aşağıdaki öncelik sırasıyla istemciye iletilir (sağdaki, soldakini ezer):

`Sunucu Seçenekleri < Sunucu Politikaları < Havuz Seçenekleri < Havuz Politikaları < Rezervasyon Seçenekleri`

---

## 3. Adres Kiraları ve Sabit IP Rezervasyonları

- **Kiradan Sabit IP Oluşturma:** **Adres Kiraları** tablosunda ilgili satıra sağ tıklayıp **Rezervasyona Ekle (Sabitle)** veya satırdaki **Rezerve Et** butonunu kullanın.
- **Toplu Excel / CSV Rezervasyon Aktarımı:** **Rezervasyonlar > CSV / Excel İçe Aktar** ekranından `MAC;IP;Hostname;Açıklama` formatındaki listeyi önce **Önizle** ile doğrulayıp ardından tek seferde içeri alabilirsiniz.
- **Rezervasyona Özel Seçenek:** Her sabit rezervasyonun yanındaki **Seçenekler** butonu ile yalnızca o cihaza özel Router, DNS veya PXE ayarı tanımlanabilir.
- **Çakışma (BAD_ADDRESS) Yönetimi:** ICMP Ping çakışma kontrolü açıkken ağda statik olarak kullanımda olan bir IP tespit edilirse `BAD_ADDRESS` işaretlenir ve istemciye bir sonraki temiz IP verilir. Sorun giderildiğinde **BAD_ADDRESS Temizle** butonu ile bu kayıtlar havuza geri kazandırılır.
- **Tutarlılık Kontrolü (Reconcile):** Havuz özelliklerindeki **Reconcile** komutu, veritabanındaki kiralar ile havuz aralıkları/rezervasyonlar arasındaki tutarsızlıkları tespit edip düzeltir.

---

## 4. Politikalar, PXE ve MAC Filtreleri

- **Politikalar:** MAC ön eki, Vendor Class (`MSFT 5.0`, `Yealink*` vb.), User Class, Client-ID, Switch/Port veya PXE mimarisi koşularına göre farklı IP aralığı, kira süresi veya DHCP seçeneği verilebilir.
- **SCCM / WDS PXE Kurulumu:** İlgili havuzun **Politikalar & PXE** ekranındaki **SCCM / WDS PXE Kur** butonu ile tek seferde BIOS, UEFI x64 ve UEFI ARM64 politikaları oluşturulur.
- **MAC Filtreleri:** **IPv4 > MAC Filtreleri** altından izin listesi (Allow) veya engelleme listesi (Deny) tanımlanabilir. Joker karakter (`aa:bb:cc:*`) desteklenir; engelleme listesi her zaman önceliklidir.

---

## 5. IPv6 Yönetimi

- **IPv6 > IPv6 Havuzları & Rezervasyon** ekranından `/64` prefix tanımlanabilir, DNSv6 sunucuları ve Domain Search listesi eklenebilir.
- İstemcinin DUID bilgisiyle sabit IPv6 rezervasyonu yapılabilir.
- DHCPv6 Relay (`RELAY-FORW` / `RELAY-REPL`) desteklenir.

---

## 6. Yüksek Erişilebilirlik (Yüksek Erişilebilirlik Menüsü)

İki Ubuntu sunucu arasında kesintisiz DHCP hizmeti için **Hot Standby** veya **Load Balance** modları kullanılabilir:

1. Aynı kurulum paketini ikinci Ubuntu sunucuya kurun.
2. Her iki sunucuda da **Yüksek Erişilebilirlik** ekranına girin:
   - **Birincil Sunucu:** Rol `primary`, Partner IP olarak ikincil sunucunun IP'sini girin.
   - **İkincil Sunucu:** Rol `secondary`, Partner IP olarak birincil sunucunun IP'sini girin.
   - Her iki tarafta **İlişki Adı**, **Mod** (`hot_standby` veya `load_balance`), **Port (`647`)** ve **Ortak Gizli Anahtar** birebir aynı olmalıdır.
3. **Hot Standby Modu:** Birincil sunucu `normal` durumdayken ikincil sunucu otomatik olarak **salt okunur** moda geçer; birincilde yapılan her havuz, rezervasyon ve ayar değişikliği anında ikincile eşitlenir. Birincil sunucu devre dışı kaldığında ikincil sunucu otomatik olarak yönetimi ve IP dağıtımını devralır.
   - Varsayılan `%5` Standby Rezervi, birincil aniden çöktüğünde ikincilin yeni istemcilere hemen IP verebilmesi için ayrılır.

---

## 7. Güvenlik ve İzleme

- **IP Dağıtım Geçmişi:** Dağıtılan, yenilenen, bırakılan veya süresi dolan tüm IP–MAC eşleşmeleri kalıcı olarak saklanır (180 gün). IP, MAC, cihaz adı, Switch/Port veya belirli bir **tarih/saat** girilerek sorgulanabilir ve Excel uyumlu CSV olarak indirilebilir.
- **Denetim Kayıtları:** Tüm DHCP olayları ve yönetici değişiklikleri (kullanıcı adı ve kaynak IP ile birlikte) `/var/log/pydhcpd/` altında günlük CSV dosyalarına yazılır.
- **Canlı Paket İzleyici:** Gelen/giden DHCP paketleri istemci bazlı gruplanarak gösterilir. Satıra tıklandığında o cihazın tüm `DISCOVER / OFFER / REQUEST / ACK / NAK` akışı kronolojik olarak açılır; **Yalnızca Sorunlu Olanlar** filtresiyle hatalı istemciler hızla ayrıştırılır.
- **Yetkisiz (Rogue) DHCP ve Hız Limiti:** **Sistem ve Entegrasyon > Sunucu Özellikleri** ekranından ağda yetkisiz DHCP taraması başlatılabilir ve DHCP DoS/Flood koruması tarafından karantinaya alınan MAC adreslerinin engeli kaldırılabilir.

---

## 8. Sistem, Entegrasyonlar ve Yedekleme

- **Kullanıcılar & Roller:** Üç rol bulunur:
  - `Yönetici`: Tüm sistem ve yapılandırma yetkileri.
  - `Operatör`: Yalnızca sabit IP rezervasyonu ekleme/silme, kirayı sabitleme ve kira silme.
  - `İzleyici`: Tüm ekranlarda salt okunur erişim.
  - Bir kullanıcının parolası sıfırlandığında veya hesabı pasifleştirildiğinde mevcut oturumu anında sonlandırılır.
- **Active Directory (LDAP/LDAPS):** **Sistem ve Entegrasyon > Active Directory & Syslog** ekranından DC adresi, Domain, Base DN ve yetkili AD grubu tanımlanarak kurumsal kullanıcılarla giriş açılabilir.
- **Syslog (SIEM) ve Prometheus:** Aynı ekrandan Graylog, Wazuh, QRadar vb. SIEM sistemlerine RFC 5424/3164 Syslog iletimi açılabilir; Zabbix/Grafana/Prometheus için `/metrics` uç noktası Bearer token ile kullanılabilir.
- **Dinamik DNS (DDNS):** **Dinamik DNS & Yedekleme** ekranından RFC 2136 + TSIG + DHCID (Name Protection) ayarları yapılandırılır.
- **Windows Server'dan Taşıma:** Windows DHCP sunucusunda `Export-DhcpServer -File dhcp.xml -Force` ile alınan dosya **Windows XML İçe Aktar** üzerinden önizlenip tek seferde aktarılabilir.
- **HTTPS / TLS Sertifikası Alma ve Yükleme:** Kurum CA (AD CS) veya PFX sertifikası kullanmak için CSR üretip (`openssl req -new -newkey rsa:2048 -nodes -keyout qorix.key -out qorix.csr -addext "subjectAltName=DNS:...,IP:..."`) ya da PFX'i PEM'e çevirip (`openssl pkcs12 -in dosya.pfx -clcerts -nokeys -out cert.pem` / `-nocerts -nodes -out key.pem`) **Sistem ve Entegrasyon > TLS Sertifikası** ekranından yükleyin ve `sudo systemctl restart pydhcpd` çalıştırın.
- **Yedekleme ve Geri Yükleme:** Sistem 6 saatte bir otomatik yedek alır; istenildiğinde **Yeni Yedek** ile anlık yedek alınabilir veya listedeki bir yedekten tek tıkla geri dönülebilir.

---

## 9. Linux Servis ve Sorun Giderme Komutları

```bash
# Servis durumunu ve son logları kontrol etme
sudo systemctl status pydhcpd

# Canlı log akışını izleme
sudo journalctl -u pydhcpd -f

# Yapılandırmayı kesintisiz yeniden yükleme (aktif kiralar kopmaz)
sudo systemctl reload pydhcpd

# Servisi yeniden başlatma
sudo systemctl restart pydhcpd

# Konfigürasyon dosyasını başlatmadan önce doğrulama
pydhcpd --check -c /etc/pydhcpd/config.yaml

# Açık portları doğrulama (67/udp, 547/udp, 443/tcp, 80/tcp, 647/tcp)
sudo ss -tulnp | grep -E ':(67|80|443|547|647)\b'
```

### Sık Karşılaşılan Durumlar
- **UDP 67 portu dolu hatası:** Sunucuda daha önce `isc-dhcp-server`, `kea-dhcp4-server` veya `dnsmasq` kuruluysa durdurup devre dışı bırakın: `sudo systemctl disable --now isc-dhcp-server`.
- **İstemci farklı VLAN'dan IP alamıyor:** İlgili VLAN'ın havuzunun **Aktif** olduğundan ve switch SVI arayüzünde `ip helper-address` adresinin doğru tanımlandığından emin olun. **Canlı Paket İzleyici** üzerinden `DISCOVER` paketinin ulaşıp ulaşmadığını kontrol edin.
- **Sunucu yeniden başladığında otomatik açılış:** Kurulum betiği servisi `systemctl enable pydhcpd` ile etkinleştirir; elektrik kesintisi veya reboot sonrası ağ hazır olduğunda servis otomatik başlar.

### Sistemden Tamamen Kaldırma
Kurulu bir sunucudan Qorix DHCP'yi servis, uygulama, yapılandırma, veritabanı, loglar ve kullanıcı hesabıyla birlikte tamamen temizlemek için:

```bash
sudo bash deploy/uninstall-qorixdhcp.sh --yes
```

- Yalnızca uygulamayı kaldırıp `/etc/pydhcpd`, `/var/lib/pydhcpd` ve `/var/log/pydhcpd` dizinlerini korumak için `--keep-data` kullanın.
- Kaldırma betiği elinizde yoksa tek seferde manuel temizlik için:
  ```bash
  sudo systemctl disable --now pydhcpd
  sudo rm -rf /etc/systemd/system/pydhcpd.service /usr/local/bin/pydhcpd /opt/pydhcpd /etc/pydhcpd /var/lib/pydhcpd /var/log/pydhcpd
  sudo systemctl daemon-reload
  sudo userdel pydhcpd 2>/dev/null || true
  ```
