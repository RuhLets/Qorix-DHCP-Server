# Qorix DHCP — Ubuntu Server Kurulum Kılavuzu

## Kurulum
Paketi sunucuya kopyaladıktan sonra:

```bash
mkdir -p /tmp/pydhcpd-install
unzip -q pydhcpd-ubuntu.zip -d /tmp/pydhcpd-install
cd /tmp/pydhcpd-install/pydhcpd
sudo bash deploy/install-qorixdhcp.sh
```
*(Sunucuda `unzip` kurulu değilse: `python3 -m zipfile -e pydhcpd-ubuntu.zip /tmp/pydhcpd-install`)*

- Tek arayüz belirtmek için: `sudo bash deploy/install-qorixdhcp.sh ens192`
- Çoklu arayüz için: `sudo bash deploy/install-qorixdhcp.sh ens192,ens192.110`

## Erişim ve Yönetim
- **Web Paneli:** `https://<SUNUCU_IP>/`
- **Varsayılan Giriş:** `admin` / `admin123`

```bash
sudo systemctl status pydhcpd      # Servis durumu
sudo systemctl restart pydhcpd     # Yeniden başlat
sudo journalctl -u pydhcpd -f      # Canlı loglar
```

## Sistemden Tamamen Kaldırma
Betik ile kaldırmak için:
```bash
sudo bash deploy/uninstall-qorixdhcp.sh --yes
```
*(Ayar ve veritabanını korumak isterseniz `--keep-data` parametresi ekleyin.)*

Betik olmadan doğrudan komutlarla tamamen kaldırmak için:
```bash
sudo systemctl disable --now pydhcpd
sudo rm -rf /etc/systemd/system/pydhcpd.service /usr/local/bin/pydhcpd /opt/pydhcpd /etc/pydhcpd /var/lib/pydhcpd /var/log/pydhcpd
sudo systemctl daemon-reload
sudo userdel pydhcpd 2>/dev/null || true
```
