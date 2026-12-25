# Qorix DHCP — Ubuntu Server Kurulum Kılavuzu

## Kurulum
Paketi sunucuya kopyaladıktan sonra:

```bash
mkdir -p /tmp/pydhcpd-install
tar -xzf pydhcpd-ubuntu.tar.gz -C /tmp/pydhcpd-install
cd /tmp/pydhcpd-install
sudo bash deploy/install-qorixdhcp.sh
```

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
