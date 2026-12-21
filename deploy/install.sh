#!/usr/bin/env bash
# Qorix DHCP Ubuntu kurulum betiği (22.04 / 24.04)
#   sudo ./deploy/install.sh
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Bu betik root olarak çalıştırılmalı: sudo $0" >&2
  exit 1
fi

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PREFIX=/opt/pydhcpd

echo "==> Paketler kuruluyor"
apt-get update -y
apt-get install -y python3 python3-venv python3-pip iputils-ping

echo "==> pydhcpd sistem kullanıcısı"
id pydhcpd &>/dev/null || useradd --system --no-create-home --shell /usr/sbin/nologin pydhcpd

echo "==> Dizinler"
install -d -m 755 "$PREFIX" /etc/pydhcpd
install -d -m 750 -o pydhcpd -g pydhcpd /var/lib/pydhcpd /var/log/pydhcpd

echo "==> Sanal ortam ve paket"
python3 -m venv "$PREFIX/venv"
"$PREFIX/venv/bin/pip" install --upgrade pip >/dev/null
"$PREFIX/venv/bin/pip" install "$SRC_DIR"
cp "$SRC_DIR/README.md" "$PREFIX/" 2>/dev/null || true

if [[ ! -f /etc/pydhcpd/pydhcpd.yaml ]]; then
  echo "==> Örnek konfigürasyon kopyalanıyor"
  install -m 640 -o root -g pydhcpd "$SRC_DIR/config/pydhcpd.example.yaml" /etc/pydhcpd/pydhcpd.yaml
else
  echo "==> Mevcut /etc/pydhcpd/pydhcpd.yaml korunuyor"
fi

echo "==> systemd servisi"
install -m 644 "$SRC_DIR/deploy/pydhcpd.service" /etc/systemd/system/pydhcpd.service
systemctl daemon-reload
systemctl enable pydhcpd >/dev/null

cat <<EOF

Kurulum tamamlandı.

  1) Konfigürasyonu düzenleyin : sudo nano /etc/pydhcpd/pydhcpd.yaml
  2) Doğrulayın                : sudo -u pydhcpd $PREFIX/venv/bin/pydhcpd --check -c /etc/pydhcpd/pydhcpd.yaml
  3) Başlatın                  : sudo systemctl start pydhcpd
  4) Loglar                    : journalctl -u pydhcpd -f   |   /var/log/pydhcpd/DhcpSrvLog-*.log

Güvenlik duvarı (ufw kullanıyorsanız):
  sudo ufw allow 67/udp
  sudo ufw allow from <PARTNER_IP> to any port 647 proto tcp   # failover
EOF
