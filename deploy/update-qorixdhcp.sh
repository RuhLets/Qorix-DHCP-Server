#!/usr/bin/env bash
# Qorix DHCP — Mevcut Kurulumu Yerinde Güncelleme Betiği (Ayarlara ve Veritabanına Dokunmaz)
# Kullanım:
#   tar -xzf pydhcpd-guncelleme.tar.gz
#   cd pydhcpd-guncelleme
#   sudo bash update-qorixdhcp.sh
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "HATA: Bu betik root (sudo) yetkisiyle çalıştırılmalıdır." >&2
  exit 1
fi

INSTALL_DIR="/opt/pydhcpd"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ ! -d "$INSTALL_DIR" ]]; then
  echo "HATA: Mevcut kurulum bulunamadı ($INSTALL_DIR). Önce tam kurulum yapın." >&2
  exit 1
fi

echo "==> [1/4] Uygulama dosyaları güncelleniyor (config.yaml ve leases.db korunuyor)..."
rm -rf "$INSTALL_DIR/src/pydhcpd"
mkdir -p "$INSTALL_DIR/src"
cp -r "$SRC_DIR/src/pydhcpd" "$INSTALL_DIR/src/pydhcpd"

if [[ -d "$INSTALL_DIR/lib/pydhcpd" ]]; then
  rm -rf "$INSTALL_DIR/lib/pydhcpd"
  cp -r "$SRC_DIR/src/pydhcpd" "$INSTALL_DIR/lib/pydhcpd"
fi

# Eğer venv site-packages içine kuruluysa orayı da güncelle
for sp in "$INSTALL_DIR"/.venv/lib/python*/site-packages/pydhcpd; do
  if [[ -d "$sp" && ! -L "$sp" ]]; then
    rm -rf "$sp"
    cp -r "$SRC_DIR/src/pydhcpd" "$sp"
  fi
done

echo "==> [2/4] Python bağımlılıkları doğrulanıyor..."
if [[ -x "$INSTALL_DIR/.venv/bin/python3" ]]; then
  "$INSTALL_DIR/.venv/bin/python3" -c "import yaml, aiohttp, dns, ldap3, pydhcpd"
elif [[ -d "$INSTALL_DIR/lib" ]]; then
  PYTHONPATH="$INSTALL_DIR/lib" python3 -c "import yaml, aiohttp, dns, ldap3, pydhcpd"
else
  PYTHONPATH="$INSTALL_DIR/src" python3 -c "import yaml, aiohttp, dns, ldap3, pydhcpd"
fi

echo "==> [3/4] Qorix DHCP servisi yeniden başlatılıyor..."
systemctl restart pydhcpd.service
sleep 1

echo "==> [4/4] Servis durumu doğrulanıyor..."
if systemctl is-active --quiet pydhcpd.service; then
  echo "Güncelleme tamamlandı — pydhcpd servisi aktif ve çalışıyor."
else
  echo "UYARI: Servis başlatılamadı, logları kontrol edin: sudo journalctl -u pydhcpd -n 30" >&2
  exit 1
fi
