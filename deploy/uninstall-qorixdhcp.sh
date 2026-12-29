#!/usr/bin/env bash
# Qorix DHCP — Sistemden Tam Kaldırma Betiği (Ubuntu 22.04 / 24.04)
# Kullanım:
#   sudo bash deploy/uninstall-qorixdhcp.sh              # Tam kaldırma (onay ister)
#   sudo bash deploy/uninstall-qorixdhcp.sh --yes        # Onay sormadan tamamen kaldırır
#   sudo bash deploy/uninstall-qorixdhcp.sh --keep-data  # Yalnızca servisi ve uygulamayı kaldırır; ayar, DB ve logları korur
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "HATA: Bu betik root (sudo) yetkisiyle çalıştırılmalıdır." >&2
  exit 1
fi

AUTO_YES=0
KEEP_DATA=0
for arg in "$@"; do
  case "$arg" in
    -y|--yes) AUTO_YES=1 ;;
    --keep-data) KEEP_DATA=1 ;;
    -h|--help)
      echo "Kullanım: sudo bash $0 [--yes|-y] [--keep-data]"
      exit 0
      ;;
    *)
      echo "HATA: Bilinmeyen parametre: $arg" >&2
      exit 1
      ;;
  esac
done

if [[ $AUTO_YES -eq 0 ]]; then
  if [[ $KEEP_DATA -eq 1 ]]; then
    echo "UYARI: Qorix DHCP servisi ve /opt/pydhcpd kaldırılacak (/etc/pydhcpd, /var/lib/pydhcpd, /var/log/pydhcpd korunacak)."
  else
    echo "UYARI: Qorix DHCP servisi, uygulama (/opt/pydhcpd), ayarlar (/etc/pydhcpd), veritabanı (/var/lib/pydhcpd) ve loglar (/var/log/pydhcpd) TAMAMEN silinecektir."
  fi
  read -r -p "Devam etmek istiyor musunuz? [e/H]: " ans
  if [[ ! "${ans,,}" =~ ^(e|evet|y|yes)$ ]]; then
    echo "İşlem iptal edildi."
    exit 0
  fi
fi

echo "==> [1/5] Servis durduruluyor ve kaldırılıyor..."
if systemctl list-unit-files pydhcpd.service &>/dev/null; then
  systemctl stop pydhcpd.service 2>/dev/null || true
  systemctl disable pydhcpd.service 2>/dev/null || true
fi
rm -f /etc/systemd/system/pydhcpd.service
systemctl daemon-reload
systemctl reset-failed 2>/dev/null || true

echo "==> [2/5] Uygulama dosyaları ve komut bağlantısı kaldırılıyor..."
rm -f /usr/local/bin/pydhcpd
rm -rf /opt/pydhcpd

echo "==> [3/5] Yapılandırma, veritabanı ve loglar işleniyor..."
if [[ $KEEP_DATA -eq 0 ]]; then
  rm -rf /etc/pydhcpd /var/lib/pydhcpd /var/log/pydhcpd
  echo "    /etc/pydhcpd, /var/lib/pydhcpd ve /var/log/pydhcpd tamamen silindi."
else
  echo "    --keep-data seçili: /etc/pydhcpd, /var/lib/pydhcpd ve /var/log/pydhcpd korundu."
fi

echo "==> [4/5] Sistem kullanıcısı ve grubu kaldırılıyor..."
if [[ $KEEP_DATA -eq 0 ]]; then
  id -u pydhcpd &>/dev/null && userdel pydhcpd 2>/dev/null || true
  getent group pydhcpd &>/dev/null && groupdel pydhcpd 2>/dev/null || true
fi

echo "==> [5/5] Qorix UFW güvenlik duvarı kuralları temizleniyor..."
if command -v ufw &>/dev/null && ufw status | grep -q "Status: active"; then
  mapfile -t RULE_NUMS < <(ufw status numbered | awk -F'[][]' '/Qorix / {gsub(/ /, "", $2); if ($2 ~ /^[0-9]+$/) print $2}' | sort -rn)
  for num in "${RULE_NUMS[@]}"; do
    yes | ufw delete "$num" >/dev/null 2>&1 || true
  done
fi

echo ""
echo "=================================================================="
echo " Qorix DHCP sistemden kaldırıldı."
echo "=================================================================="
