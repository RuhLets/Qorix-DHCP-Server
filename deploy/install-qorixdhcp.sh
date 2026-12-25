#!/usr/bin/env bash
# Qorix DHCP — Kurumsal Kurulum Betiği (Ubuntu 22.04 / 24.04)
# Kullanım:
#   sudo bash deploy/install-qorixdhcp.sh                 # Varsayılan ağ arayüzü
#   sudo bash deploy/install-qorixdhcp.sh ens192          # Tek arayüz
#   sudo bash deploy/install-qorixdhcp.sh ens192,ens224   # Çoklu arayüz
set -euo pipefail

RAW_IFACES="${1:-$(ip route show default 2>/dev/null | awk '{print $5; exit}')}"
RAW_IFACES="${RAW_IFACES:-eth0}"
INSTALL_DIR="/opt/pydhcpd"
ETC_DIR="/etc/pydhcpd"
DATA_DIR="/var/lib/pydhcpd"
LOG_DIR="/var/log/pydhcpd"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WHEEL_DIR=""
if [[ -d "$SRC_DIR/wheels" ]]; then
  WHEEL_DIR="$SRC_DIR/wheels"
elif [[ -d "$SRC_DIR/dist/wheels" ]]; then
  WHEEL_DIR="$SRC_DIR/dist/wheels"
fi
USE_LOCAL_PKGS=0
[[ -n "$WHEEL_DIR" ]] && USE_LOCAL_PKGS=1

if [[ $EUID -ne 0 ]]; then
  echo "HATA: Bu betik root (sudo) yetkisiyle çalıştırılmalıdır." >&2
  exit 1
fi

HAS_VENV=0
if command -v python3 &>/dev/null && python3 -c "import venv, ensurepip" &>/dev/null; then
  HAS_VENV=1
fi

echo "==> [1/6] Sistem gereksinimleri kontrol ediliyor..."
if ! command -v systemctl &>/dev/null; then
  echo "HATA: systemd (systemctl) bulunamadı." >&2
  exit 1
fi
if [[ $USE_LOCAL_PKGS -eq 1 ]]; then
  if ! command -v python3 &>/dev/null; then
    echo "HATA: Sunucuda python3 bulunamadı." >&2
    exit 1
  fi
  if ! python3 -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)"; then
    echo "HATA: Python 3.10 veya üzeri gereklidir." >&2
    exit 1
  fi
  if ! command -v openssl &>/dev/null; then
    echo "HATA: Sunucuda openssl bulunamadı (TLS sertifikası ve token üretimi için gereklidir)." >&2
    exit 1
  fi
  if ! command -v ping &>/dev/null; then
    echo "UYARI: 'ping' komutu bulunamadı; ICMP çakışma kontrolü yalnızca ham soket yetkisiyle çalışacaktır." >&2
  fi
else
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq python3 python3-venv python3-pip openssl iputils-ping
  HAS_VENV=1
fi

echo "==> [2/6] Sistem kullanıcısı ve dizinler hazırlanıyor..."
id -u pydhcpd &>/dev/null || useradd --system --home-dir "$DATA_DIR" --shell /usr/sbin/nologin pydhcpd
mkdir -p "$INSTALL_DIR" "$ETC_DIR/tls" "$DATA_DIR/backups" "$LOG_DIR"

echo "==> [3/6] Uygulama kuruluyor..."
rm -rf "$INSTALL_DIR/src"
cp -r "$SRC_DIR/src" "$SRC_DIR/pyproject.toml" "$INSTALL_DIR/"
[[ -f "$SRC_DIR/README.md" ]] && cp "$SRC_DIR/README.md" "$INSTALL_DIR/" || touch "$INSTALL_DIR/README.md"

if [[ $USE_LOCAL_PKGS -eq 1 && $HAS_VENV -eq 0 ]]; then
  rm -rf "$INSTALL_DIR/lib" "$INSTALL_DIR/.venv"
  mkdir -p "$INSTALL_DIR/lib" "$INSTALL_DIR/.venv/bin"
  python3 - "$WHEEL_DIR" "$INSTALL_DIR" <<'PYEOF'
import os, shutil, sys, zipfile
from pathlib import Path

wheel_dir = Path(sys.argv[1])
install_dir = Path(sys.argv[2])
lib_dir = install_dir / "lib"
py_tag = f"cp{sys.version_info.major}{sys.version_info.minor}"

selected = {}
for whl in sorted(wheel_dir.glob("*.whl")):
    name = whl.name
    if "setuptools-" in name.lower() or "wheel-" in name.lower():
        continue
    is_pure = ("-py3-none-any.whl" in name) or ("-py2.py3-none-any.whl" in name)
    is_match_abi = f"-{py_tag}-" in name
    if not (is_pure or is_match_abi):
        continue
    pkg = name.split("-", 1)[0].lower()
    selected[pkg] = whl

if not selected:
    sys.exit(f"HATA: {py_tag} için uyumlu paket bulunamadı ({wheel_dir})")

for pkg, whl in sorted(selected.items()):
    with zipfile.ZipFile(whl, "r") as zf:
        for member in zf.infolist():
            if ".dist-info/" in member.filename or ".data/" in member.filename:
                continue
            zf.extract(member, lib_dir)

shutil.copytree(install_dir / "src" / "pydhcpd", lib_dir / "pydhcpd", dirs_exist_ok=True)

py_bin = sys.executable
p = install_dir / ".venv" / "bin" / "pydhcpd"
p.write_text(f"#!{py_bin}\nimport sys\nsys.path.insert(0, '{lib_dir}')\nfrom pydhcpd.cli.main import main; main()\n", encoding="utf-8")
os.chmod(p, 0o755)

sys.path.insert(0, str(lib_dir))
import yaml, aiohttp, dns, ldap3, pydhcpd  # noqa: F401
PYEOF
elif [[ $USE_LOCAL_PKGS -eq 1 ]]; then
  if [[ ! -d "$INSTALL_DIR/.venv" ]]; then
    python3 -m venv "$INSTALL_DIR/.venv"
  fi
  "$INSTALL_DIR/.venv/bin/pip" install --quiet --no-index --find-links="$WHEEL_DIR" setuptools wheel
  "$INSTALL_DIR/.venv/bin/pip" install --quiet --no-index --find-links="$WHEEL_DIR" --no-build-isolation "$INSTALL_DIR"
else
  if [[ ! -d "$INSTALL_DIR/.venv" ]]; then
    python3 -m venv "$INSTALL_DIR/.venv"
  fi
  "$INSTALL_DIR/.venv/bin/pip" install --quiet --upgrade pip
  "$INSTALL_DIR/.venv/bin/pip" install --quiet --no-cache-dir "$INSTALL_DIR"
fi

ln -sf "$INSTALL_DIR/.venv/bin/pydhcpd" /usr/local/bin/pydhcpd

echo "==> [4/6] TLS sertifikası ve yapılandırma hazırlanıyor..."
if [[ ! -f "$ETC_DIR/tls/cert.pem" ]]; then
  openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$ETC_DIR/tls/key.pem" \
    -out "$ETC_DIR/tls/cert.pem" \
    -days 3650 \
    -subj "/CN=$(hostname -f 2>/dev/null || hostname)/O=Qorix" 2>/dev/null
  chmod 600 "$ETC_DIR/tls/key.pem"
fi

if [[ ! -f "$ETC_DIR/config.yaml" ]]; then
  API_TOKEN="$(openssl rand -hex 24)"
  IFACE_YAML=""
  IFS=',' read -ra IF_ARR <<< "$RAW_IFACES"
  for iface in "${IF_ARR[@]}"; do
    iface="$(echo "$iface" | xargs)"
    [[ -n "$iface" ]] && IFACE_YAML+="    - ${iface}"$'\n'
  done
  cat > "$ETC_DIR/config.yaml" <<EOF
server:
  name: $(hostname -s)
  transport: linux
  interfaces:
${IFACE_YAML}  database: ${DATA_DIR}/leases.db
  backup_dir: ${DATA_DIR}/backups
  authoritative: true
  offer_timeout: 60
  decline_time: 3600
  expiry_interval: 30
  expired_retention: 14400
  ping_check:
    enabled: true
    attempts: 1
    timeout_ms: 400
logging:
  level: INFO
  format: json
  audit_enabled: true
  audit_dir: ${LOG_DIR}
api:
  enabled: true
  listen: 0.0.0.0
  port: 443
  token: ${API_TOKEN}
  tls_cert: ${ETC_DIR}/tls/cert.pem
  tls_key: ${ETC_DIR}/tls/key.pem
dhcpv6:
  enabled: true
  listen: "::"
  port: 547
scopes: []
EOF
  chmod 600 "$ETC_DIR/config.yaml"
fi

chown -R pydhcpd:pydhcpd "$ETC_DIR" "$DATA_DIR" "$LOG_DIR"

echo "==> [5/6] Servis kuruluyor ve başlatılıyor..."
if ss -lunp 2>/dev/null | grep -q ":67 " && ! systemctl is-active --quiet pydhcpd.service; then
  echo "UYARI: UDP 67 portu başka bir servis tarafından kullanılıyor." >&2
fi
cp "$SRC_DIR/deploy/pydhcpd.service" /etc/systemd/system/pydhcpd.service
systemctl daemon-reload
systemctl enable pydhcpd.service
systemctl restart pydhcpd.service

echo "==> [6/6] Güvenlik duvarı kuralları kontrol ediliyor..."
if command -v ufw &>/dev/null && ufw status | grep -q "Status: active"; then
  ufw allow 67/udp comment "Qorix DHCPv4" >/dev/null || true
  ufw allow 547/udp comment "Qorix DHCPv6" >/dev/null || true
  ufw allow 80/tcp comment "Qorix HTTP Redirect" >/dev/null || true
  ufw allow 443/tcp comment "Qorix HTTPS" >/dev/null || true
  ufw allow 647/tcp comment "Qorix HA Failover" >/dev/null || true
fi

IP_ADDR="$(hostname -I | awk '{print $1}')"
echo ""
echo "=================================================================="
echo " Qorix DHCP kurulumu tamamlandı."
echo " Arayüz  : https://${IP_ADDR:-127.0.0.1}/"
echo " Giriş   : admin / admin123 (ilk girişte parola değişimi zorunludur)"
echo " Durum   : sudo systemctl status pydhcpd"
echo "=================================================================="
