#!/usr/bin/env bash
set -euo pipefail

mkdir -p /tmp/pydhcpd-demo/audit

if ! pgrep -f "pydhcpd -c config/demo.yaml" >/dev/null 2>&1; then
  nohup pydhcpd -c config/demo.yaml >/tmp/pydhcpd-demo/server.log 2>&1 &
fi

# Port 8067 hazir olana kadar bekle (Codespaces otomatik onizleme icin)
for _ in $(seq 1 30); do
  if python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8067/healthz', timeout=1)" >/dev/null 2>&1; then
    break
  fi
  sleep 0.5
done

# Ilk acilista ornek trafik olustur (harita ve paket izleyici dolu gorunsun)
if [[ ! -f /tmp/pydhcpd-demo/.seeded ]]; then
  pydhcpd-sim -s 127.0.0.1:6767 --count 5 --hostname DEMO-PC >/dev/null 2>&1 || true
  touch /tmp/pydhcpd-demo/.seeded
fi

if ! pgrep -f "pydhcpd.tools.lab" >/dev/null 2>&1; then
  nohup python -m pydhcpd.tools.lab >/tmp/pydhcpd-demo/lab.log 2>&1 &
fi

echo "============================================================"
echo " Qorix DHCP Codespaces Demo Hazir!"
echo " Ports sekmesinden 8067 portunu acin:"
echo "   Admin     : admin / admin123"
echo "   Operator  : operator / Operator123!"
echo "   Izleyici  : izleyici / Izleyici123!"
echo " Virtual Lab : Port 8090"
echo "============================================================"
