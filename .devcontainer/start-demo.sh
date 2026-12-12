#!/usr/bin/env bash
set -euo pipefail

mkdir -p /tmp/pydhcpd-demo/audit

if ! pgrep -f "pydhcpd -c config/demo.yaml" >/dev/null 2>&1; then
  nohup pydhcpd -c config/demo.yaml >/tmp/pydhcpd-demo/server.log 2>&1 &
fi

if ! pgrep -f "pydhcpd.tools.lab" >/dev/null 2>&1; then
  nohup python -m pydhcpd.tools.lab >/tmp/pydhcpd-demo/lab.log 2>&1 &
fi

echo "============================================================"
echo " pydhcpd-server Codespaces Demo Hazir!"
echo " Web UI      : Port 8067  (admin / admin123)"
echo "               Operator   : operator / Operator123!"
echo "               Viewer     : izleyici / Izleyici123!"
echo " Virtual Lab : Port 8090"
echo "============================================================"
