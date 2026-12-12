"""RFC 5424 / RFC 3164 Syslog iletici (SIEM / 5651 / Graylog / QRadar / Splunk).

UDP veya TCP üzerinden yapılandırılmış DHCP denetim kayıtlarını gönderir.
"""
from __future__ import annotations

import logging
import os
import queue
import socket
import threading
from datetime import datetime, timezone

from ..config.schema import SyslogSettings

log = logging.getLogger("pydhcpd.syslog")

FACILITIES = {
    "daemon": 3, "auth": 4, "syslog": 5, "authpriv": 10,
    "local0": 16, "local1": 17, "local2": 18, "local3": 19,
    "local4": 20, "local5": 21, "local6": 22, "local7": 23,
}

# RFC 5424 severity: 2=Critical, 3=Error, 4=Warning, 5=Notice, 6=Info
EVENT_SEVERITY = {
    0: 5, 1: 5,
    10: 6, 11: 6, 12: 6, 16: 5, 17: 6, 18: 6,
    13: 4, 14: 3, 15: 4, 36: 6, 40: 4, 41: 4,
    42: 3, 43: 2, 50: 5, 51: 4, 52: 5,
}


class SyslogForwarder:
    def __init__(self, cfg: SyslogSettings, hostname: str):
        self.cfg = cfg
        self.hostname = hostname or socket.gethostname()
        self.pid = os.getpid()
        self.stats = {"sent_ok": 0, "sent_fail": 0}
        self._lock = threading.Lock()
        self._sock: socket.socket | None = None
        self._queue: queue.Queue[bytes | None] = queue.Queue(maxsize=4096)
        self._worker: threading.Thread | None = None

    @staticmethod
    def _clean(val: str) -> str:
        return val.replace("\r", " ").replace("\n", " ").replace('"', "'")

    def _ensure_worker(self) -> None:
        if self._worker is None or not self._worker.is_alive():
            self._worker = threading.Thread(target=self._run_worker, name="pydhcpd-syslog", daemon=True)
            self._worker.start()

    def _run_worker(self) -> None:
        while True:
            payload = self._queue.get()
            if payload is None:
                break
            self._transmit(payload)

    def _transmit(self, payload: bytes) -> bool:
        with self._lock:
            try:
                sock = self._ensure_socket()
                if self.cfg.protocol == "tcp":
                    sock.sendall(payload + b"\n")
                else:
                    sock.sendto(payload, (self.cfg.server, self.cfg.port))
                self.stats["sent_ok"] += 1
                return True
            except OSError as e:
                self.stats["sent_fail"] += 1
                self._close_locked()
                log.debug("Syslog gönderim hatası (%s:%d): %s", self.cfg.server, self.cfg.port, e)
                return False

    @property
    def enabled(self) -> bool:
        return self.cfg.enabled

    def _pri(self, severity: int) -> int:
        fac = FACILITIES.get(self.cfg.facility, 16)
        return fac * 8 + max(0, min(7, severity))

    def format_message(self, event_id: int, description: str, ip: str = "", hostname: str = "",
                       mac: str = "", scope: str = "") -> bytes:
        sev = EVENT_SEVERITY.get(event_id, 6)
        pri = self._pri(sev)
        now = datetime.now(timezone.utc)
        kv = [f"event_id={event_id}", f'action="{self._clean(description)}"']
        if ip:
            kv.append(f"ip={self._clean(ip)}")
        if mac:
            kv.append(f"mac={self._clean(mac)}")
        if hostname:
            kv.append(f'host="{self._clean(hostname)}"')
        if scope:
            kv.append(f'scope="{self._clean(scope)}"')
        body = " ".join(kv)

        if self.cfg.format == "rfc3164":
            ts = now.strftime("%b %e %H:%M:%S")
            msg = f"<{pri}>{ts} {self.hostname} {self.cfg.app_name}[{self.pid}]: {body}"
        else:
            ts = now.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            msg = f"<{pri}>1 {ts} {self.hostname} {self.cfg.app_name} {self.pid} DHCP-{event_id} - {body}"
        return msg.encode("utf-8", errors="replace")

    def _ensure_socket(self) -> socket.socket:
        if self._sock is not None:
            return self._sock
        if self.cfg.protocol == "tcp":
            s = socket.create_connection((self.cfg.server, self.cfg.port), timeout=2.0)
            s.settimeout(2.0)
        else:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock = s
        return s

    def send(self, event_id: int, description: str, ip: str = "", hostname: str = "",
             mac: str = "", scope: str = "", *, sync: bool = False) -> bool:
        if not self.cfg.enabled:
            return False
        payload = self.format_message(event_id, description, ip, hostname, mac, scope)
        if sync:
            return self._transmit(payload)
        self._ensure_worker()
        try:
            self._queue.put_nowait(payload)
            return True
        except queue.Full:
            self.stats["sent_fail"] += 1
            return False

    def send_test(self) -> bool:
        was = self.cfg.enabled
        self.cfg.enabled = True
        try:
            return self.send(50, "Syslog Test Message", scope="SYSTEM", sync=True)
        finally:
            self.cfg.enabled = was

    def _close_locked(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    def close(self) -> None:
        if self._worker is not None and self._worker.is_alive():
            try:
                self._queue.put_nowait(None)
            except queue.Full:
                pass
            self._worker.join(timeout=1.0)
            self._worker = None
        with self._lock:
            self._close_locked()

    def status(self) -> dict:
        return {
            "enabled": self.cfg.enabled,
            "server": self.cfg.server,
            "port": self.cfg.port,
            "protocol": self.cfg.protocol,
            "facility": self.cfg.facility,
            "format": self.cfg.format,
            "app_name": self.cfg.app_name,
            "stats": dict(self.stats),
        }
