"""Komut satırı giriş noktası:  pydhcpd -c config.yaml"""
from __future__ import annotations

import argparse
import asyncio
import logging
import signal
import sys

from .. import __version__
from ..config import ConfigError, load_config
from ..observability.logging import configure_logging

DEFAULT_CONFIG = "/etc/pydhcpd/config.yaml"


def _print_summary(cfg) -> None:
    if cfg.server.transport == "udp":
        tr_info = f"udp ({cfg.server.udp.listen}:{cfg.server.udp.port}, sim={cfg.server.udp.interface_address})"
    else:
        tr_info = f"linux ({', '.join(cfg.server.interfaces)})"
    print(f"Sunucu      : {cfg.server.name}  transport={tr_info}")
    print(f"Veritabanı  : {cfg.server.database}")
    print(f"Failover    : {'kapalı' if not cfg.failover.enabled else f'{cfg.failover.mode} / {cfg.failover.role} -> {cfg.failover.peer}:{cfg.failover.port}'}")
    print(f"API         : {'kapalı' if not cfg.api.enabled else f'http://{cfg.api.listen}:{cfg.api.port}'}")
    for s in cfg.scopes:
        print(f"Scope       : {s.name:<16} {str(s.subnet):<18} aralık={len(s.ranges)} "
              f"hariç={len(s.exclusions)} rezervasyon={len(s.reservations)} policy={len(s.policies)} "
              f"{'aktif' if s.active else 'PASİF'}")
    for ss in cfg.superscopes:
        print(f"Superscope  : {ss.name} -> {', '.join(ss.scopes)}")


async def _run(cfg) -> None:
    from ..dhcp.engine import DHCPServer

    server = DHCPServer(cfg)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:
            pass
    if hasattr(signal, "SIGHUP"):
        def _on_sighup() -> None:
            try:
                res = server.reload_config()
                logging.info("SIGHUP: konfigürasyon kesintisiz yeniden yüklendi (%s)", res)
            except Exception as exc:  # noqa: BLE001
                logging.error("SIGHUP: konfigürasyon yenilenemedi, mevcut ayarlar korundu: %s", exc)
        try:
            loop.add_signal_handler(signal.SIGHUP, _on_sighup)
        except NotImplementedError:
            pass
    await server.start()
    try:
        await stop.wait()
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    finally:
        await server.stop()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="pydhcpd", description="PyDHCPd - Kurumsal Python DHCPv4 sunucusu")
    ap.add_argument("-c", "--config", default=DEFAULT_CONFIG, help=f"konfigürasyon dosyası ({DEFAULT_CONFIG})")
    ap.add_argument("--check", action="store_true", help="konfigürasyonu doğrula ve çık")
    ap.add_argument("-v", "--verbose", action="store_true", help="DEBUG log seviyesi")
    ap.add_argument("--version", action="version", version=f"pydhcpd {__version__}")
    args = ap.parse_args(argv)

    try:
        cfg = load_config(args.config)
    except ConfigError as e:
        print(f"Konfigürasyon hatası: {e}", file=sys.stderr)
        return 2

    if args.check:
        _print_summary(cfg)
        print("Konfigürasyon geçerli.")
        return 0

    configure_logging("DEBUG" if args.verbose else cfg.logging.level, cfg.logging.format)
    try:
        asyncio.run(_run(cfg))
    except KeyboardInterrupt:
        return 0
    except PermissionError as e:
        logging.error("Yetki hatası (port 67 / SO_BINDTODEVICE için root veya CAP_NET_RAW gerekir): %s", e)
        return 1
    except OSError as e:
        logging.error("Başlatılamadı: %s", e)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
