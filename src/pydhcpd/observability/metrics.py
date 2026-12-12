"""Prometheus metrik dışa aktarımı (ek bağımlılık gerektirmez, OpenMetrics metin formatı)."""
from __future__ import annotations

import time
from typing import TYPE_CHECKING

from ..ha.failover import FOState
from ..storage import LeaseState

if TYPE_CHECKING:
    from ..dhcp.engine import DHCPServer

_FO_STATE_CODE = {
    FOState.DISABLED: 0,
    FOState.STARTUP: 1,
    FOState.NORMAL: 2,
    FOState.COMM_INTERRUPTED: 3,
    FOState.PARTNER_DOWN: 4,
}


def _esc(v: str) -> str:
    return v.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def render_prometheus(server: "DHCPServer") -> str:
    lines: list[str] = []
    srv = _esc(server.cfg.server.name)

    lines += [
        "# HELP pydhcpd_uptime_seconds Sunucunun çalışma süresi (saniye).",
        "# TYPE pydhcpd_uptime_seconds gauge",
        f'pydhcpd_uptime_seconds{{server="{srv}"}} {int(time.time() - server.started_at)}',
        "# HELP pydhcpd_ready Sunucu hizmet vermeye hazır mı (1=evet, 0=hayır).",
        "# TYPE pydhcpd_ready gauge",
        f'pydhcpd_ready{{server="{srv}"}} {1 if server.is_ready() else 0}',
        "# HELP pydhcpd_packets_total İşlenen DHCP paket sayaçları.",
        "# TYPE pydhcpd_packets_total counter",
    ]
    for k, v in sorted(server.stats.items()):
        lines.append(f'pydhcpd_packets_total{{server="{srv}",event="{_esc(k)}"}} {v}')

    lines += [
        "# HELP pydhcpd_scope_pool_size Scope dağıtılabilir havuz boyutu.",
        "# TYPE pydhcpd_scope_pool_size gauge",
        "# HELP pydhcpd_scope_leases_active Scope aktif/teklif kira sayısı.",
        "# TYPE pydhcpd_scope_leases_active gauge",
        "# HELP pydhcpd_scope_leases_declined Scope BAD_ADDRESS/declined sayısı.",
        "# TYPE pydhcpd_scope_leases_declined gauge",
        "# HELP pydhcpd_scope_utilization_ratio Scope doluluk oranı (0.0-1.0).",
        "# TYPE pydhcpd_scope_utilization_ratio gauge",
    ]
    for sc in server.scopes.scopes.values():
        st = server.store.stats(sc.name)
        active = st.get(LeaseState.ACTIVE, 0) + st.get(LeaseState.OFFERED, 0)
        declined = st.get(LeaseState.DECLINED, 0)
        ratio = (active / sc.size) if sc.size else 0.0
        lbl = f'server="{srv}",scope="{_esc(sc.name)}",subnet="{sc.network}"'
        lines.append(f"pydhcpd_scope_pool_size{{{lbl}}} {sc.size}")
        lines.append(f"pydhcpd_scope_leases_active{{{lbl}}} {active}")
        lines.append(f"pydhcpd_scope_leases_declined{{{lbl}}} {declined}")
        lines.append(f"pydhcpd_scope_utilization_ratio{{{lbl}}} {ratio:.4f}")

    fo = server.failover
    lines += [
        "# HELP pydhcpd_failover_state Failover durumu (0=disabled,1=startup,2=normal,3=interrupted,4=partner_down).",
        "# TYPE pydhcpd_failover_state gauge",
        f'pydhcpd_failover_state{{server="{srv}",role="{fo.cfg.role}",mode="{fo.cfg.mode}"}} {_FO_STATE_CODE[fo.state]}',
        "# HELP pydhcpd_failover_connected Partner TCP bağlantısı aktif mi (1=evet, 0=hayır).",
        "# TYPE pydhcpd_failover_connected gauge",
        f'pydhcpd_failover_connected{{server="{srv}"}} {1 if fo._writer is not None else 0}',
        "# HELP pydhcpd_rogue_servers_detected Tespit edilen yetkisiz (Rogue) DHCP sunucu sayısı.",
        "# TYPE pydhcpd_rogue_servers_detected gauge",
        f'pydhcpd_rogue_servers_detected{{server="{srv}"}} {len(server.rogue_servers)}',
        "# HELP pydhcpd_rate_limit_blocked_total DoS/Flood koruması tarafından engellenen paket sayısı.",
        "# TYPE pydhcpd_rate_limit_blocked_total counter",
        f'pydhcpd_rate_limit_blocked_total{{server="{srv}"}} {server.rate_limiter.blocked_total}',
        "# HELP pydhcpd_alerts_active Aktif sağlık ve güvenlik uyarısı sayısı.",
        "# TYPE pydhcpd_alerts_active gauge",
        f'pydhcpd_alerts_active{{server="{srv}"}} {len(server.compute_alerts())}',
    ]
    if hasattr(server.store, "history_count"):
        lines += [
            "# HELP pydhcpd_lease_history_total 5651 kira tarihçesi toplam kayıt sayısı.",
            "# TYPE pydhcpd_lease_history_total counter",
            f'pydhcpd_lease_history_total{{server="{srv}"}} {server.store.history_count()}',
        ]
    return "\n".join(lines) + "\n"
