"""Active Directory (LDAP / LDAPS) kimlik doğrulama, grup yetkilendirme ve oturum yönetimi."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import ssl
import time
from dataclasses import dataclass

from ldap3 import ALL, SUBTREE, Connection, Server, Tls
from ldap3.core.exceptions import LDAPException
from ldap3.utils.conv import escape_filter_chars

from ..config.schema import ActiveDirectorySettings

log = logging.getLogger("pydhcpd.auth.ad")


@dataclass
class OperatorSession:
    username: str
    display_name: str
    auth_type: str        # "ad" | "token"
    expires: float


class AdAuthenticator:
    def __init__(self, cfg: ActiveDirectorySettings, signing_key: str):
        self.cfg = cfg
        self._key = (signing_key or "pydhcpd-session-key").encode("utf-8")
        self.stats = {"logins_ok": 0, "logins_fail": 0}

    @property
    def enabled(self) -> bool:
        return self.cfg.enabled

    # ---------------------------------------------------------------- HMAC oturum belirteci
    def issue_token(self, username: str, display_name: str, auth_type: str = "ad") -> tuple[str, float]:
        exp = time.time() + self.cfg.session_ttl
        payload = json.dumps({"u": username, "n": display_name, "t": auth_type, "exp": int(exp)},
                             separators=(",", ":")).encode("utf-8")
        b64 = base64.urlsafe_b64encode(payload).decode("ascii")
        sig = hmac.new(self._key, b64.encode("ascii"), hashlib.sha256).hexdigest()
        return f"ad.{b64}.{sig}", exp

    def verify_token(self, token: str) -> OperatorSession | None:
        if not token.startswith("ad."):
            return None
        parts = token.split(".", 2)
        if len(parts) != 3:
            return None
        _, b64, sig = parts
        expected = hmac.new(self._key, b64.encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, sig):
            return None
        try:
            data = json.loads(base64.urlsafe_b64decode(b64.encode("ascii")))
            if float(data["exp"]) < time.time():
                return None
            return OperatorSession(
                username=str(data["u"]),
                display_name=str(data.get("n") or data["u"]),
                auth_type=str(data.get("t", "ad")),
                expires=float(data["exp"]),
            )
        except (ValueError, KeyError, TypeError):
            return None

    # ---------------------------------------------------------------- LDAP / LDAPS
    def _build_server(self) -> Server:
        tls = Tls(validate=ssl.CERT_REQUIRED if self.cfg.verify_tls else ssl.CERT_NONE)
        return Server(self.cfg.server, port=self.cfg.port, use_ssl=self.cfg.use_ssl,
                      tls=tls, get_info=ALL, connect_timeout=5)

    def _bind_identity(self, username: str) -> tuple[str, str]:
        """Kullanıcı adından (bind_user, sAMAccountName) çiftini üretir."""
        u = username.strip()
        if "\\" in u:
            sam = u.split("\\", 1)[1]
            return u, sam
        if "@" in u:
            sam = u.split("@", 1)[0]
            return u, sam
        bind = f"{u}@{self.cfg.domain}" if self.cfg.domain else u
        return bind, u

    def _default_base_dn(self) -> str:
        if self.cfg.base_dn:
            return self.cfg.base_dn
        if self.cfg.domain:
            return ",".join(f"DC={p}" for p in self.cfg.domain.split(".") if p)
        return ""

    def authenticate_sync(self, username: str, password: str) -> tuple[bool, str, str]:
        """Döner: (başarılı_mı, display_name_veya_hata, sam_account)."""
        if not self.cfg.enabled:
            return False, "Active Directory kimlik doğrulaması etkin değil", ""
        if not username or not password:
            return False, "Kullanıcı adı ve parola gerekli", ""
        bind_user, sam = self._bind_identity(username)
        try:
            srv = self._build_server()
            conn = Connection(srv, user=bind_user, password=password, auto_bind=False, receive_timeout=5)
            conn.open()
            if self.cfg.start_tls and not self.cfg.use_ssl:
                if not conn.start_tls():
                    conn.unbind()
                    self.stats["logins_fail"] += 1
                    return False, "STARTTLS başlatılamadı (şifresiz oturum açma reddedildi)", sam
            if not conn.bind():
                self.stats["logins_fail"] += 1
                return False, "Kullanıcı adı veya parola hatalı", sam

            display = sam
            base_dn = self._default_base_dn()
            if base_dn:
                safe_sam = escape_filter_chars(sam)
                if self.cfg.admin_group:
                    # Windows AD iç içe grup üyeliği dahil (LDAP_MATCHING_RULE_IN_CHAIN)
                    safe_grp = escape_filter_chars(self.cfg.admin_group)
                    flt = f"(&(objectClass=user)(sAMAccountName={safe_sam})(memberOf:1.2.840.113556.1.4.1941:={safe_grp}))"
                    conn.search(base_dn, flt, search_scope=SUBTREE, attributes=["displayName", "cn"])
                    if not conn.entries:
                        conn.unbind()
                        self.stats["logins_fail"] += 1
                        return False, "Yetkisiz: kullanıcı belirtilen AD yönetici grubunda değil", sam
                    display = str(conn.entries[0].displayName or conn.entries[0].cn or sam)
                else:
                    flt = f"(&(objectClass=user)(sAMAccountName={safe_sam}))"
                    conn.search(base_dn, flt, search_scope=SUBTREE, attributes=["displayName", "cn"])
                    if conn.entries:
                        display = str(conn.entries[0].displayName or conn.entries[0].cn or sam)
            conn.unbind()
            self.stats["logins_ok"] += 1
            return True, display, sam
        except LDAPException as e:
            self.stats["logins_fail"] += 1
            log.warning("AD bağlantı/doğrulama hatası (%s): %s", self.cfg.server, e)
            return False, f"AD sunucu hatası: {e}", sam

    def test_connection_sync(self) -> tuple[bool, str]:
        if not self.cfg.server:
            return False, "AD sunucu adresi (server) boş"
        try:
            srv = self._build_server()
            if self.cfg.bind_user and self.cfg.bind_password:
                conn = Connection(srv, user=self.cfg.bind_user, password=self.cfg.bind_password,
                                  auto_bind=False, receive_timeout=5)
            else:
                conn = Connection(srv, auto_bind=False, receive_timeout=5)
            conn.open()
            if self.cfg.start_tls and not self.cfg.use_ssl:
                if not conn.start_tls():
                    conn.unbind()
                    return False, "STARTTLS başlatılamadı (sunucu TLS desteklemiyor olabilir)"
            ok = conn.bind()
            desc = conn.result.get("description", "ok")
            conn.unbind()
            return (True, f"Bağlantı başarılı ({self.cfg.server}:{self.cfg.port})") if ok else (False, f"Bind reddedildi: {desc}")
        except LDAPException as e:
            return False, f"Bağlantı başarısız: {e}"

    def status(self) -> dict:
        return {
            "enabled": self.cfg.enabled,
            "server": self.cfg.server,
            "port": self.cfg.port,
            "use_ssl": self.cfg.use_ssl,
            "start_tls": self.cfg.start_tls,
            "domain": self.cfg.domain,
            "base_dn": self.cfg.base_dn,
            "admin_group": self.cfg.admin_group,
            "bind_user": self.cfg.bind_user,
            "has_bind_password": bool(self.cfg.bind_password),
            "session_ttl": self.cfg.session_ttl,
            "verify_tls": self.cfg.verify_tls,
            "stats": dict(self.stats),
        }
