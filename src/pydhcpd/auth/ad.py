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

from ldap3 import BASE, NONE, SUBTREE, Connection, Server, Tls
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
                      tls=tls, get_info=NONE, connect_timeout=5)

    def _bind_identity(self, username: str) -> tuple[str, str]:
        """Kullanıcı adından (bind_user, sAMAccountName) çiftini üretir."""
        u = username.strip()
        if "\\" in u:
            sam = u.split("\\", 1)[1]
            return u, sam
        if "@" in u:
            sam = u.split("@", 1)[0]
            return u, sam
        if "=" in u:
            return u, u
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
            conn = Connection(srv, user=bind_user, password=password, auto_bind=False,
                              auto_referrals=False, receive_timeout=5)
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
        except (LDAPException, OSError, ssl.SSLError, TimeoutError) as e:
            self.stats["logins_fail"] += 1
            log.warning("AD bağlantı/doğrulama hatası (%s): %s", self.cfg.server, e)
            return False, self._friendly_ldap_error(e), sam

    @staticmethod
    def _friendly_ldap_error(exc: Exception) -> str:
        msg = str(exc)
        low = msg.lower()
        if "certificate verify failed" in low or ("cert" in low and "verify" in low):
            return f"TLS sertifika doğrulaması başarısız (kurum CA'sını ekleyin veya 'TLS Doğrula'yı kapatın): {msg}"
        if any(k in low for k in ("timed out", "timeout", "unreachable", "refused",
                                  "socket connection error", "bağlantı kurulamadı", "reddett")):
            return f"DC sunucusuna ulaşılamadı (IP, DNS veya 389/636 port erişimini kontrol edin): {msg}"
        if "wrong version number" in low or "ssl" in low and "handshake" in low:
            return f"TLS/SSL el sıkışması başarısız (LDAPS için port 636, düz LDAP/StartTLS için port 389 kullanın): {msg}"
        return f"AD bağlantı hatası: {msg}"

    @staticmethod
    def _friendly_bind_result(res: dict, has_bind_user: bool) -> str:
        desc = str(res.get("description", "unknown"))
        detail = str(res.get("message", ""))
        low = f"{desc} {detail}".lower()
        if not has_bind_user and ("inappropriateauth" in low or "strongerauth" in low or "operations" in low or "bind" in low):
            return f"Anonim LDAP bağlantısı reddedildi — Windows AD için Servis Hesabı ve Parola girin ({desc})"
        if "strongerauthrequired" in low or "confidentialityrequired" in low or "signing" in low:
            return f"DC şifreli/imzalı bağlantı istiyor — StartTLS (389) veya LDAPS (636) etkinleştirin ({desc})"
        if "invalidcredentials" in low or "data 52e" in low or "data 525" in low:
            return f"Servis hesabı veya parolası hatalı ({desc}: {detail or 'invalidCredentials'})"
        return f"Bind reddedildi ({desc}): {detail or desc}"

    def test_connection_sync(self) -> tuple[bool, str]:
        if not self.cfg.server:
            return False, "DC Sunucu adresi (server) boş"
        if self.cfg.use_ssl and self.cfg.start_tls:
            return False, "LDAPS (636) ve StartTLS (389) aynı anda seçilemez"
        try:
            srv = self._build_server()
            has_creds = bool(self.cfg.bind_user and self.cfg.bind_password)
            if has_creds:
                bind_user, _ = self._bind_identity(self.cfg.bind_user)
                conn = Connection(srv, user=bind_user, password=self.cfg.bind_password,
                                  auto_bind=False, auto_referrals=False, receive_timeout=5)
            else:
                conn = Connection(srv, auto_bind=False, auto_referrals=False, receive_timeout=5)
            conn.open()
            if self.cfg.start_tls and not self.cfg.use_ssl:
                if not conn.start_tls():
                    err = self._friendly_bind_result(conn.result, has_creds)
                    conn.unbind()
                    return False, f"STARTTLS başlatılamadı (sunucu TLS sertifikası veya port 389 ayarlarını kontrol edin): {err}"
            ok = conn.bind()
            if not ok:
                err = self._friendly_bind_result(conn.result, has_creds)
                conn.unbind()
                return False, err

            notes: list[str] = []
            base_dn = self._default_base_dn()
            if has_creds and base_dn:
                if not conn.search(base_dn, "(objectClass=*)", search_scope=BASE, attributes=["distinguishedName"]):
                    desc = conn.result.get("description", "")
                    conn.unbind()
                    return False, f"Kimlik doğrulandı ancak Base DN bulunamadı ('{base_dn}'): {desc}"
                if self.cfg.admin_group:
                    if not conn.search(self.cfg.admin_group, "(objectClass=*)", search_scope=BASE, attributes=["cn"]):
                        desc = conn.result.get("description", "")
                        conn.unbind()
                        return False, f"Base DN doğrulandı ancak Admin Grubu DN bulunamadı ('{self.cfg.admin_group}'): {desc}"
                    notes.append("Admin Grubu doğrulandı")
                notes.append(f"Base DN: {base_dn}")
            conn.unbind()
            extra = f" · {', '.join(notes)}" if notes else ""
            return True, f"Bağlantı başarılı ({self.cfg.server}:{self.cfg.port}{extra})"
        except (LDAPException, OSError, ssl.SSLError, TimeoutError) as e:
            return False, self._friendly_ldap_error(e)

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
