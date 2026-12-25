"""Yerel kullanıcı yönetimi, Parola Politikası, TOTP 2FA ve Oturum Güvenliği (BİGR uyumlu).

Parolalar PBKDF2-HMAC-SHA256 (200.000 iterasyon + 16 bayt rastgele salt) ile saklanır.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import sqlite3
import struct
import threading
import time
from dataclasses import dataclass

ROLES = ("admin", "operator", "viewer")

ROLE_LABELS_TR = {
    "admin": "Yönetici",
    "operator": "Operatör",
    "viewer": "İzleyici",
}

_SCHEMA_USERS = """
CREATE TABLE IF NOT EXISTS users (
    username       TEXT PRIMARY KEY,
    display_name   TEXT NOT NULL,
    role           TEXT NOT NULL,
    password_hash  TEXT NOT NULL,
    active         INTEGER NOT NULL DEFAULT 1,
    created        REAL NOT NULL,
    must_change_pw INTEGER NOT NULL DEFAULT 0,
    pw_updated     REAL NOT NULL DEFAULT 0,
    pw_history     TEXT NOT NULL DEFAULT '[]',
    totp_secret    TEXT NOT NULL DEFAULT '',
    totp_enabled   INTEGER NOT NULL DEFAULT 0,
    revoked_before REAL NOT NULL DEFAULT 0
);
"""

_MIGRATION_COLS = (
    ("must_change_pw", "INTEGER NOT NULL DEFAULT 0"),
    ("pw_updated", "REAL NOT NULL DEFAULT 0"),
    ("pw_history", "TEXT NOT NULL DEFAULT '[]'"),
    ("totp_secret", "TEXT NOT NULL DEFAULT ''"),
    ("totp_enabled", "INTEGER NOT NULL DEFAULT 0"),
    ("revoked_before", "REAL NOT NULL DEFAULT 0"),
)


def validate_password_strength(password: str) -> None:
    """BİGR parola karmaşıklığı: en az 8 krk + büyük harf + küçük harf + rakam + özel karakter."""
    if not isinstance(password, str) or len(password) < 8:
        raise ValueError("Parola en az 8 karakter olmalı ve büyük harf, küçük harf, rakam ile özel karakter içermelidir")
    has_up = any(c.isupper() for c in password)
    has_lo = any(c.islower() for c in password)
    has_dg = any(c.isdigit() for c in password)
    has_sp = any(not c.isalnum() for c in password)
    if not (has_up and has_lo and has_dg and has_sp):
        raise ValueError("Parola en az 8 karakter olmalı ve büyük harf, küçük harf, rakam ile özel karakter içermelidir")


def _hash_raw(password: str) -> str:
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000)
    return f"pbkdf2_sha256$200000${salt.hex()}${dk.hex()}"


def hash_password(password: str, enforce_policy: bool = True) -> str:
    if enforce_policy:
        validate_password_strength(password)
    elif len(password) < 6:
        raise ValueError("Parola en az 6 karakter olmalı")
    return _hash_raw(password)


def verify_password(password: str, stored: str) -> bool:
    try:
        alg, iters, salt_hex, dk_hex = stored.split("$", 3)
        if alg != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(iters))
        return hmac.compare_digest(dk.hex(), dk_hex)
    except (ValueError, TypeError):
        return False


# ---------------------------------------------------------------- RFC 6238 TOTP (2FA)
def generate_totp_secret() -> str:
    return base64.b32encode(os.urandom(20)).decode("ascii").rstrip("=")


def totp_code(secret_b32: str, for_time: float | None = None, step: int = 30) -> str:
    clean = secret_b32.strip().replace(" ", "").upper()
    pad = "=" * ((8 - len(clean) % 8) % 8)
    key = base64.b32decode(clean + pad, casefold=True)
    counter = int((for_time if for_time is not None else time.time()) // step)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code_int:06d}"


def verify_totp(secret_b32: str, code: str, window: int = 1, step: int = 30) -> bool:
    c = (code or "").strip().replace(" ", "")
    if len(c) != 6 or not c.isdigit():
        return False
    now = time.time()
    try:
        for delta in range(-window, window + 1):
            expected = totp_code(secret_b32, for_time=now + delta * step, step=step)
            if hmac.compare_digest(expected, c):
                return True
    except Exception:  # noqa: BLE001
        return False
    return False


def totp_provisioning_uri(secret_b32: str, username: str, issuer: str = "QorixDHCP") -> str:
    from urllib.parse import quote
    label = quote(f"{issuer}:{username}")
    return f"otpauth://totp/{label}?secret={secret_b32}&issuer={quote(issuer)}&digits=6&period=30"


@dataclass
class User:
    username: str
    display_name: str
    role: str
    active: bool
    created: float
    must_change_pw: bool = False
    pw_updated: float = 0.0
    totp_enabled: bool = False

    def to_dict(self) -> dict:
        return {
            "username": self.username,
            "display_name": self.display_name,
            "role": self.role,
            "role_label": ROLE_LABELS_TR.get(self.role, self.role),
            "active": self.active,
            "created": self.created,
            "must_change_pw": self.must_change_pw,
            "pw_updated": self.pw_updated,
            "totp_enabled": self.totp_enabled,
        }


class UserStore:
    def __init__(self, db: sqlite3.Connection, lock: threading.RLock, signing_key: str,
                 session_ttl: int = 8 * 3600, idle_timeout_sec: int = 900):
        self._db = db
        self._lock = lock
        self._key = (signing_key or "pydhcpd-session-key").encode("utf-8")
        self.session_ttl = session_ttl
        self.idle_timeout_sec = max(0, int(idle_timeout_sec))
        self._default_admin_pw_cache: bool | None = None
        self._last_activity: dict[str, float] = {}
        self._revoked_jtis: dict[str, float] = {}
        with self._lock:
            self._db.executescript(_SCHEMA_USERS)
            cols = {r[1] for r in self._db.execute("PRAGMA table_info(users)").fetchall()}
            for cname, cdef in _MIGRATION_COLS:
                if cname not in cols:
                    self._db.execute(f"ALTER TABLE users ADD COLUMN {cname} {cdef}")
            count = self._db.execute("SELECT COUNT(*) FROM users").fetchone()[0]
            if count == 0:
                self._seed_defaults()

    def has_default_admin_password(self) -> bool:
        """Varsayılan 'admin / admin123' parolasının hâlâ aktif olup olmadığını önbellekli kontrol eder."""
        if self._default_admin_pw_cache is not None:
            return self._default_admin_pw_cache
        with self._lock:
            row = self._db.execute("SELECT password_hash, active FROM users WHERE username='admin'").fetchone()
        res = bool(row and row["active"] and verify_password("admin123", row["password_hash"]))
        self._default_admin_pw_cache = res
        return res

    def _seed_defaults(self) -> None:
        now = time.time()
        defaults = [
            ("admin", "Sistem Yöneticisi", "admin", _hash_raw("admin123"), 1),
            ("operator", "Yardım Masası Operatörü", "operator", _hash_raw("Operator123!"), 0),
            ("izleyici", "Ağ İzleme Kullanıcısı", "viewer", _hash_raw("Izleyici123!"), 0),
        ]
        for u, dn, role, ph, mc in defaults:
            self._db.execute(
                "INSERT INTO users (username, display_name, role, password_hash, active, created, must_change_pw, pw_updated, pw_history) "
                "VALUES (?,?,?,?,1,?,?,?,?)",
                (u, dn, role, ph, now, mc, now, json.dumps([ph])),
            )

    @staticmethod
    def _row_to_user(row: sqlite3.Row) -> User:
        return User(
            username=row["username"],
            display_name=row["display_name"],
            role=row["role"],
            active=bool(row["active"]),
            created=row["created"],
            must_change_pw=bool(row["must_change_pw"]),
            pw_updated=float(row["pw_updated"] or 0.0),
            totp_enabled=bool(row["totp_enabled"]),
        )

    def get_user(self, username: str) -> User | None:
        u = username.strip().lower()
        with self._lock:
            row = self._db.execute("SELECT * FROM users WHERE username=?", (u,)).fetchone()
        return self._row_to_user(row) if row is not None else None

    def authenticate(self, username: str, password: str) -> User | None:
        u = username.strip().lower()
        with self._lock:
            row = self._db.execute("SELECT * FROM users WHERE username=?", (u,)).fetchone()
        if row is None or not row["active"]:
            return None
        if not verify_password(password, row["password_hash"]):
            return None
        return self._row_to_user(row)

    def _pw_version(self, username: str) -> tuple[str, float, bool]:
        with self._lock:
            row = self._db.execute(
                "SELECT password_hash, active, role, must_change_pw, revoked_before FROM users WHERE username=?",
                (username.strip().lower(),),
            ).fetchone()
        if row is None or not row["active"]:
            return "", 0.0, False
        pv = hashlib.sha256(f"{row['password_hash']}|{row['role']}".encode("utf-8")).hexdigest()[:12]
        return pv, float(row["revoked_before"] or 0.0), bool(row["must_change_pw"])

    # ---------------------------------------------------------------- Oturumlar & MFA
    def _prune_session_cache(self, now: float) -> None:
        if len(self._revoked_jtis) > 1000:
            for k, exp in list(self._revoked_jtis.items()):
                if exp < now:
                    self._revoked_jtis.pop(k, None)
        if len(self._last_activity) > 4000:
            cutoff = now - max(self.idle_timeout_sec, 3600)
            for k, ts in list(self._last_activity.items()):
                if ts < cutoff:
                    self._last_activity.pop(k, None)

    def issue_session(self, username: str, display_name: str, role: str, auth_type: str = "local") -> tuple[str, float]:
        now = time.time()
        exp = now + self.session_ttl
        jti = os.urandom(8).hex()
        pv = self._pw_version(username)[0] if auth_type == "local" else ""
        payload = json.dumps({
            "u": username, "n": display_name, "r": role, "t": auth_type,
            "pv": pv, "jti": jti, "iat": round(now, 3), "exp": int(exp),
        }, separators=(",", ":")).encode("utf-8")
        b64 = base64.urlsafe_b64encode(payload).decode("ascii")
        sig = hmac.new(self._key, b64.encode("ascii"), hashlib.sha256).hexdigest()
        with self._lock:
            self._prune_session_cache(now)
            self._last_activity[jti] = now
        return f"sess.{b64}.{sig}", exp

    def verify_session(self, token: str, *, is_bg_poll: bool = False) -> dict | None:
        if not token.startswith("sess."):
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
            now = time.time()
            if float(data["exp"]) < now:
                return None
            jti = str(data.get("jti", ""))
            iat = float(data.get("iat", 0))
            uname = str(data["u"])
            auth_type = str(data.get("t", "local"))
            role = str(data.get("r", "viewer"))
            must_change_pw = False
            totp_enabled = False
            with self._lock:
                if jti and jti in self._revoked_jtis:
                    return None
                if self.idle_timeout_sec > 0 and jti:
                    last = self._last_activity.get(jti, iat or now)
                    if now - last > self.idle_timeout_sec:
                        self._revoked_jtis[jti] = float(data["exp"])
                        self._last_activity.pop(jti, None)
                        return None
                    if not is_bg_poll:
                        self._last_activity[jti] = now
            if auth_type == "local":
                cur_pv, rev_before, mc_db = self._pw_version(uname)
                if not cur_pv or not hmac.compare_digest(cur_pv, str(data.get("pv", ""))):
                    return None
                if rev_before and iat and iat < rev_before:
                    return None
                uobj = self.get_user(uname)
                must_change_pw = mc_db or (uname.lower() == "admin" and self.has_default_admin_password())
                totp_enabled = bool(uobj and uobj.totp_enabled)
            return {
                "username": uname,
                "display_name": str(data.get("n") or uname),
                "role": role,
                "role_label": ROLE_LABELS_TR.get(role, role),
                "auth_type": auth_type,
                "expires": int(data["exp"]),
                "must_change_password": must_change_pw,
                "totp_enabled": totp_enabled,
                "idle_timeout_sec": self.idle_timeout_sec,
            }
        except (ValueError, KeyError, TypeError):
            return None

    def revoke_session(self, token: str) -> None:
        if not token.startswith("sess."):
            return
        parts = token.split(".", 2)
        if len(parts) != 3:
            return
        try:
            data = json.loads(base64.urlsafe_b64decode(parts[1].encode("ascii")))
            jti = str(data.get("jti", ""))
            exp = float(data.get("exp", time.time() + 3600))
            if jti:
                with self._lock:
                    self._revoked_jtis[jti] = exp
                    self._last_activity.pop(jti, None)
        except Exception:  # noqa: BLE001
            pass

    def revoke_user_sessions(self, username: str) -> bool:
        u = username.strip().lower()
        with self._lock:
            n = self._db.execute("UPDATE users SET revoked_before=? WHERE username=?", (time.time(), u)).rowcount
            return n > 0

    def issue_mfa_challenge(self, username: str) -> str:
        exp = int(time.time() + 180)
        payload = json.dumps({"u": username.strip().lower(), "exp": exp, "n": os.urandom(6).hex()},
                             separators=(",", ":")).encode("utf-8")
        b64 = base64.urlsafe_b64encode(payload).decode("ascii")
        sig = hmac.new(self._key, b"mfa:" + b64.encode("ascii"), hashlib.sha256).hexdigest()
        return f"mfa.{b64}.{sig}"

    def verify_mfa_challenge(self, token: str) -> str | None:
        if not token.startswith("mfa."):
            return None
        parts = token.split(".", 2)
        if len(parts) != 3:
            return None
        _, b64, sig = parts
        expected = hmac.new(self._key, b"mfa:" + b64.encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, sig):
            return None
        try:
            data = json.loads(base64.urlsafe_b64decode(b64.encode("ascii")))
            if float(data["exp"]) < time.time():
                return None
            return str(data["u"])
        except (ValueError, KeyError, TypeError):
            return None

    # ---------------------------------------------------------------- TOTP 2FA İşlemleri
    def setup_totp(self, username: str) -> dict:
        u = username.strip().lower()
        secret = generate_totp_secret()
        with self._lock:
            row = self._db.execute("SELECT username FROM users WHERE username=?", (u,)).fetchone()
            if row is None:
                raise KeyError(f"Kullanıcı bulunamadı: {u}")
            self._db.execute("UPDATE users SET totp_secret=?, totp_enabled=0 WHERE username=?", (secret, u))
        return {"secret": secret, "otpauth_uri": totp_provisioning_uri(secret, u)}

    def enable_totp(self, username: str, code: str) -> bool:
        u = username.strip().lower()
        with self._lock:
            row = self._db.execute("SELECT totp_secret FROM users WHERE username=?", (u,)).fetchone()
            if row is None or not row["totp_secret"]:
                raise ValueError("Önce 2FA kurulumu başlatılmalıdır")
            if not verify_totp(row["totp_secret"], code):
                raise ValueError("Doğrulama kodu geçersiz")
            self._db.execute("UPDATE users SET totp_enabled=1 WHERE username=?", (u,))
        return True

    def disable_totp(self, username: str, password: str) -> bool:
        u = username.strip().lower()
        with self._lock:
            row = self._db.execute("SELECT password_hash FROM users WHERE username=?", (u,)).fetchone()
            if row is None:
                raise KeyError(f"Kullanıcı bulunamadı: {u}")
            if not verify_password(password, row["password_hash"]):
                raise ValueError("Mevcut parola hatalı")
            self._db.execute("UPDATE users SET totp_enabled=0, totp_secret='' WHERE username=?", (u,))
        return True

    def reset_totp(self, username: str) -> bool:
        u = username.strip().lower()
        with self._lock:
            n = self._db.execute("UPDATE users SET totp_enabled=0, totp_secret='' WHERE username=?", (u,)).rowcount
            if n == 0:
                raise KeyError(f"Kullanıcı bulunamadı: {u}")
        return True

    def verify_user_totp(self, username: str, code: str) -> bool:
        u = username.strip().lower()
        with self._lock:
            row = self._db.execute("SELECT totp_secret, totp_enabled FROM users WHERE username=?", (u,)).fetchone()
        if row is None or not row["totp_enabled"] or not row["totp_secret"]:
            return True
        return verify_totp(row["totp_secret"], code)

    # ---------------------------------------------------------------- Parola Değişimi & CRUD
    def change_own_password(self, username: str, old_password: str, new_password: str) -> User:
        u = username.strip().lower()
        with self._lock:
            row = self._db.execute("SELECT * FROM users WHERE username=?", (u,)).fetchone()
            if row is None or not row["active"]:
                raise KeyError(f"Kullanıcı bulunamadı: {u}")
            if not verify_password(old_password, row["password_hash"]):
                raise ValueError("Mevcut parola hatalı")
            validate_password_strength(new_password)
            try:
                hist = json.loads(row["pw_history"] or "[]")
            except ValueError:
                hist = []
            for prev_h in [row["password_hash"], *hist]:
                if prev_h and verify_password(new_password, prev_h):
                    raise ValueError("Yeni parola son kullanılan parolalarınızla aynı olamaz")
            new_ph = _hash_raw(new_password)
            new_hist = ([new_ph, row["password_hash"], *hist])[:3]
            now = time.time()
            self._db.execute(
                "UPDATE users SET password_hash=?, must_change_pw=0, pw_updated=?, pw_history=?, revoked_before=? "
                "WHERE username=?",
                (new_ph, now, json.dumps(new_hist), now, u),
            )
            if u == "admin":
                self._default_admin_pw_cache = None
            updated = self._db.execute("SELECT * FROM users WHERE username=?", (u,)).fetchone()
        return self._row_to_user(updated)

    def list_users(self) -> list[dict]:
        with self._lock:
            rows = self._db.execute("SELECT * FROM users ORDER BY role, username").fetchall()
        return [self._row_to_user(r).to_dict() for r in rows]

    def create_user(self, username: str, display_name: str, role: str, password: str,
                    must_change_pw: bool = False) -> dict:
        u = username.strip().lower()
        if not u or len(u) < 2:
            raise ValueError("Kullanıcı adı en az 2 karakter olmalı")
        if role not in ROLES:
            raise ValueError(f"Geçersiz rol: {role}. Geçerli: {ROLES}")
        ph = hash_password(password, enforce_policy=True)
        now = time.time()
        with self._lock:
            if self._db.execute("SELECT 1 FROM users WHERE username=?", (u,)).fetchone():
                raise ValueError(f"Bu kullanıcı zaten mevcut: {u}")
            self._db.execute(
                "INSERT INTO users (username, display_name, role, password_hash, active, created, must_change_pw, pw_updated, pw_history) "
                "VALUES (?,?,?,?,1,?,?,?,?)",
                (u, display_name.strip() or u, role, ph, now, int(bool(must_change_pw)), now, json.dumps([ph])),
            )
            row = self._db.execute("SELECT * FROM users WHERE username=?", (u,)).fetchone()
        return self._row_to_user(row).to_dict()

    def update_user(self, username: str, display_name: str | None = None, role: str | None = None,
                    password: str | None = None, active: bool | None = None,
                    must_change_pw: bool | None = None) -> dict:
        u = username.strip().lower()
        with self._lock:
            row = self._db.execute("SELECT * FROM users WHERE username=?", (u,)).fetchone()
            if row is None:
                raise KeyError(f"Kullanıcı bulunamadı: {u}")
            new_dn = display_name.strip() if display_name is not None and display_name.strip() else row["display_name"]
            new_role = role if role is not None else row["role"]
            if new_role not in ROLES:
                raise ValueError(f"Geçersiz rol: {new_role}")
            new_active = int(bool(active)) if active is not None else row["active"]
            new_mc = int(bool(must_change_pw)) if must_change_pw is not None else row["must_change_pw"]
            new_pw_upd = float(row["pw_updated"] or 0.0)
            new_ph = row["password_hash"]
            new_hist = row["pw_history"] or "[]"
            if password:
                new_ph = hash_password(password, enforce_policy=True)
                new_pw_upd = time.time()
                try:
                    hlist = json.loads(new_hist)
                except ValueError:
                    hlist = []
                new_hist = json.dumps(([new_ph, row["password_hash"], *hlist])[:3])
                if must_change_pw is None:
                    new_mc = 0
            # Son aktif admin kilitlenemesin
            if row["role"] == "admin" and (new_role != "admin" or not new_active):
                admins = self._db.execute("SELECT COUNT(*) FROM users WHERE role='admin' AND active=1").fetchone()[0]
                if admins <= 1:
                    raise ValueError("Son aktif yönetici hesabı pasifleştirilemez veya rolü düşürülemez")
            self._db.execute(
                "UPDATE users SET display_name=?, role=?, password_hash=?, active=?, must_change_pw=?, pw_updated=?, pw_history=? "
                "WHERE username=?",
                (new_dn, new_role, new_ph, new_active, new_mc, new_pw_upd, new_hist, u),
            )
            if u == "admin":
                self._default_admin_pw_cache = None
            updated = self._db.execute("SELECT * FROM users WHERE username=?", (u,)).fetchone()
        return self._row_to_user(updated).to_dict()

    def delete_user(self, username: str) -> bool:
        u = username.strip().lower()
        with self._lock:
            row = self._db.execute("SELECT role, active FROM users WHERE username=?", (u,)).fetchone()
            if row is None:
                return False
            if row["role"] == "admin" and row["active"]:
                admins = self._db.execute("SELECT COUNT(*) FROM users WHERE role='admin' AND active=1").fetchone()[0]
                if admins <= 1:
                    raise ValueError("Son aktif yönetici hesabı silinemez")
            return self._db.execute("DELETE FROM users WHERE username=?", (u,)).rowcount > 0
