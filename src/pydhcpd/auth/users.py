"""Yerel kullanıcı yönetimi ve Rol Tabanlı Erişim Kontrolü (RBAC: admin, operator, viewer).

Parolalar PBKDF2-HMAC-SHA256 (200.000 iterasyon + 16 bayt rastgele salt) ile saklanır.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import sqlite3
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
    username     TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    role         TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    active       INTEGER NOT NULL DEFAULT 1,
    created      REAL NOT NULL
);
"""


def hash_password(password: str) -> str:
    if len(password) < 6:
        raise ValueError("Parola en az 6 karakter olmalı")
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000)
    return f"pbkdf2_sha256$200000${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        alg, iters, salt_hex, dk_hex = stored.split("$", 3)
        if alg != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(iters))
        return hmac.compare_digest(dk.hex(), dk_hex)
    except (ValueError, TypeError):
        return False


@dataclass
class User:
    username: str
    display_name: str
    role: str
    active: bool
    created: float

    def to_dict(self) -> dict:
        return {
            "username": self.username,
            "display_name": self.display_name,
            "role": self.role,
            "role_label": ROLE_LABELS_TR.get(self.role, self.role),
            "active": self.active,
            "created": self.created,
        }


class UserStore:
    def __init__(self, db: sqlite3.Connection, lock: threading.RLock, signing_key: str,
                 session_ttl: int = 8 * 3600):
        self._db = db
        self._lock = lock
        self._key = (signing_key or "pydhcpd-session-key").encode("utf-8")
        self.session_ttl = session_ttl
        self._default_admin_pw_cache: bool | None = None
        with self._lock:
            self._db.executescript(_SCHEMA_USERS)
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
            ("admin", "Sistem Yöneticisi", "admin", hash_password("admin123")),
            ("operator", "Yardım Masası Operatörü", "operator", hash_password("Operator123!")),
            ("izleyici", "Ağ İzleme Kullanıcısı", "viewer", hash_password("Izleyici123!")),
        ]
        for u, dn, role, ph in defaults:
            self._db.execute(
                "INSERT INTO users (username, display_name, role, password_hash, active, created) VALUES (?,?,?,?,1,?)",
                (u, dn, role, ph, now),
            )

    def authenticate(self, username: str, password: str) -> User | None:
        u = username.strip().lower()
        with self._lock:
            row = self._db.execute("SELECT * FROM users WHERE username=?", (u,)).fetchone()
        if row is None or not row["active"]:
            return None
        if not verify_password(password, row["password_hash"]):
            return None
        return User(username=row["username"], display_name=row["display_name"],
                    role=row["role"], active=bool(row["active"]), created=row["created"])

    def _pw_version(self, username: str) -> str:
        with self._lock:
            row = self._db.execute("SELECT password_hash, active, role FROM users WHERE username=?",
                                   (username.strip().lower(),)).fetchone()
        if row is None or not row["active"]:
            return ""
        return hashlib.sha256(f"{row['password_hash']}|{row['role']}".encode("utf-8")).hexdigest()[:12]

    def issue_session(self, username: str, display_name: str, role: str, auth_type: str = "local") -> tuple[str, float]:
        exp = time.time() + self.session_ttl
        pv = self._pw_version(username) if auth_type == "local" else ""
        payload = json.dumps({"u": username, "n": display_name, "r": role, "t": auth_type,
                              "pv": pv, "exp": int(exp)},
                             separators=(",", ":")).encode("utf-8")
        b64 = base64.urlsafe_b64encode(payload).decode("ascii")
        sig = hmac.new(self._key, b64.encode("ascii"), hashlib.sha256).hexdigest()
        return f"sess.{b64}.{sig}", exp

    def verify_session(self, token: str) -> dict | None:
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
            if float(data["exp"]) < time.time():
                return None
            uname = str(data["u"])
            auth_type = str(data.get("t", "local"))
            role = str(data.get("r", "viewer"))
            if auth_type == "local":
                cur_pv = self._pw_version(uname)
                if not cur_pv or not hmac.compare_digest(cur_pv, str(data.get("pv", ""))):
                    return None
            return {
                "username": uname,
                "display_name": str(data.get("n") or uname),
                "role": role,
                "role_label": ROLE_LABELS_TR.get(role, role),
                "auth_type": auth_type,
                "expires": int(data["exp"]),
            }
        except (ValueError, KeyError, TypeError):
            return None

    # ---------------------------------------------------------------- CRUD
    def list_users(self) -> list[dict]:
        with self._lock:
            rows = self._db.execute("SELECT * FROM users ORDER BY role, username").fetchall()
        return [User(r["username"], r["display_name"], r["role"], bool(r["active"]), r["created"]).to_dict()
                for r in rows]

    def create_user(self, username: str, display_name: str, role: str, password: str) -> dict:
        u = username.strip().lower()
        if not u or len(u) < 2:
            raise ValueError("Kullanıcı adı en az 2 karakter olmalı")
        if role not in ROLES:
            raise ValueError(f"Geçersiz rol: {role}. Geçerli: {ROLES}")
        ph = hash_password(password)
        now = time.time()
        with self._lock:
            if self._db.execute("SELECT 1 FROM users WHERE username=?", (u,)).fetchone():
                raise ValueError(f"Bu kullanıcı zaten mevcut: {u}")
            self._db.execute(
                "INSERT INTO users (username, display_name, role, password_hash, active, created) VALUES (?,?,?,?,1,?)",
                (u, display_name.strip() or u, role, ph, now),
            )
        return User(u, display_name.strip() or u, role, True, now).to_dict()

    def update_user(self, username: str, display_name: str | None = None, role: str | None = None,
                    password: str | None = None, active: bool | None = None) -> dict:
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
            new_ph = hash_password(password) if password else row["password_hash"]
            # Son aktif admin kilitlenemesin
            if row["role"] == "admin" and (new_role != "admin" or not new_active):
                admins = self._db.execute("SELECT COUNT(*) FROM users WHERE role='admin' AND active=1").fetchone()[0]
                if admins <= 1:
                    raise ValueError("Son aktif yönetici hesabı pasifleştirilemez veya rolü düşürülemez")
            self._db.execute(
                "UPDATE users SET display_name=?, role=?, password_hash=?, active=? WHERE username=?",
                (new_dn, new_role, new_ph, new_active, u),
            )
            if u == "admin":
                self._default_admin_pw_cache = None
        return User(u, new_dn, new_role, bool(new_active), row["created"]).to_dict()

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
