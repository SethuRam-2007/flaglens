"""Authentication, scrypt password hashing, and durable session revocation for FlagLens."""

from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import logging
import os
from pathlib import Path
import re
import secrets
from typing import Any
from uuid import uuid4

from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

from app.projects.locks import CrossProcessFileLock

logger = logging.getLogger(__name__)

MIN_AUTH_SECRET_LENGTH = 32
DEFAULT_SESSION_TTL_SECONDS = 3600
MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_LENGTH = 128

_SAFE_USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,40}$")
_SAFE_USER_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{4,64}$")

_SCRYPT_N = 16384
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32
_SCRYPT_MAXMEM = 32 * 1024 * 1024
_DUMMY_SALT = b"flaglens_dummy_salt_v1"


class AuthNotConfiguredError(RuntimeError):
    """Raised when FLAGLENS_AUTH_SECRET is missing or shorter than required."""


class InvalidCredentialsError(ValueError):
    """Raised when username/password authentication fails."""


class InvalidTokenError(ValueError):
    """Raised when a session/bearer token is missing, tampered, expired, or logged out."""


class RegistrationDisabledError(PermissionError):
    """Raised when self-registration is disabled by configuration."""


class UsernameExistsError(ValueError):
    """Raised when attempting to register a duplicate username."""


class InvalidUsernameError(ValueError):
    """Raised when a username violates format constraints."""


class InvalidPasswordError(ValueError):
    """Raised when a password violates strength/length constraints."""


@dataclass(frozen=True)
class AuthenticatedSession:
    user_id: str
    username: str
    sid: str
    expires_at: str


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _now_iso() -> str:
    return _now_utc().isoformat(timespec="seconds")


def _parse_iso(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        dt = datetime.fromisoformat(value.strip())
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def hash_password(password: str) -> str:
    """Hash a password with OpenSSL scrypt and a random 16-byte salt."""
    if not isinstance(password, str):
        raise InvalidPasswordError("Password must be a string.")
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        maxmem=_SCRYPT_MAXMEM,
        dklen=_SCRYPT_DKLEN,
    )
    salt_b64 = base64.urlsafe_b64encode(salt).decode("ascii")
    digest_b64 = base64.urlsafe_b64encode(digest).decode("ascii")
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${salt_b64}${digest_b64}"


def verify_password(password: str, encoded_hash: str) -> bool:
    """Verify a password against a stored scrypt digest in constant time."""
    if not isinstance(password, str) or not isinstance(encoded_hash, str):
        return False
    parts = encoded_hash.split("$")
    if len(parts) != 6 or parts[0] != "scrypt":
        return False
    try:
        n = int(parts[1])
        r = int(parts[2])
        p = int(parts[3])
        salt = base64.urlsafe_b64decode(parts[4].encode("ascii"))
        expected = base64.urlsafe_b64decode(parts[5].encode("ascii"))
    except (ValueError, TypeError):
        return False
    if n < 1024 or r < 1 or p < 1 or len(salt) < 8 or len(expected) < 16:
        return False
    try:
        actual = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=n,
            r=r,
            p=p,
            maxmem=max(_SCRYPT_MAXMEM, 256 * n * r),
            dklen=len(expected),
        )
    except (ValueError, MemoryError):
        return False
    return hmac.compare_digest(actual, expected)


def _dummy_scrypt_verify(password: str) -> None:
    hashlib.scrypt(
        (password or "").encode("utf-8"),
        salt=_DUMMY_SALT,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        maxmem=_SCRYPT_MAXMEM,
        dklen=_SCRYPT_DKLEN,
    )


def validate_username(username: str) -> str:
    if not isinstance(username, str):
        raise InvalidUsernameError("Username is required.")
    cleaned = username.strip()
    if not _SAFE_USERNAME_RE.match(cleaned) or ".." in cleaned:
        raise InvalidUsernameError(
            "Username must be 3-40 characters using letters, digits, '.', '_', or '-'."
        )
    return cleaned


def validate_password_policy(password: str) -> str:
    if not isinstance(password, str):
        raise InvalidPasswordError("Password is required.")
    if len(password) < MIN_PASSWORD_LENGTH:
        raise InvalidPasswordError(
            f"Password must be at least {MIN_PASSWORD_LENGTH} characters long."
        )
    if len(password) > MAX_PASSWORD_LENGTH:
        raise InvalidPasswordError(
            f"Password must not exceed {MAX_PASSWORD_LENGTH} characters."
        )
    if not password.strip():
        raise InvalidPasswordError("Password cannot be blank.")
    return password


def default_auth_secret() -> str | None:
    raw = os.environ.get("FLAGLENS_AUTH_SECRET", "").strip()
    return raw or None


def default_session_ttl_seconds() -> int:
    raw = os.environ.get("FLAGLENS_SESSION_TTL_SECONDS", "").strip()
    if raw:
        try:
            val = int(raw)
            if 60 <= val <= 86400 * 7:
                return val
        except ValueError:
            logger.warning("Invalid FLAGLENS_SESSION_TTL_SECONDS=%r; using %ds.", raw, DEFAULT_SESSION_TTL_SECONDS)
    return DEFAULT_SESSION_TTL_SECONDS


def default_allow_registration() -> bool:
    raw = os.environ.get("FLAGLENS_ALLOW_REGISTRATION", "true").strip().lower()
    return raw not in {"0", "false", "no", "off"}


class AuthService:
    """Fail-closed authentication & durable session store backed by itsdangerous + scrypt."""

    def __init__(
        self,
        auth_dir: Path,
        *,
        auth_secret: str | None = None,
        session_ttl_seconds: int | None = None,
        allow_registration: bool | None = None,
        bootstrap_users_json: str | None = None,
    ) -> None:
        raw_dir = Path(auth_dir)
        if raw_dir.is_symlink():
            raise ValueError("auth_dir must not be a symbolic link.")
        self.auth_dir = raw_dir.resolve()
        self.auth_secret = auth_secret if auth_secret is not None else default_auth_secret()
        ttl = session_ttl_seconds if session_ttl_seconds is not None else default_session_ttl_seconds()
        if ttl <= 0:
            raise ValueError("session_ttl_seconds must be positive.")
        self.session_ttl_seconds = int(ttl)
        self.allow_registration = (
            bool(allow_registration)
            if allow_registration is not None
            else default_allow_registration()
        )
        self._bootstrap_users_json = (
            bootstrap_users_json
            if bootstrap_users_json is not None
            else os.environ.get("FLAGLENS_BOOTSTRAP_USERS_JSON", "").strip()
        )
        self._bootstrapped = False

    @property
    def is_configured(self) -> bool:
        return isinstance(self.auth_secret, str) and len(self.auth_secret) >= MIN_AUTH_SECRET_LENGTH

    def _require_configured(self) -> URLSafeTimedSerializer:
        if not self.is_configured or self.auth_secret is None:
            raise AuthNotConfiguredError(
                f"Authentication is not configured. Set FLAGLENS_AUTH_SECRET to at least {MIN_AUTH_SECRET_LENGTH} characters."
            )
        return URLSafeTimedSerializer(self.auth_secret, salt="flaglens-session-v1")

    def _users_lock(self) -> CrossProcessFileLock:
        return CrossProcessFileLock(self.auth_dir / ".users.lock")

    def _sessions_lock(self) -> CrossProcessFileLock:
        return CrossProcessFileLock(self.auth_dir / ".sessions.lock")

    def _ensure_auth_dir(self) -> None:
        if self.auth_dir.is_symlink():
            raise ValueError("auth_dir must not be a symbolic link.")
        self.auth_dir.mkdir(parents=True, exist_ok=True)

    def _users_path(self) -> Path:
        p = self.auth_dir / "users.json"
        if p.is_symlink():
            raise RuntimeError("users.json must not be a symbolic link.")
        return p

    def _sessions_path(self) -> Path:
        p = self.auth_dir / "sessions.json"
        if p.is_symlink():
            raise RuntimeError("sessions.json must not be a symbolic link.")
        return p

    def _load_json_dict(self, path: Path, default_key: str) -> dict[str, Any]:
        if not path.exists():
            return {"schema_version": "1.0", default_key: {}}
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get(default_key), dict):
            raise RuntimeError(f"Corrupted auth store: {path.name}")
        return data

    def _atomic_write_json(self, path: Path, payload: dict[str, Any]) -> None:
        self._ensure_auth_dir()
        tmp_path = self.auth_dir / f".{path.stem}.{uuid4().hex[:8]}.tmp"
        serialized = json.dumps(payload, indent=2) + "\n"
        try:
            with open(tmp_path, "w", encoding="utf-8") as handle:
                handle.write(serialized)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, path)
        finally:
            if tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass

    def _ensure_bootstrap_users_locked(self, users_data: dict[str, Any]) -> bool:
        if self._bootstrapped or not self._bootstrap_users_json:
            self._bootstrapped = True
            return False
        self._bootstrapped = True
        try:
            entries = json.loads(self._bootstrap_users_json)
        except json.JSONDecodeError as exc:
            raise AuthNotConfiguredError("FLAGLENS_BOOTSTRAP_USERS_JSON is not valid JSON.") from exc
        if not isinstance(entries, list):
            raise AuthNotConfiguredError("FLAGLENS_BOOTSTRAP_USERS_JSON must be a JSON list.")

        users_map: dict[str, Any] = users_data["users"]
        existing_names = {
            str(u.get("username", "")).lower(): uid
            for uid, u in users_map.items()
            if isinstance(u, dict)
        }
        changed = False
        for item in entries:
            if not isinstance(item, dict):
                continue
            username = validate_username(str(item.get("username", "")))
            if username.lower() in existing_names:
                continue
            pw_hash = item.get("password_hash")
            if isinstance(pw_hash, str) and pw_hash.startswith("scrypt$"):
                final_hash = pw_hash
            elif isinstance(item.get("password"), str):
                final_hash = hash_password(validate_password_policy(item["password"]))
            else:
                raise AuthNotConfiguredError(
                    f"Bootstrap user '{username}' must provide 'password_hash' or 'password'."
                )
            user_id = str(item.get("user_id") or f"usr_{secrets.token_hex(8)}")
            if not _SAFE_USER_ID_RE.match(user_id):
                raise AuthNotConfiguredError("Invalid bootstrap user_id.")
            users_map[user_id] = {
                "user_id": user_id,
                "username": username,
                "password_hash": final_hash,
                "created_at": _now_iso(),
                "disabled": False,
            }
            existing_names[username.lower()] = user_id
            changed = True
        return changed

    def register_user(self, username: str, password: str) -> dict[str, Any]:
        """Register a new user account and issue a signed session token."""
        serializer = self._require_configured()
        if not self.allow_registration:
            raise RegistrationDisabledError("User self-registration is disabled.")
        clean_username = validate_username(username)
        clean_password = validate_password_policy(password)

        self._ensure_auth_dir()
        with self._users_lock():
            users_path = self._users_path()
            users_data = self._load_json_dict(users_path, "users")
            self._ensure_bootstrap_users_locked(users_data)
            users_map: dict[str, Any] = users_data["users"]
            for existing in users_map.values():
                if (
                    isinstance(existing, dict)
                    and str(existing.get("username", "")).lower() == clean_username.lower()
                ):
                    raise UsernameExistsError(f"Username '{clean_username}' is already registered.")

            user_id = f"usr_{secrets.token_hex(8)}"
            pw_hash = hash_password(clean_password)
            users_map[user_id] = {
                "user_id": user_id,
                "username": clean_username,
                "password_hash": pw_hash,
                "created_at": _now_iso(),
                "disabled": False,
            }
            self._atomic_write_json(users_path, users_data)

        return self._create_session_for_user(
            serializer=serializer,
            user_id=user_id,
            username=clean_username,
        )

    def login(self, username: str, password: str) -> dict[str, Any]:
        """Authenticate credentials and issue a signed revocable bearer token."""
        serializer = self._require_configured()
        if not isinstance(username, str) or not isinstance(password, str) or not username.strip():
            _dummy_scrypt_verify(password if isinstance(password, str) else "")
            raise InvalidCredentialsError("Invalid username or password.")

        lookup_name = username.strip().lower()
        self._ensure_auth_dir()
        matched_user: dict[str, Any] | None = None
        with self._users_lock():
            users_path = self._users_path()
            users_data = self._load_json_dict(users_path, "users")
            if self._ensure_bootstrap_users_locked(users_data):
                self._atomic_write_json(users_path, users_data)
            for candidate in users_data["users"].values():
                if (
                    isinstance(candidate, dict)
                    and str(candidate.get("username", "")).lower() == lookup_name
                ):
                    matched_user = dict(candidate)
                    break

        if matched_user is None or matched_user.get("disabled"):
            _dummy_scrypt_verify(password)
            raise InvalidCredentialsError("Invalid username or password.")

        if not verify_password(password, str(matched_user.get("password_hash", ""))):
            raise InvalidCredentialsError("Invalid username or password.")

        return self._create_session_for_user(
            serializer=serializer,
            user_id=str(matched_user["user_id"]),
            username=str(matched_user["username"]),
        )

    def _create_session_for_user(
        self,
        *,
        serializer: URLSafeTimedSerializer,
        user_id: str,
        username: str,
    ) -> dict[str, Any]:
        now = _now_utc()
        expires = now + timedelta(seconds=self.session_ttl_seconds)
        sid = f"sid_{secrets.token_urlsafe(18)}"
        expires_iso = expires.isoformat(timespec="seconds")

        token = serializer.dumps({"uid": user_id, "uname": username, "sid": sid})

        with self._sessions_lock():
            sessions_path = self._sessions_path()
            sessions_data = self._load_json_dict(sessions_path, "sessions")
            sessions_map: dict[str, Any] = sessions_data["sessions"]
            # Opportunistically prune expired sessions to bound file growth.
            pruned: dict[str, Any] = {}
            for existing_sid, rec in sessions_map.items():
                if not isinstance(rec, dict):
                    continue
                exp = _parse_iso(rec.get("expires_at"))
                if exp is not None and exp > now:
                    pruned[existing_sid] = rec
            pruned[sid] = {
                "sid": sid,
                "user_id": user_id,
                "username": username,
                "created_at": now.isoformat(timespec="seconds"),
                "expires_at": expires_iso,
                "revoked_at": None,
            }
            sessions_data["sessions"] = pruned
            self._atomic_write_json(sessions_path, sessions_data)

        return {
            "access_token": token,
            "token_type": "bearer",
            "expires_in": self.session_ttl_seconds,
            "expires_at": expires_iso,
            "user": {
                "user_id": user_id,
                "username": username,
            },
        }

    def authenticate_token(self, token: str) -> AuthenticatedSession:
        """Verify token signature, expiration, active session record, and user status."""
        serializer = self._require_configured()
        if not isinstance(token, str) or not token.strip():
            raise InvalidTokenError("Missing authentication token.")
        try:
            payload = serializer.loads(token.strip(), max_age=self.session_ttl_seconds)
        except SignatureExpired as exc:
            raise InvalidTokenError("Authentication session has expired.") from exc
        except BadSignature as exc:
            raise InvalidTokenError("Invalid authentication token.") from exc

        if not isinstance(payload, dict):
            raise InvalidTokenError("Invalid authentication token payload.")
        uid = payload.get("uid")
        uname = payload.get("uname")
        sid = payload.get("sid")
        if (
            not isinstance(uid, str)
            or not _SAFE_USER_ID_RE.match(uid)
            or not isinstance(uname, str)
            or not isinstance(sid, str)
            or not sid.startswith("sid_")
        ):
            raise InvalidTokenError("Malformed authentication token.")

        now = _now_utc()
        self._ensure_auth_dir()
        with self._sessions_lock():
            sessions_data = self._load_json_dict(self._sessions_path(), "sessions")
            session_rec = sessions_data["sessions"].get(sid)
        if not isinstance(session_rec, dict):
            raise InvalidTokenError("Session is not recognized or has expired.")
        if session_rec.get("revoked_at") is not None:
            raise InvalidTokenError("Session has been logged out.")
        if session_rec.get("user_id") != uid:
            raise InvalidTokenError("Session subject mismatch.")
        exp = _parse_iso(session_rec.get("expires_at"))
        if exp is None or now >= exp:
            raise InvalidTokenError("Authentication session has expired.")

        with self._users_lock():
            users_data = self._load_json_dict(self._users_path(), "users")
            user_rec = users_data["users"].get(uid)
        if not isinstance(user_rec, dict) or user_rec.get("disabled"):
            raise InvalidTokenError("Authenticated user account is unavailable.")

        return AuthenticatedSession(
            user_id=uid,
            username=str(user_rec["username"]),
            sid=sid,
            expires_at=str(session_rec["expires_at"]),
        )

    def logout(self, token: str) -> AuthenticatedSession:
        """Revoke the current bearer session so subsequent token reuse fails."""
        session = self.authenticate_token(token)
        with self._sessions_lock():
            sessions_path = self._sessions_path()
            sessions_data = self._load_json_dict(sessions_path, "sessions")
            rec = sessions_data["sessions"].get(session.sid)
            if isinstance(rec, dict) and rec.get("revoked_at") is None:
                rec["revoked_at"] = _now_iso()
                self._atomic_write_json(sessions_path, sessions_data)
        return session
