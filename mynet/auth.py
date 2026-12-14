"""Administrator authentication and signed cookie sessions for MyNet."""

from __future__ import annotations

import argparse
import base64
from collections.abc import Sequence
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sys
import tempfile
import threading
import time
from typing import Any

from mynet.constants import (
    DEFAULT_AUTH_PATH,
    DEFAULT_INITIAL_PASSWORD_PATH,
    DEFAULT_UI_SECRET_PATH,
    BadRequestError,
    ConflictError,
    MyNetError,
    UnauthorizedError,
)
from mynet.env import DEFAULT_SESSION_TTL

SESSION_COOKIE_NAME: str = "mynet_session"
PBKDF2_ALGORITHM: str = "pbkdf2_hmac_sha256"
PBKDF2_ITERATIONS: int = 200_000
MIN_PASSWORD_LENGTH: int = 4
MAX_PASSWORD_LENGTH: int = 256

_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_SALT_BYTES_LEN: int = 16
_SECRET_TOKEN_BYTES: int = 32
_JTI_TOKEN_BYTES: int = 8

__all__ = [
    "AuthManager",
    "SESSION_COOKIE_NAME",
    "PBKDF2_ALGORITHM",
    "PBKDF2_ITERATIONS",
    "main",
]


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    if not data or _B64URL_RE.fullmatch(data) is None:
        raise ValueError("Invalid base64url segment")
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def _chmod_owner_only(path: Path) -> None:
    if os.name != "posix":
        return
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=str(path.parent),
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            _chmod_owner_only(tmp_path)
            handle.write(content)
            handle.flush()
            try:
                os.fsync(handle.fileno())
            except OSError:
                pass
        os.replace(tmp_path, path)
        _chmod_owner_only(path)
    except BaseException:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
        raise


def _validate_auth_record(data: Any) -> dict[str, Any] | None:
    if not isinstance(data, dict):
        return None
    if data.get("algorithm") != PBKDF2_ALGORITHM:
        return None
    iterations = data.get("iterations")
    if isinstance(iterations, bool) or not isinstance(iterations, int) or iterations < 1:
        return None
    salt = data.get("salt")
    digest = data.get("hash")
    if not isinstance(salt, str) or not salt or not isinstance(digest, str) or not digest:
        return None
    try:
        if not bytes.fromhex(salt) or not bytes.fromhex(digest):
            return None
    except ValueError:
        return None
    session_version = data.get("session_version")
    if (
        isinstance(session_version, bool)
        or not isinstance(session_version, int)
        or session_version < 1
    ):
        return None
    updated_at = data.get("updated_at")
    if updated_at is not None and not isinstance(updated_at, str):
        return None
    return {
        "algorithm": PBKDF2_ALGORITHM,
        "iterations": iterations,
        "salt": salt,
        "hash": digest,
        "session_version": session_version,
        "updated_at": updated_at or "",
    }


class AuthManager:
    """Thread-safe password hash storage and HMAC-signed session cookie manager."""

    def __init__(
        self,
        *,
        auth_path: str | Path = DEFAULT_AUTH_PATH,
        secret_path: str | Path = DEFAULT_UI_SECRET_PATH,
        initial_password_path: str | Path = DEFAULT_INITIAL_PASSWORD_PATH,
        session_ttl: int = DEFAULT_SESSION_TTL,
        pbkdf2_iterations: int = PBKDF2_ITERATIONS,
    ) -> None:
        if isinstance(session_ttl, bool) or not isinstance(session_ttl, int) or session_ttl < 1:
            raise ValueError("session_ttl must be a positive integer")
        if (
            isinstance(pbkdf2_iterations, bool)
            or not isinstance(pbkdf2_iterations, int)
            or pbkdf2_iterations < 1
        ):
            raise ValueError("pbkdf2_iterations must be a positive integer")

        self._auth_path: Path = Path(auth_path)
        self._secret_path: Path = Path(secret_path)
        self._initial_password_path: Path = Path(initial_password_path)
        self._session_ttl: int = session_ttl
        self._pbkdf2_iterations: int = pbkdf2_iterations
        self._lock = threading.RLock()
        self._auth_record: dict[str, Any] | None = None
        self._secret_bytes: bytes | None = None

    def _load_secret_bytes(self) -> bytes | None:
        if not self._secret_path.exists():
            self._secret_bytes = None
            return None
        try:
            raw = self._secret_path.read_text(encoding="utf-8").strip()
        except OSError:
            self._secret_bytes = None
            return None
        if not raw:
            self._secret_bytes = None
            return None
        self._secret_bytes = raw.encode("utf-8")
        return self._secret_bytes

    def _ensure_secret_bytes(self) -> tuple[bytes, bool]:
        existing = self._load_secret_bytes()
        if existing is not None:
            return existing, False
        secret_hex = secrets.token_hex(_SECRET_TOKEN_BYTES)
        _atomic_write_text(self._secret_path, f"{secret_hex}\n")
        self._secret_bytes = secret_hex.encode("utf-8")
        return self._secret_bytes, True

    def _load_auth_record(self) -> dict[str, Any] | None:
        if not self._auth_path.exists():
            self._auth_record = None
            return None
        try:
            raw = self._auth_path.read_text(encoding="utf-8")
            parsed = json.loads(raw)
        except (OSError, json.JSONDecodeError):
            self._auth_record = None
            return None
        validated = _validate_auth_record(parsed)
        self._auth_record = validated
        return validated

    def ensure_initialized(self) -> dict[str, bool]:
        """Ensure UI signing secret exists and initialize auth hash from initial password."""
        with self._lock:
            _, secret_created = self._ensure_secret_bytes()

            auth_initialized = False
            record = self._load_auth_record()
            if record is not None:
                return {
                    "secret_created": secret_created,
                    "auth_initialized": False,
                    "password_configured": True,
                }

            if not self._auth_path.exists() and self._initial_password_path.exists():
                try:
                    raw_initial = self._initial_password_path.read_text(encoding="utf-8")
                except OSError:
                    raw_initial = ""
                initial_password = raw_initial.strip("\r\n")
                if initial_password:
                    self.set_password(initial_password)
                    auth_initialized = True
                    record = self._auth_record

            return {
                "secret_created": secret_created,
                "auth_initialized": auth_initialized,
                "password_configured": record is not None,
            }

    def is_password_configured(self) -> bool:
        """Return True if a valid administrator password hash is configured."""
        with self._lock:
            return self._load_auth_record() is not None

    def set_password(self, new_password: str) -> None:
        """Validate, hash, and atomically persist a new administrator password."""
        if not isinstance(new_password, str):
            raise BadRequestError("Пароль должен быть строкой.")
        if len(new_password) < MIN_PASSWORD_LENGTH:
            raise BadRequestError(
                f"Пароль должен содержать не менее {MIN_PASSWORD_LENGTH} символов.",
                details={"min_length": MIN_PASSWORD_LENGTH},
            )
        if len(new_password) > MAX_PASSWORD_LENGTH:
            raise BadRequestError(
                f"Пароль должен содержать не более {MAX_PASSWORD_LENGTH} символов.",
                details={"max_length": MAX_PASSWORD_LENGTH},
            )

        with self._lock:
            existing = self._load_auth_record()
            next_version = (existing["session_version"] + 1) if existing is not None else 1

            salt = secrets.token_bytes(_SALT_BYTES_LEN)
            digest = hashlib.pbkdf2_hmac(
                "sha256",
                new_password.encode("utf-8"),
                salt,
                self._pbkdf2_iterations,
            )
            record: dict[str, Any] = {
                "algorithm": PBKDF2_ALGORITHM,
                "iterations": self._pbkdf2_iterations,
                "salt": salt.hex(),
                "hash": digest.hex(),
                "session_version": next_version,
                "updated_at": _utc_now_iso(),
            }
            payload = json.dumps(record, indent=2, ensure_ascii=False) + "\n"
            _atomic_write_text(self._auth_path, payload)
            self._auth_record = record

    def verify_password(self, password: str) -> bool:
        """Verify candidate password against stored PBKDF2-HMAC-SHA256 hash."""
        if not isinstance(password, str):
            return False
        with self._lock:
            record = self._load_auth_record()
            if record is None:
                return False
            salt = bytes.fromhex(record["salt"])
            expected_hash = bytes.fromhex(record["hash"])
            iterations = record["iterations"]

        candidate_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            iterations,
        )
        return hmac.compare_digest(candidate_hash, expected_hash)

    def change_password(self, current_password: str, new_password: str) -> None:
        """Verify current password, set new password, and invalidate existing sessions."""
        with self._lock:
            if not self.verify_password(current_password):
                raise UnauthorizedError(
                    "Неверный текущий пароль.",
                    code="INVALID_PASSWORD",
                )
            self.set_password(new_password)

    def create_session_token(
        self,
        *,
        now_ts: int | None = None,
    ) -> tuple[str, dict[str, Any]]:
        """Create an HMAC-SHA256 signed session token and its metadata."""
        with self._lock:
            secret_bytes, _ = self._ensure_secret_bytes()
            record = self._load_auth_record()
            session_version = record["session_version"] if record is not None else 1

        now = int(time.time()) if now_ts is None else int(now_ts)
        exp = now + self._session_ttl
        payload: dict[str, Any] = {
            "sub": "admin",
            "iat": now,
            "exp": exp,
            "ver": session_version,
            "jti": secrets.token_hex(_JTI_TOKEN_BYTES),
        }
        payload_bytes = json.dumps(
            payload,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        payload_b64 = _b64url_encode(payload_bytes)
        sig_bytes = hmac.new(
            secret_bytes,
            payload_b64.encode("ascii"),
            hashlib.sha256,
        ).digest()
        sig_b64 = _b64url_encode(sig_bytes)

        token = f"{payload_b64}.{sig_b64}"
        session_meta: dict[str, Any] = {
            "sub": payload["sub"],
            "iat": payload["iat"],
            "exp": payload["exp"],
            "ver": payload["ver"],
            "jti": payload["jti"],
            "ttl_remaining": self._session_ttl,
        }
        return token, session_meta

    def verify_session_token(
        self,
        token: str | None,
        *,
        now_ts: int | None = None,
    ) -> dict[str, Any]:
        """Verify signature, expiration, and session_version of a session token."""
        if not isinstance(token, str) or not token.strip():
            raise UnauthorizedError("Требуется авторизация.", code="UNAUTHORIZED")

        parts = token.split(".")
        if len(parts) != 2 or not parts[0] or not parts[1]:
            raise UnauthorizedError("Некорректный токен сессии.", code="UNAUTHORIZED")
        payload_b64, sig_b64 = parts
        if _B64URL_RE.fullmatch(payload_b64) is None or _B64URL_RE.fullmatch(sig_b64) is None:
            raise UnauthorizedError("Некорректный формат токена сессии.", code="UNAUTHORIZED")

        with self._lock:
            secret_bytes = self._load_secret_bytes()
            if secret_bytes is None:
                raise UnauthorizedError("Сессия недействительна.", code="UNAUTHORIZED")

            expected_sig = hmac.new(
                secret_bytes,
                payload_b64.encode("ascii"),
                hashlib.sha256,
            ).digest()
            expected_sig_b64 = _b64url_encode(expected_sig)
            if not hmac.compare_digest(sig_b64, expected_sig_b64):
                raise UnauthorizedError("Недействительная подпись сессии.", code="UNAUTHORIZED")

            try:
                payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
            except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise UnauthorizedError(
                    "Повреждённые данные сессии.",
                    code="UNAUTHORIZED",
                ) from exc

            if not isinstance(payload, dict):
                raise UnauthorizedError("Повреждённые данные сессии.", code="UNAUTHORIZED")

            sub = payload.get("sub")
            iat = payload.get("iat")
            exp = payload.get("exp")
            ver = payload.get("ver")
            jti = payload.get("jti")
            if (
                sub != "admin"
                or isinstance(iat, bool)
                or not isinstance(iat, int)
                or isinstance(exp, bool)
                or not isinstance(exp, int)
                or isinstance(ver, bool)
                or not isinstance(ver, int)
                or not isinstance(jti, str)
                or not jti
            ):
                raise UnauthorizedError("Повреждённые данные сессии.", code="UNAUTHORIZED")

            now = int(time.time()) if now_ts is None else int(now_ts)
            if exp <= now:
                raise UnauthorizedError(
                    "Срок действия сессии истёк.",
                    code="SESSION_EXPIRED",
                )

            record = self._load_auth_record()
            current_version = record["session_version"] if record is not None else 1
            if ver != current_version:
                raise UnauthorizedError(
                    "Сессия недействительна. Выполните вход повторно.",
                    code="SESSION_EXPIRED",
                )

            return {
                "sub": sub,
                "iat": iat,
                "exp": exp,
                "ver": ver,
                "jti": jti,
                "ttl_remaining": exp - now,
            }

    def setup_initial_password(
        self,
        new_password: str,
        *,
        now_ts: int | None = None,
    ) -> tuple[str, dict[str, Any]]:
        """Configure initial administrator password once and return a signed session token."""
        with self._lock:
            if self._load_auth_record() is not None:
                raise ConflictError(
                    "Пароль администратора уже задан.",
                    code="PASSWORD_ALREADY_CONFIGURED",
                )
            self.set_password(new_password)
            return self.create_session_token(now_ts=now_ts)

    def login(
        self,
        password: str,
        *,
        now_ts: int | None = None,
    ) -> tuple[str, dict[str, Any]]:
        """Authenticate administrator password and return a signed session token."""
        with self._lock:
            if self._load_auth_record() is None:
                raise UnauthorizedError(
                    "Пароль администратора ещё не задан. Задайте пароль при первом входе.",
                    code="PASSWORD_NOT_CONFIGURED",
                )
            if not self.verify_password(password):
                raise UnauthorizedError(
                    "Неверный пароль администратора.",
                    code="INVALID_CREDENTIALS",
                )
            return self.create_session_token(now_ts=now_ts)

    def build_session_cookie(self, token: str) -> str:
        """Build Set-Cookie header value for an authenticated session."""
        return (
            f"{SESSION_COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Strict; "
            f"Max-Age={self._session_ttl}"
        )

    def build_logout_cookie(self) -> str:
        """Build Set-Cookie header value clearing the session cookie."""
        return f"{SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"

    def extract_session_token_from_cookie_header(self, cookie_header: str | None) -> str | None:
        """Extract session token from a raw HTTP Cookie header."""
        if not cookie_header or not isinstance(cookie_header, str):
            return None
        for part in cookie_header.split(";"):
            segment = part.strip()
            if not segment or "=" not in segment:
                continue
            name, raw_value = segment.split("=", 1)
            if name.strip() != SESSION_COOKIE_NAME:
                continue
            value = raw_value.strip()
            if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
                value = value[1:-1].strip()
            if value:
                return value
        return None


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m mynet.auth",
        description="Initialize or update MyNet administrator credentials and UI signing secret.",
    )
    parser.add_argument(
        "--auth-path",
        default=DEFAULT_AUTH_PATH,
        help="Path to auth hash file (default: %(default)s)",
    )
    parser.add_argument(
        "--secret-path",
        default=DEFAULT_UI_SECRET_PATH,
        help="Path to UI session signing secret file (default: %(default)s)",
    )
    parser.add_argument(
        "--initial-password-path",
        default=DEFAULT_INITIAL_PASSWORD_PATH,
        help="Path to initial administrator password file (default: %(default)s)",
    )
    action_group = parser.add_mutually_exclusive_group(required=True)
    action_group.add_argument(
        "--init",
        action="store_true",
        help="Ensure UI secret exists and initialize auth hash from initial password file if needed.",
    )
    action_group.add_argument(
        "--set-password",
        metavar="PASSWORD",
        help="Set or reset administrator password directly.",
    )
    action_group.add_argument(
        "--set-password-stdin",
        action="store_true",
        help="Read new administrator password from stdin.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point for setup-webui.sh and manual credential management."""
    parser = _build_arg_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    manager = AuthManager(
        auth_path=args.auth_path,
        secret_path=args.secret_path,
        initial_password_path=args.initial_password_path,
    )

    try:
        if args.init:
            result = manager.ensure_initialized()
            print(json.dumps(result, ensure_ascii=False))
            return 0

        if args.set_password is not None:
            new_password = args.set_password
        else:
            new_password = sys.stdin.read().rstrip("\r\n")

        manager.set_password(new_password)
        init_result = manager.ensure_initialized()
        print(
            json.dumps(
                {
                    "password_updated": True,
                    "secret_created": init_result["secret_created"],
                    "password_configured": init_result["password_configured"],
                },
                ensure_ascii=False,
            )
        )
        return 0
    except MyNetError as exc:
        print(exc.message, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
