"""Authentication, PBKDF2 password hashing, signed session tokens, CSRF, and rate limiting."""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import string
import threading
import time
from pathlib import Path
from typing import Any

DEFAULT_ITERATIONS = 200_000
SESSION_TTL_SEC = 7 * 24 * 3600  # 7 days
MAX_FAILED_ATTEMPTS = 8
LOCKOUT_WINDOW_SEC = 300


def generate_random_password(length: int = 16) -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))


def hash_password(password: str, salt_hex: str | None = None, iterations: int = DEFAULT_ITERATIONS) -> dict[str, Any]:
    if not salt_hex:
        salt_hex = secrets.token_hex(16)
    salt = bytes.fromhex(salt_hex)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return {
        "password_hash": dk.hex(),
        "salt": salt_hex,
        "iterations": iterations,
    }


def verify_password(password: str, auth_block: dict[str, Any]) -> bool:
    expected_hex = str(auth_block.get("password_hash") or "")
    salt_hex = str(auth_block.get("salt") or "")
    iterations = int(auth_block.get("iterations") or DEFAULT_ITERATIONS)
    if not expected_hex or not salt_hex:
        return False
    try:
        computed = hash_password(password, salt_hex=salt_hex, iterations=iterations)
    except ValueError:
        return False
    return hmac.compare_digest(computed["password_hash"], expected_hex)


class AuthManager:
    """Manages server secret key, signed session cookies, CSRF tokens, and login rate limits."""

    def __init__(self, root_dir: Path) -> None:
        self.root_dir = root_dir
        self.secret_file = root_dir / ".ui_secret"
        self._lock = threading.Lock()
        self._secret = self._load_or_create_secret()
        self._failed: dict[str, list[float]] = {}
        self._session_epoch = 1  # Incremented on password change to invalidate older sessions

    def _load_or_create_secret(self) -> bytes:
        if self.secret_file.is_file():
            raw = self.secret_file.read_text(encoding="utf-8").strip()
            if len(raw) >= 32:
                return raw.encode("utf-8")
        token = secrets.token_hex(32)
        self.secret_file.write_text(token + "\n", encoding="utf-8")
        try:
            self.secret_file.chmod(0o600)
        except OSError:
            pass
        return token.encode("utf-8")

    def invalidate_all_sessions(self) -> None:
        with self._lock:
            self._session_epoch += 1

    def check_rate_limit(self, client_ip: str) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds)."""
        now = time.time()
        with self._lock:
            attempts = [t for t in self._failed.get(client_ip, []) if now - t < LOCKOUT_WINDOW_SEC]
            self._failed[client_ip] = attempts
            if len(attempts) >= MAX_FAILED_ATTEMPTS:
                retry = int(LOCKOUT_WINDOW_SEC - (now - attempts[0])) + 1
                return False, max(1, retry)
            return True, 0

    def record_failure(self, client_ip: str) -> None:
        now = time.time()
        with self._lock:
            attempts = [t for t in self._failed.get(client_ip, []) if now - t < LOCKOUT_WINDOW_SEC]
            attempts.append(now)
            self._failed[client_ip] = attempts

    def clear_failures(self, client_ip: str) -> None:
        with self._lock:
            self._failed.pop(client_ip, None)

    def create_session_token(self, username: str) -> str:
        exp = int(time.time()) + SESSION_TTL_SEC
        nonce = secrets.token_hex(8)
        with self._lock:
            epoch = self._session_epoch
        payload = f"{username}|{exp}|{epoch}|{nonce}"
        payload_b64 = base64.urlsafe_b64encode(payload.encode("utf-8")).decode("ascii").rstrip("=")
        sig = hmac.new(self._secret, payload_b64.encode("ascii"), hashlib.sha256).hexdigest()
        return f"{payload_b64}.{sig}"

    def verify_session_token(self, token: str | None) -> str | None:
        """Return username if valid, otherwise None."""
        if not token or "." not in token:
            return None
        payload_b64, sig = token.rsplit(".", 1)
        expected_sig = hmac.new(self._secret, payload_b64.encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected_sig):
            return None
        try:
            padded = payload_b64 + "=" * ((-len(payload_b64)) % 4)
            decoded = base64.urlsafe_b64decode(padded).decode("utf-8")
            username, exp_str, epoch_str, _nonce = decoded.split("|", 3)
            if int(exp_str) < int(time.time()):
                return None
            with self._lock:
                if int(epoch_str) != self._session_epoch:
                    return None
            return username
        except Exception:  # noqa: BLE001
            return None

    def csrf_token_for_session(self, session_token: str) -> str:
        return hmac.new(self._secret, f"csrf:{session_token}".encode("utf-8"), hashlib.sha256).hexdigest()[:32]

    def verify_csrf(self, session_token: str | None, csrf_header: str | None) -> bool:
        if not session_token or not csrf_header:
            return False
        expected = self.csrf_token_for_session(session_token)
        return hmac.compare_digest(expected, csrf_header.strip())
