"""Unit tests for mynet.auth."""

from __future__ import annotations

import base64
from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from mynet import auth
from mynet.auth import (
    MAX_PASSWORD_LENGTH,
    MIN_PASSWORD_LENGTH,
    PBKDF2_ALGORITHM,
    PBKDF2_ITERATIONS,
    SESSION_COOKIE_NAME,
    AuthManager,
    main,
)
from mynet.constants import BadRequestError, ConflictError, UnauthorizedError

TEST_PBKDF2_ITERATIONS: int = 2_000


class AuthManagerTests(unittest.TestCase):
    """Tests for AuthManager initialization, hashing, sessions, cookies, and CLI."""

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self._tmpdir.name)
        self.auth_path = self.root / "data" / "auth.json"
        self.secret_path = self.root / ".ui_secret"
        self.initial_password_path = self.root / ".admin_initial_password"

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def _make_manager(self, *, session_ttl: int = 3600) -> AuthManager:
        return AuthManager(
            auth_path=self.auth_path,
            secret_path=self.secret_path,
            initial_password_path=self.initial_password_path,
            session_ttl=session_ttl,
            pbkdf2_iterations=TEST_PBKDF2_ITERATIONS,
        )

    def test_exports_and_constants(self) -> None:
        self.assertEqual(SESSION_COOKIE_NAME, "mynet_session")
        self.assertEqual(PBKDF2_ALGORITHM, "pbkdf2_hmac_sha256")
        self.assertEqual(PBKDF2_ITERATIONS, 200_000)
        self.assertEqual(MIN_PASSWORD_LENGTH, 4)
        self.assertEqual(MAX_PASSWORD_LENGTH, 256)
        self.assertEqual(
            set(auth.__all__),
            {
                "AuthManager",
                "SESSION_COOKIE_NAME",
                "PBKDF2_ALGORITHM",
                "PBKDF2_ITERATIONS",
                "main",
            },
        )

    def test_ensure_initialized_generates_secret_and_hashes_initial_password(self) -> None:
        raw_password = "Admin Secret 2026!"
        self.initial_password_path.write_text(f"{raw_password}\r\n", encoding="utf-8")

        manager = self._make_manager()
        self.assertFalse(manager.is_password_configured())

        result = manager.ensure_initialized()
        self.assertEqual(
            result,
            {
                "secret_created": True,
                "auth_initialized": True,
                "password_configured": True,
            },
        )
        self.assertTrue(self.secret_path.exists())
        self.assertEqual(len(self.secret_path.read_text(encoding="utf-8").strip()), 64)
        self.assertTrue(self.auth_path.exists())
        # Initial password file must NOT be deleted so admin can read it on first install.
        self.assertTrue(self.initial_password_path.exists())

        auth_text = self.auth_path.read_text(encoding="utf-8")
        self.assertNotIn(raw_password, auth_text)
        record = json.loads(auth_text)
        self.assertEqual(record["algorithm"], PBKDF2_ALGORITHM)
        self.assertEqual(record["iterations"], TEST_PBKDF2_ITERATIONS)
        self.assertEqual(len(bytes.fromhex(record["salt"])), 16)
        self.assertEqual(len(bytes.fromhex(record["hash"])), 32)
        self.assertEqual(record["session_version"], 1)
        self.assertTrue(record["updated_at"].endswith("Z"))

        self.assertTrue(manager.is_password_configured())
        self.assertTrue(manager.verify_password(raw_password))
        self.assertFalse(manager.verify_password("Admin Secret 2026! "))

        # Second call is idempotent and preserves secret & session_version.
        secret_before = self.secret_path.read_text(encoding="utf-8")
        second = manager.ensure_initialized()
        self.assertEqual(
            second,
            {
                "secret_created": False,
                "auth_initialized": False,
                "password_configured": True,
            },
        )
        self.assertEqual(self.secret_path.read_text(encoding="utf-8"), secret_before)
        self.assertEqual(json.loads(self.auth_path.read_text(encoding="utf-8"))["session_version"], 1)

    def test_ensure_initialized_without_initial_password_and_empty_secret(self) -> None:
        self.secret_path.write_text("   \n", encoding="utf-8")
        manager = self._make_manager()

        result = manager.ensure_initialized()
        self.assertEqual(
            result,
            {
                "secret_created": True,
                "auth_initialized": False,
                "password_configured": False,
            },
        )
        self.assertFalse(manager.is_password_configured())
        self.assertEqual(len(self.secret_path.read_text(encoding="utf-8").strip()), 64)

    def test_login_success_and_invalid_credentials(self) -> None:
        manager = self._make_manager(session_ttl=1800)
        manager.ensure_initialized()

        # Password not yet configured -> 401 PASSWORD_NOT_CONFIGURED
        with self.assertRaises(UnauthorizedError) as ctx_unconfigured:
            manager.login("anything")
        self.assertEqual(ctx_unconfigured.exception.http_status, 401)
        self.assertEqual(ctx_unconfigured.exception.code, "PASSWORD_NOT_CONFIGURED")

        manager.set_password("StrongPass#1")

        with self.assertRaises(UnauthorizedError) as ctx_wrong:
            manager.login("WrongPass#1")
        self.assertEqual(ctx_wrong.exception.http_status, 401)
        self.assertEqual(ctx_wrong.exception.code, "INVALID_CREDENTIALS")

        token, meta = manager.login("StrongPass#1", now_ts=1_700_000_000)
        self.assertIn(".", token)
        self.assertEqual(meta["sub"], "admin")
        self.assertEqual(meta["iat"], 1_700_000_000)
        self.assertEqual(meta["exp"], 1_700_001_800)
        self.assertEqual(meta["ver"], 1)
        self.assertEqual(meta["ttl_remaining"], 1800)
        self.assertEqual(len(meta["jti"]), 16)

    def test_setup_initial_password_success_validation_and_conflict(self) -> None:
        manager = self._make_manager(session_ttl=3600)
        self.assertFalse(manager.is_password_configured())
        self.assertFalse(self.auth_path.exists())
        self.assertFalse(self.secret_path.exists())

        # Login before password is configured -> 401 PASSWORD_NOT_CONFIGURED
        with self.assertRaises(UnauthorizedError) as ctx_login:
            manager.login("anything")
        self.assertEqual(ctx_login.exception.http_status, 401)
        self.assertEqual(ctx_login.exception.code, "PASSWORD_NOT_CONFIGURED")

        # Empty or too short password -> 400 BadRequestError, password remains unconfigured
        for bad_pw in ("", "123", "x" * (MAX_PASSWORD_LENGTH + 1)):
            with self.subTest(bad_pw_len=len(bad_pw)):
                with self.assertRaises(BadRequestError) as ctx_bad:
                    manager.setup_initial_password(bad_pw)
                self.assertEqual(ctx_bad.exception.http_status, 400)
                self.assertFalse(manager.is_password_configured())
                self.assertFalse(self.auth_path.exists())

        # First valid setup creates auth.json + .ui_secret and returns valid session token
        token, meta = manager.setup_initial_password("FirstAdmin#2026", now_ts=1_700_000_000)
        self.assertTrue(manager.is_password_configured())
        self.assertTrue(self.auth_path.exists())
        self.assertTrue(self.secret_path.exists())
        self.assertTrue(manager.verify_password("FirstAdmin#2026"))
        self.assertEqual(meta["sub"], "admin")
        self.assertEqual(meta["ver"], 1)
        self.assertEqual(meta["iat"], 1_700_000_000)
        self.assertEqual(meta["exp"], 1_700_003_600)

        verified = manager.verify_session_token(token, now_ts=1_700_000_100)
        self.assertEqual(verified["sub"], "admin")
        self.assertEqual(verified["ver"], 1)
        self.assertEqual(verified["ttl_remaining"], 3500)

        # Second call -> 409 ConflictError PASSWORD_ALREADY_CONFIGURED, original password intact
        with self.assertRaises(ConflictError) as ctx_conflict:
            manager.setup_initial_password("AnotherAdmin#9999", now_ts=1_700_000_200)
        self.assertEqual(ctx_conflict.exception.http_status, 409)
        self.assertEqual(ctx_conflict.exception.code, "PASSWORD_ALREADY_CONFIGURED")
        self.assertTrue(manager.verify_password("FirstAdmin#2026"))
        self.assertFalse(manager.verify_password("AnotherAdmin#9999"))
        self.assertEqual(manager.verify_session_token(token, now_ts=1_700_000_200)["ver"], 1)

    def test_session_token_validation_expiry_tampering_and_secret_rotation(self) -> None:
        manager = self._make_manager(session_ttl=600)
        manager.set_password("CorrectHorseBattery")
        token, _ = manager.login("CorrectHorseBattery", now_ts=1_000)

        # Valid token
        verified = manager.verify_session_token(token, now_ts=1_250)
        self.assertEqual(verified["sub"], "admin")
        self.assertEqual(verified["iat"], 1_000)
        self.assertEqual(verified["exp"], 1_600)
        self.assertEqual(verified["ver"], 1)
        self.assertEqual(verified["ttl_remaining"], 350)

        # Expired at boundary now_ts == exp and after exp
        for ts in (1_600, 1_601):
            with self.subTest(now_ts=ts):
                with self.assertRaises(UnauthorizedError) as ctx_exp:
                    manager.verify_session_token(token, now_ts=ts)
                self.assertEqual(ctx_exp.exception.http_status, 401)
                self.assertEqual(ctx_exp.exception.code, "SESSION_EXPIRED")

        # Empty or malformed tokens
        for bad_token in (None, "", "   ", "notadot", "a.b.c", ".sig", "payload.", "bad!chars.sig"):
            with self.subTest(bad_token=bad_token):
                with self.assertRaises(UnauthorizedError) as ctx_bad:
                    manager.verify_session_token(bad_token, now_ts=1_200)
                self.assertEqual(ctx_bad.exception.http_status, 401)
                self.assertEqual(ctx_bad.exception.code, "UNAUTHORIZED")

        # Tampered payload with original signature
        payload_b64, sig_b64 = token.split(".")
        tampered_payload = json.loads(
            base64.urlsafe_b64decode(payload_b64 + "=" * (-len(payload_b64) % 4)).decode("utf-8")
        )
        tampered_payload["exp"] = 9_999_999
        tampered_b64 = (
            base64.urlsafe_b64encode(
                json.dumps(tampered_payload, separators=(",", ":")).encode("utf-8")
            )
            .rstrip(b"=")
            .decode("ascii")
        )
        with self.assertRaises(UnauthorizedError) as ctx_payload:
            manager.verify_session_token(f"{tampered_b64}.{sig_b64}", now_ts=1_200)
        self.assertEqual(ctx_payload.exception.code, "UNAUTHORIZED")

        # Tampered signature
        flipped_char = "A" if sig_b64[0] != "A" else "B"
        tampered_sig = flipped_char + sig_b64[1:]
        with self.assertRaises(UnauthorizedError) as ctx_sig:
            manager.verify_session_token(f"{payload_b64}.{tampered_sig}", now_ts=1_200)
        self.assertEqual(ctx_sig.exception.code, "UNAUTHORIZED")

        # Secret rotation invalidates existing tokens
        self.secret_path.write_text("0" * 64 + "\n", encoding="utf-8")
        with self.assertRaises(UnauthorizedError) as ctx_rot:
            manager.verify_session_token(token, now_ts=1_200)
        self.assertEqual(ctx_rot.exception.code, "UNAUTHORIZED")

    def test_change_password_validation_and_session_invalidation(self) -> None:
        manager = self._make_manager(session_ttl=3600)
        manager.set_password("OldPassword1")
        first_record = json.loads(self.auth_path.read_text(encoding="utf-8"))
        old_token, _ = manager.login("OldPassword1", now_ts=2_000)

        # Wrong current password -> 401 INVALID_PASSWORD
        with self.assertRaises(UnauthorizedError) as ctx_wrong:
            manager.change_password("WrongCurrent", "NewPassword2")
        self.assertEqual(ctx_wrong.exception.http_status, 401)
        self.assertEqual(ctx_wrong.exception.code, "INVALID_PASSWORD")
        # Old token must remain valid after failed attempt
        self.assertEqual(manager.verify_session_token(old_token, now_ts=2_100)["ver"], 1)

        # Too short new password -> 400 BadRequestError
        with self.assertRaises(BadRequestError) as ctx_short:
            manager.change_password("OldPassword1", "123")
        self.assertEqual(ctx_short.exception.http_status, 400)

        # Too long new password -> 400 BadRequestError
        with self.assertRaises(BadRequestError) as ctx_long:
            manager.change_password("OldPassword1", "x" * (MAX_PASSWORD_LENGTH + 1))
        self.assertEqual(ctx_long.exception.http_status, 400)

        # Non-string new password -> 400 BadRequestError
        with self.assertRaises(BadRequestError):
            manager.set_password(12345)  # type: ignore[arg-type]

        # Successful password change increments session_version and invalidates old token
        manager.change_password("OldPassword1", "NewPassword2")
        second_record = json.loads(self.auth_path.read_text(encoding="utf-8"))
        self.assertEqual(second_record["session_version"], 2)
        self.assertNotEqual(second_record["salt"], first_record["salt"])
        self.assertNotEqual(second_record["hash"], first_record["hash"])

        self.assertFalse(manager.verify_password("OldPassword1"))
        self.assertTrue(manager.verify_password("NewPassword2"))

        with self.assertRaises(UnauthorizedError) as ctx_old_sess:
            manager.verify_session_token(old_token, now_ts=2_100)
        self.assertEqual(ctx_old_sess.exception.http_status, 401)
        self.assertEqual(ctx_old_sess.exception.code, "SESSION_EXPIRED")

        new_token, new_meta = manager.login("NewPassword2", now_ts=2_100)
        self.assertEqual(new_meta["ver"], 2)
        verified_new = manager.verify_session_token(new_token, now_ts=2_200)
        self.assertEqual(verified_new["ver"], 2)

    def test_cookie_builders_and_header_parser(self) -> None:
        manager = self._make_manager(session_ttl=7200)

        set_cookie = manager.build_session_cookie("abc.def")
        self.assertEqual(
            set_cookie,
            f"{SESSION_COOKIE_NAME}=abc.def; Path=/; HttpOnly; SameSite=Strict; Max-Age=7200",
        )

        logout_cookie = manager.build_logout_cookie()
        self.assertEqual(
            logout_cookie,
            f"{SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0",
        )

        self.assertIsNone(manager.extract_session_token_from_cookie_header(None))
        self.assertIsNone(manager.extract_session_token_from_cookie_header(""))
        self.assertIsNone(manager.extract_session_token_from_cookie_header("theme=dark; lang=ru"))
        self.assertEqual(
            manager.extract_session_token_from_cookie_header(
                f"theme=dark; {SESSION_COOKIE_NAME}=tok123.sig456; lang=ru"
            ),
            "tok123.sig456",
        )
        self.assertEqual(
            manager.extract_session_token_from_cookie_header(
                f'broken_part; weird:key=1; other_{SESSION_COOKIE_NAME}=no; {SESSION_COOKIE_NAME}="quoted.tok"'
            ),
            "quoted.tok",
        )
        self.assertEqual(
            manager.extract_session_token_from_cookie_header(
                f"{SESSION_COOKIE_NAME}=; {SESSION_COOKIE_NAME}=second.tok"
            ),
            "second.tok",
        )
        self.assertIsNone(
            manager.extract_session_token_from_cookie_header(f'{SESSION_COOKIE_NAME}=""')
        )

    def test_cli_init_and_set_password_stdin_never_leak_secrets(self) -> None:
        initial_pw = "InitCliPass!99"
        self.initial_password_path.write_text(f"{initial_pw}\n", encoding="utf-8")

        stdout_init = io.StringIO()
        stderr_init = io.StringIO()
        with redirect_stdout(stdout_init), redirect_stderr(stderr_init):
            exit_code = main(
                [
                    "--auth-path",
                    str(self.auth_path),
                    "--secret-path",
                    str(self.secret_path),
                    "--initial-password-path",
                    str(self.initial_password_path),
                    "--init",
                ]
            )
        self.assertEqual(exit_code, 0)
        self.assertEqual(stderr_init.getvalue(), "")
        secret_value = self.secret_path.read_text(encoding="utf-8").strip()
        self.assertNotIn(initial_pw, stdout_init.getvalue())
        self.assertNotIn(secret_value, stdout_init.getvalue())
        init_payload = json.loads(stdout_init.getvalue())
        self.assertEqual(
            init_payload,
            {
                "secret_created": True,
                "auth_initialized": True,
                "password_configured": True,
            },
        )

        # Update password via --set-password-stdin
        new_pw = "StdinUpdatedPass#42"
        stdout_set = io.StringIO()
        stderr_set = io.StringIO()
        with (
            patch("sys.stdin", io.StringIO(f"{new_pw}\n")),
            redirect_stdout(stdout_set),
            redirect_stderr(stderr_set),
        ):
            exit_code_set = main(
                [
                    "--auth-path",
                    str(self.auth_path),
                    "--secret-path",
                    str(self.secret_path),
                    "--initial-password-path",
                    str(self.initial_password_path),
                    "--set-password-stdin",
                ]
            )
        self.assertEqual(exit_code_set, 0)
        self.assertEqual(stderr_set.getvalue(), "")
        self.assertNotIn(new_pw, stdout_set.getvalue())
        self.assertNotIn(secret_value, stdout_set.getvalue())

        manager = AuthManager(
            auth_path=self.auth_path,
            secret_path=self.secret_path,
            initial_password_path=self.initial_password_path,
        )
        self.assertFalse(manager.verify_password(initial_pw))
        self.assertTrue(manager.verify_password(new_pw))
        self.assertEqual(json.loads(self.auth_path.read_text(encoding="utf-8"))["session_version"], 2)

        # Update password via --set-password
        direct_pw = "DirectArgPass#77"
        stdout_direct = io.StringIO()
        stderr_direct = io.StringIO()
        with redirect_stdout(stdout_direct), redirect_stderr(stderr_direct):
            exit_code_direct = main(
                [
                    "--auth-path",
                    str(self.auth_path),
                    "--secret-path",
                    str(self.secret_path),
                    "--initial-password-path",
                    str(self.initial_password_path),
                    "--set-password",
                    direct_pw,
                ]
            )
        self.assertEqual(exit_code_direct, 0)
        self.assertEqual(stderr_direct.getvalue(), "")
        self.assertNotIn(direct_pw, stdout_direct.getvalue())
        self.assertNotIn(secret_value, stdout_direct.getvalue())
        self.assertTrue(manager.verify_password(direct_pw))
        self.assertFalse(manager.verify_password(new_pw))
        self.assertEqual(json.loads(self.auth_path.read_text(encoding="utf-8"))["session_version"], 3)

        # Short password via CLI returns exit code 1 and does not print password
        stdout_err = io.StringIO()
        stderr_err = io.StringIO()
        with (
            patch("sys.stdin", io.StringIO("ab\n")),
            redirect_stdout(stdout_err),
            redirect_stderr(stderr_err),
        ):
            exit_code_err = main(
                [
                    "--auth-path",
                    str(self.auth_path),
                    "--secret-path",
                    str(self.secret_path),
                    "--set-password-stdin",
                ]
            )
        self.assertEqual(exit_code_err, 1)
        self.assertEqual(stdout_err.getvalue(), "")
        self.assertNotIn("ab", stderr_err.getvalue())
        self.assertTrue(bool(stderr_err.getvalue().strip()))


if __name__ == "__main__":
    unittest.main()
