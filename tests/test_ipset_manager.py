"""Unit tests for `mynet.ipset_manager` (mocked Docker CLI and HTTP responses)."""

from __future__ import annotations

import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from mynet.constants import (
    DEFAULT_DYNAMIC_IPSET_TTL,
    IPSET_MIN_MAXELEM,
    IPSET_PREFIX,
    IPSET_TMP_PREFIX,
    BadRequestError,
    MyNetError,
)
from mynet.docker_amnezia import AmneziaDockerClient, CommandResult
from mynet.env import EnvConfig
from mynet.ipset_manager import (
    IPSetManager,
    IPSetRuntimeStatus,
    default_url_fetcher,
    parse_ipset_list_headers,
    render_ipset_restore_script,
)


class _FakeResponse:
    """Minimal context-manager HTTP response mock for `urllib.request.urlopen`."""

    def __init__(
        self,
        chunks: list[bytes],
        *,
        headers: dict[str, str] | None = None,
        final_url: str = "https://example.invalid/list.txt",
    ) -> None:
        self._chunks = list(chunks)
        self.headers = headers or {}
        self._final_url = final_url
        self.read_calls = 0

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> bool:
        return False

    def geturl(self) -> str:
        return self._final_url

    def read(self, size: int = -1) -> bytes:
        self.read_calls += 1
        if not self._chunks:
            return b""
        chunk = self._chunks.pop(0)
        if size > 0 and len(chunk) > size:
            self._chunks.insert(0, chunk[size:])
            return chunk[:size]
        return chunk


class _RecordingDockerRunner:
    """Fake Docker command runner that records commands and `stdin` payloads."""

    def __init__(
        self,
        *,
        ipset_installed: bool = True,
        existing_ipsets: list[str] | None = None,
        fail_restore: bool = False,
        fail_destroy_names: set[str] | None = None,
        list_t_output: str = "",
        single_list_t_outputs: dict[str, str] | None = None,
        fail_create_once_names: set[str] | None = None,
        fail_flush_names: set[str] | None = None,
        fail_flush_errors: dict[str, tuple[str, str]] | None = None,
    ) -> None:
        self.ipset_installed = ipset_installed
        self.existing_ipsets = list(existing_ipsets or [])
        self.fail_restore = fail_restore
        self.fail_destroy_names = set(fail_destroy_names or set())
        self.list_t_output = list_t_output
        self.single_list_t_outputs = dict(single_list_t_outputs or {})
        self.fail_create_once_names = set(fail_create_once_names or set())
        self.fail_flush_names = set(fail_flush_names or set())
        self.fail_flush_errors = dict(fail_flush_errors or {})
        self.calls: list[tuple[list[str], float, str | None]] = []

    def __call__(
        self,
        cmd: list[str],
        timeout: float = 15.0,
        *,
        input_text: str | None = None,
    ) -> CommandResult:
        cmd_list = [str(part) for part in cmd]
        self.calls.append((cmd_list, timeout, input_text))

        # `docker exec [-i] <container> <args...>`
        if len(cmd_list) >= 4 and cmd_list[0] == "docker" and cmd_list[1] == "exec":
            args_idx = 4 if cmd_list[2] == "-i" else 3
            inner = cmd_list[args_idx:]

            if inner[:2] == ["sh", "-c"] and "command -v ipset" in inner[2]:
                return CommandResult(0 if self.ipset_installed else 1, "", "")
            if inner[:3] == ["apk", "add", "--no-cache"] and "ipset" in inner:
                self.ipset_installed = True
                return CommandResult(0, "OK", "")
            if inner == ["ipset", "list", "-n"]:
                stdout = "\n".join(self.existing_ipsets) + ("\n" if self.existing_ipsets else "")
                return CommandResult(0, stdout, "")
            if inner == ["ipset", "list", "-t"]:
                return CommandResult(0, self.list_t_output, "")
            if len(inner) == 4 and inner[:2] == ["ipset", "list"] and inner[3] == "-t":
                target = inner[2]
                if target in self.single_list_t_outputs:
                    return CommandResult(0, self.single_list_t_outputs[target], "")
                return CommandResult(0, self.list_t_output, "")
            if len(inner) >= 3 and inner[:2] == ["ipset", "create"]:
                target = inner[2]
                if target in self.fail_create_once_names:
                    self.fail_create_once_names.remove(target)
                    return CommandResult(
                        1,
                        "",
                        "ipset v7: Set cannot be created: set with the same name already exists (different timeout)",
                    )
                if target not in self.existing_ipsets:
                    self.existing_ipsets.append(target)
                return CommandResult(0, "", "")
            if len(inner) == 3 and inner[:2] == ["ipset", "flush"]:
                target = inner[2]
                if target in self.fail_flush_errors:
                    out_msg, err_msg = self.fail_flush_errors[target]
                    return CommandResult(1, out_msg, err_msg)
                if target in self.fail_flush_names:
                    return CommandResult(1, "", "ipset v7: The set with the given name does not exist")
                return CommandResult(0, "", "")
            if len(inner) == 3 and inner[:2] == ["ipset", "destroy"]:
                target = inner[2]
                if target in self.fail_destroy_names:
                    return CommandResult(1, "", "ipset v7: Set cannot be destroyed: it is in use")
                if target in self.existing_ipsets:
                    self.existing_ipsets.remove(target)
                    return CommandResult(0, "", "")
                return CommandResult(1, "", "The set with the given name does not exist")
            if inner == ["ipset", "restore", "-exist"]:
                if self.fail_restore:
                    return CommandResult(1, "", "Error in line 1: Hash is full")
                return CommandResult(0, "", "")

        return CommandResult(0, "", "")


class TestRenderIpsetRestoreScript(unittest.TestCase):
    def test_basic_entries_and_min_maxelem(self) -> None:
        script, maxelem = render_ipset_restore_script(
            "set_services",
            ["198.51.100.0/24", "203.0.113.42"],
        )
        self.assertEqual(maxelem, IPSET_MIN_MAXELEM)
        expected_lines = [
            f"create {IPSET_PREFIX}set_services hash:net family inet maxelem 262144 -exist",
            f"create {IPSET_TMP_PREFIX}set_services hash:net family inet maxelem 262144",
            f"add {IPSET_TMP_PREFIX}set_services 198.51.100.0/24 -exist",
            f"add {IPSET_TMP_PREFIX}set_services 203.0.113.42 -exist",
            f"swap {IPSET_TMP_PREFIX}set_services {IPSET_PREFIX}set_services",
            f"destroy {IPSET_TMP_PREFIX}set_services",
        ]
        self.assertEqual(script, "\n".join(expected_lines) + "\n")

    def test_empty_entries_creates_empty_swapped_set(self) -> None:
        script, maxelem = render_ipset_restore_script("empty_set", [])
        self.assertEqual(maxelem, IPSET_MIN_MAXELEM)
        lines = script.strip().splitlines()
        self.assertEqual(
            lines,
            [
                "create mynet_empty_set hash:net family inet maxelem 262144 -exist",
                "create mynet_tmp_empty_set hash:net family inet maxelem 262144",
                "swap mynet_tmp_empty_set mynet_empty_set",
                "destroy mynet_tmp_empty_set",
            ],
        )

    def test_dynamic_maxelem_above_threshold(self) -> None:
        entries = [f"10.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}" for i in range(200_001)]
        script, maxelem = render_ipset_restore_script("big_list", entries)
        # ceil(200001 * 1.5) == 300002
        self.assertEqual(maxelem, 300_002)
        first_line = script.splitlines()[0]
        self.assertIn("maxelem 300002 -exist", first_line)
        second_line = script.splitlines()[1]
        self.assertIn("maxelem 300002", second_line)

    def test_explicit_maxelem_takes_maximum_with_required(self) -> None:
        _, resolved_high = render_ipset_restore_script("set_a", ["1.1.1.1"], maxelem=500_000)
        self.assertEqual(resolved_high, 500_000)

        _, resolved_low = render_ipset_restore_script("set_a", ["1.1.1.1"], maxelem=100)
        self.assertEqual(resolved_low, IPSET_MIN_MAXELEM)

    def test_rejects_invalid_ipset_id_longer_than_20_chars(self) -> None:
        with self.assertRaises(BadRequestError) as ctx:
            render_ipset_restore_script("a" * 21, ["1.1.1.1"])
        self.assertEqual(ctx.exception.code, "INVALID_IPSET_ID")

        with self.assertRaises(BadRequestError):
            render_ipset_restore_script("Bad-Name", ["1.1.1.1"])

        # Boundary: exactly 20 chars is valid (len("mynet_tmp_" + 20) == 30 <= 31).
        script, _ = render_ipset_restore_script("a" * 20, [])
        self.assertIn(f"mynet_tmp_{'a' * 20}", script)


class TestDefaultUrlFetcher(unittest.TestCase):
    def test_rejects_non_http_schemes(self) -> None:
        for bad_url in (
            "file:///etc/passwd",
            "ftp://example.invalid/list.txt",
            "javascript:alert(1)",
            "",
            "http://",
        ):
            with self.subTest(url=bad_url):
                with self.assertRaises(ValueError):
                    default_url_fetcher(bad_url, timeout=5.0, max_bytes=1024)

    def test_sends_user_agent_and_timeout_and_decodes_utf8(self) -> None:
        fake_resp = _FakeResponse([b"198.51.100.1\n", b"203.0.113.0/24\n"])
        captured_requests: list[tuple[object, float]] = []

        def fake_urlopen(req: object, timeout: float = 0.0) -> _FakeResponse:
            captured_requests.append((req, timeout))
            return fake_resp

        with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
            text = default_url_fetcher(
                "https://example.invalid/list.txt",
                timeout=12.5,
                max_bytes=1024,
            )

        self.assertEqual(text, "198.51.100.1\n203.0.113.0/24\n")
        self.assertEqual(len(captured_requests), 1)
        req_obj, used_timeout = captured_requests[0]
        self.assertEqual(used_timeout, 12.5)
        self.assertEqual(req_obj.get_header("User-agent"), "MyNet-IPSet-Updater/1.0")

    def test_rejects_content_length_exceeding_limit_without_reading_body(self) -> None:
        fake_resp = _FakeResponse(
            [b"x" * 2000],
            headers={"Content-Length": "2048"},
        )
        with mock.patch("urllib.request.urlopen", return_value=fake_resp):
            with self.assertRaises(ValueError) as ctx:
                default_url_fetcher(
                    "https://example.invalid/huge.txt",
                    timeout=10.0,
                    max_bytes=1024,
                )
        self.assertIn("IPSET_MAX_RESPONSE_MB", str(ctx.exception))
        self.assertEqual(fake_resp.read_calls, 0)

    def test_rejects_streaming_response_exceeding_limit_without_content_length(self) -> None:
        # Three 50-byte chunks = 150 bytes > 100 max_bytes, no Content-Length header.
        fake_resp = _FakeResponse([b"a" * 50, b"b" * 50, b"c" * 50, b"d" * 50])
        with mock.patch("urllib.request.urlopen", return_value=fake_resp):
            with self.assertRaises(ValueError) as ctx:
                default_url_fetcher(
                    "https://example.invalid/stream.txt",
                    timeout=10.0,
                    max_bytes=100,
                )
        self.assertIn("IPSET_MAX_RESPONSE_MB", str(ctx.exception))
        # Must abort immediately once 101st byte is seen, never draining chunk 4.
        self.assertLessEqual(fake_resp.read_calls, 3)

    def test_exact_max_bytes_succeeds(self) -> None:
        payload = b"1.1.1.1\n" * 10  # 80 bytes
        fake_resp = _FakeResponse([payload[:40], payload[40:]])
        with mock.patch("urllib.request.urlopen", return_value=fake_resp):
            text = default_url_fetcher(
                "https://example.invalid/exact.txt",
                timeout=5.0,
                max_bytes=80,
            )
        self.assertEqual(text, payload.decode("utf-8"))

    def test_rejects_redirect_to_disallowed_scheme(self) -> None:
        fake_resp = _FakeResponse(
            [b"1.1.1.1\n"],
            final_url="file:///etc/passwd",
        )
        with mock.patch("urllib.request.urlopen", return_value=fake_resp):
            with self.assertRaises(ValueError):
                default_url_fetcher(
                    "https://example.invalid/redir",
                    timeout=5.0,
                    max_bytes=1024,
                )

    def test_propagates_timeout_error(self) -> None:
        with mock.patch("urllib.request.urlopen", side_effect=TimeoutError("timed out")):
            with self.assertRaises(TimeoutError):
                default_url_fetcher(
                    "https://example.invalid/slow.txt",
                    timeout=1.0,
                    max_bytes=1024,
                )


class TestIPSetManager(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.ipsets_dir = Path(self._tmpdir.name) / "ipsets"
        self.runner = _RecordingDockerRunner(ipset_installed=True)
        self.docker = AmneziaDockerClient(runner=self.runner)
        self.env = EnvConfig(ipset_fetch_timeout=15, ipset_max_response_mb=2)

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def test_sync_ipset_fetches_urls_merges_manual_writes_zone_and_swaps_kernel(self) -> None:
        fetch_calls: list[tuple[str, float, int]] = []

        def fake_fetcher(url: str, timeout: float, max_bytes: int) -> str:
            fetch_calls.append((url, timeout, max_bytes))
            if url.endswith("a.txt"):
                return (
                    "# Header comment\n"
                    "\n"
                    "198.51.100.5/24 # normalize host bits\n"
                    "2001:db8::/32\n"
                    "203.0.113.10\n"
                    "invalid-garbage-line\n"
                )
            return "203.0.113.10\n192.0.2.1\n::1\n"

        manager = IPSetManager(
            self.docker,
            ipsets_dir=self.ipsets_dir,
            env=self.env,
            fetcher=fake_fetcher,
        )
        cfg = {
            "id": "set_services",
            "name": "Сервисы",
            "urls": [
                "https://example.invalid/a.txt",
                "https://example.invalid/b.txt",
            ],
            "manual_entries": [
                "203.0.113.10",  # duplicate of URL entry
                "198.51.100.99",
                "2001:db8::1",
            ],
        }

        status = manager.sync_ipset("amnezia-awg2", cfg)

        # Verify fetcher parameters from EnvConfig
        self.assertEqual(
            fetch_calls,
            [
                ("https://example.invalid/a.txt", 15.0, 2 * 1024 * 1024),
                ("https://example.invalid/b.txt", 15.0, 2 * 1024 * 1024),
            ],
        )

        # Verify returned runtime status
        self.assertIsInstance(status, IPSetRuntimeStatus)
        self.assertEqual(status.ipset_id, "set_services")
        self.assertEqual(status.entry_count, 4)
        self.assertIsNone(status.last_error)
        self.assertIsNotNone(status.last_update_at)
        self.assertEqual(status.maxelem, IPSET_MIN_MAXELEM)

        # Verify `.zone` and `.urls.cache` files
        zone_content = (self.ipsets_dir / "set_services.zone").read_text(encoding="utf-8")
        self.assertEqual(
            zone_content,
            "198.51.100.0/24\n203.0.113.10\n192.0.2.1\n198.51.100.99\n",
        )
        urls_cache_content = (self.ipsets_dir / "set_services.urls.cache").read_text(
            encoding="utf-8"
        )
        self.assertEqual(
            urls_cache_content,
            "198.51.100.0/24\n203.0.113.10\n192.0.2.1\n",
        )

        # Verify `status.json` persisted cleanly
        saved_status = json.loads((self.ipsets_dir / "status.json").read_text(encoding="utf-8"))
        self.assertIn("set_services", saved_status)
        self.assertEqual(saved_status["set_services"]["entry_count"], 4)
        self.assertIsNone(saved_status["set_services"]["last_error"])
        self.assertEqual(saved_status["set_services"]["maxelem"], IPSET_MIN_MAXELEM)

        # Verify Docker commands: ensure_ipset_installed -> destroy tmp -> restore -exist with stdin
        restore_calls = [
            (cmd, timeout, stdin)
            for cmd, timeout, stdin in self.runner.calls
            if cmd[-3:] == ["ipset", "restore", "-exist"]
        ]
        self.assertEqual(len(restore_calls), 1)
        restore_cmd, restore_timeout, restore_stdin = restore_calls[0]
        self.assertEqual(restore_cmd, ["docker", "exec", "-i", "amnezia-awg2", "ipset", "restore", "-exist"])
        self.assertEqual(restore_timeout, 60.0)
        assert restore_stdin is not None
        self.assertIn("create mynet_set_services hash:net family inet maxelem 262144 -exist", restore_stdin)
        self.assertIn("add mynet_tmp_set_services 198.51.100.0/24 -exist", restore_stdin)
        self.assertIn("add mynet_tmp_set_services 198.51.100.99 -exist", restore_stdin)
        self.assertIn("swap mynet_tmp_set_services mynet_set_services", restore_stdin)
        self.assertIn("destroy mynet_tmp_set_services", restore_stdin)

        destroy_tmp_calls = [
            cmd for cmd, _, _ in self.runner.calls
            if cmd[-3:] == ["ipset", "destroy", "mynet_tmp_set_services"]
        ]
        self.assertEqual(len(destroy_tmp_calls), 1)

    def test_resilience_url_failure_keeps_previous_cache_applies_manual_and_keeps_last_update_at(self) -> None:
        fail_now = False

        def flaky_fetcher(url: str, timeout: float, max_bytes: int) -> str:
            if fail_now:
                raise TimeoutError("connection timed out")
            return "198.51.100.1\n198.51.100.2\n"

        manager = IPSetManager(
            self.docker,
            ipsets_dir=self.ipsets_dir,
            env=self.env,
            fetcher=flaky_fetcher,
        )
        cfg = {
            "id": "set_flaky",
            "name": "Flaky",
            "urls": ["https://example.invalid/flaky.txt"],
            "manual_entries": ["203.0.113.1"],
        }

        with mock.patch("mynet.ipset_manager._utc_now_iso", return_value="2026-01-15T10:00:00Z"):
            first = manager.sync_ipset("amnezia-awg2", cfg)
        self.assertEqual(first.entry_count, 3)
        self.assertEqual(first.last_update_at, "2026-01-15T10:00:00Z")
        self.assertIsNone(first.last_error)

        # Second sync: URL fails, manual entries changed!
        fail_now = True
        updated_cfg = {
            "id": "set_flaky",
            "name": "Flaky",
            "urls": ["https://example.invalid/flaky.txt"],
            "manual_entries": ["203.0.113.1", "203.0.113.2"],
        }
        with mock.patch("mynet.ipset_manager._utc_now_iso", return_value="2026-01-15T16:00:00Z"):
            second = manager.sync_ipset("amnezia-awg2", updated_cfg)

        # Previous URL cache (2 entries) + updated manual_entries (2 entries) == 4 entries
        self.assertEqual(second.entry_count, 4)
        self.assertEqual(second.last_update_at, "2026-01-15T10:00:00Z")
        self.assertIsNotNone(second.last_error)
        assert second.last_error is not None
        self.assertIn("connection timed out", second.last_error)

        zone_lines = (self.ipsets_dir / "set_flaky.zone").read_text(encoding="utf-8").splitlines()
        self.assertEqual(
            zone_lines,
            ["198.51.100.1", "198.51.100.2", "203.0.113.1", "203.0.113.2"],
        )
        # `.urls.cache` preserved intact
        cache_lines = (
            self.ipsets_dir / "set_flaky.urls.cache"
        ).read_text(encoding="utf-8").splitlines()
        self.assertEqual(cache_lines, ["198.51.100.1", "198.51.100.2"])

    def test_resilience_first_fetch_failure_creates_empty_set_without_raising(self) -> None:
        def always_fail(url: str, timeout: float, max_bytes: int) -> str:
            raise OSError("DNS lookup failed")

        manager = IPSetManager(
            self.docker,
            ipsets_dir=self.ipsets_dir,
            env=self.env,
            fetcher=always_fail,
        )
        cfg = {
            "id": "set_down",
            "name": "Down URL",
            "urls": ["https://unreachable.invalid/list.txt"],
            "manual_entries": [],
        }

        status = manager.sync_ipset("amnezia-awg2", cfg)
        self.assertEqual(status.entry_count, 0)
        self.assertIsNotNone(status.last_error)
        assert status.last_error is not None
        self.assertIn("DNS lookup failed", status.last_error)

        # `.zone` created empty, `.urls.cache` not written
        self.assertEqual((self.ipsets_dir / "set_down.zone").read_text(encoding="utf-8"), "")
        self.assertFalse((self.ipsets_dir / "set_down.urls.cache").exists())

        # Kernel ipset restore still executed with empty set
        restore_calls = [
            stdin for cmd, _, stdin in self.runner.calls
            if cmd[-3:] == ["ipset", "restore", "-exist"]
        ]
        self.assertEqual(len(restore_calls), 1)
        assert restore_calls[0] is not None
        self.assertIn("create mynet_set_down hash:net family inet maxelem 262144 -exist", restore_calls[0])
        self.assertNotIn("add mynet_tmp_set_down", restore_calls[0])

    def test_partial_url_failure_uses_successful_entries_and_records_error(self) -> None:
        def partial_fetcher(url: str, timeout: float, max_bytes: int) -> str:
            if "good" in url:
                return "198.51.100.10\n"
            raise RuntimeError("HTTP 503")

        manager = IPSetManager(
            self.docker,
            ipsets_dir=self.ipsets_dir,
            env=self.env,
            fetcher=partial_fetcher,
        )
        cfg = {
            "id": "set_partial",
            "name": "Partial",
            "urls": ["https://example.invalid/good.txt", "https://example.invalid/bad.txt"],
            "manual_entries": ["203.0.113.5"],
        }

        status = manager.sync_ipset("amnezia-awg2", cfg)
        self.assertEqual(status.entry_count, 2)
        self.assertIsNotNone(status.last_error)
        assert status.last_error is not None
        self.assertIn("HTTP 503", status.last_error)
        self.assertEqual(
            (self.ipsets_dir / "set_partial.zone").read_text(encoding="utf-8").splitlines(),
            ["198.51.100.10", "203.0.113.5"],
        )

    def test_partial_url_failure_with_zero_new_entries_falls_back_to_previous_cache(self) -> None:
        mode = "initial"

        def fetcher(url: str, timeout: float, max_bytes: int) -> str:
            if mode == "initial":
                return "198.51.100.1\n" if "u1" in url else "198.51.100.2\n"
            if "u1" in url:
                return "# empty comment only\n"
            raise RuntimeError("HTTP 500")

        manager = IPSetManager(
            self.docker,
            ipsets_dir=self.ipsets_dir,
            env=self.env,
            fetcher=fetcher,
        )
        cfg = {
            "id": "set_partial0",
            "name": "Partial Zero",
            "urls": ["https://example.invalid/u1.txt", "https://example.invalid/u2.txt"],
            "manual_entries": [],
        }

        first = manager.sync_ipset("amnezia-awg2", cfg)
        self.assertEqual(first.entry_count, 2)

        mode = "partial_empty"
        second = manager.sync_ipset("amnezia-awg2", cfg)
        self.assertEqual(second.entry_count, 2)
        self.assertIsNotNone(second.last_error)
        assert second.last_error is not None
        self.assertIn("HTTP 500", second.last_error)

    def test_manual_only_ipset_removes_stale_urls_cache(self) -> None:
        manager = IPSetManager(
            self.docker,
            ipsets_dir=self.ipsets_dir,
            env=self.env,
            fetcher=lambda u, t, m: "198.51.100.1\n",
        )
        manager.sync_ipset(
            "amnezia-awg2",
            {
                "id": "set_manual",
                "name": "Manual",
                "urls": ["https://example.invalid/list.txt"],
                "manual_entries": ["203.0.113.9"],
            },
        )
        self.assertTrue((self.ipsets_dir / "set_manual.urls.cache").exists())

        status = manager.sync_ipset(
            "amnezia-awg2",
            {
                "id": "set_manual",
                "name": "Manual",
                "urls": [],
                "manual_entries": ["203.0.113.9"],
            },
        )
        self.assertFalse((self.ipsets_dir / "set_manual.urls.cache").exists())
        self.assertEqual(status.entry_count, 1)
        self.assertIsNone(status.last_error)

    def test_ensure_all_ipsets_installs_once_uses_cache_and_fetches_missing(self) -> None:
        self.runner.ipset_installed = False
        fetched_urls: list[str] = []

        def tracking_fetcher(url: str, timeout: float, max_bytes: int) -> str:
            fetched_urls.append(url)
            return "198.51.100.77\n"

        manager = IPSetManager(
            self.docker,
            ipsets_dir=self.ipsets_dir,
            env=self.env,
            fetcher=tracking_fetcher,
        )

        # Pre-populate cache for set_cached
        self.ipsets_dir.mkdir(parents=True, exist_ok=True)
        (self.ipsets_dir / "set_cached.urls.cache").write_text(
            "203.0.113.50\n",
            encoding="utf-8",
        )

        ipsets_cfg = [
            {
                "id": "set_cached",
                "name": "Cached",
                "urls": ["https://example.invalid/cached.txt"],
                "manual_entries": ["203.0.113.51"],
            },
            {
                "id": "set_missing",
                "name": "Missing",
                "urls": ["https://example.invalid/missing.txt"],
                "manual_entries": [],
            },
        ]

        results = manager.ensure_all_ipsets("amnezia-awg2", ipsets_cfg, fetch_missing=True)

        # `command -v ipset` + `apk add --no-cache ipset` called only once
        probe_calls = [
            cmd for cmd, _, _ in self.runner.calls
            if "command -v ipset" in " ".join(cmd)
        ]
        apk_calls = [
            cmd for cmd, _, _ in self.runner.calls
            if "apk" in cmd
        ]
        self.assertEqual(len(probe_calls), 1)
        self.assertEqual(len(apk_calls), 1)

        # Only missing URL fetched; cached URL skipped
        self.assertEqual(fetched_urls, ["https://example.invalid/missing.txt"])
        self.assertEqual(results["set_cached"].entry_count, 2)
        self.assertEqual(results["set_missing"].entry_count, 1)

        # Second call reuses cache for BOTH without fetching anything
        fetched_urls.clear()
        self.runner.calls.clear()
        results_2 = manager.ensure_all_ipsets("amnezia-awg2", ipsets_cfg, fetch_missing=True)
        self.assertEqual(fetched_urls, [])
        self.assertEqual(results_2["set_cached"].entry_count, 2)
        self.assertEqual(results_2["set_missing"].entry_count, 1)

        probe_calls_2 = [
            cmd for cmd, _, _ in self.runner.calls
            if "command -v ipset" in " ".join(cmd)
        ]
        self.assertEqual(len(probe_calls_2), 1)

    def test_cleanup_unused_and_destroy_all_never_touch_foreign_sets(self) -> None:
        self.runner.existing_ipsets = [
            "mynet_keep",
            "mynet_stale",
            "mynet_tmp_leftover",
            "other_set",
            "amnezia_internal",
        ]
        manager = IPSetManager(self.docker, ipsets_dir=self.ipsets_dir, env=self.env)

        removed = manager.cleanup_unused_ipsets("amnezia-awg2", active_ipset_ids=["keep"])
        self.assertEqual(removed, ["mynet_stale", "mynet_tmp_leftover"])
        self.assertEqual(
            self.runner.existing_ipsets,
            ["mynet_keep", "other_set", "amnezia_internal"],
        )

        # Now destroy all mynet sets (uninstall)
        removed_all = manager.destroy_all_mynet_ipsets("amnezia-awg2")
        self.assertEqual(removed_all, ["mynet_keep"])
        self.assertEqual(self.runner.existing_ipsets, ["other_set", "amnezia_internal"])

    def test_enrich_ipsets_with_status_does_not_mutate_input_and_remove_ipset_files(self) -> None:
        manager = IPSetManager(
            self.docker,
            ipsets_dir=self.ipsets_dir,
            env=self.env,
            fetcher=lambda u, t, m: "198.51.100.1\n",
        )
        cfg_list = [
            {
                "id": "set_one",
                "name": "One",
                "urls": ["https://example.invalid/one.txt"],
                "manual_entries": [],
            },
            {
                "id": "set_unsynced",
                "name": "Unsynced",
                "urls": [],
                "manual_entries": ["203.0.113.1"],
            },
        ]
        snapshot = copy.deepcopy(cfg_list)

        manager.sync_ipset("amnezia-awg2", cfg_list[0])
        enriched = manager.enrich_ipsets_with_status(cfg_list)

        # Original list untouched
        self.assertEqual(cfg_list, snapshot)
        self.assertNotIn("entry_count", cfg_list[0])

        # Enriched copies include runtime status fields
        self.assertEqual(enriched[0]["entry_count"], 1)
        self.assertIsNotNone(enriched[0]["last_update_at"])
        self.assertIsNone(enriched[0]["last_error"])

        self.assertEqual(enriched[1]["entry_count"], 0)
        self.assertIsNone(enriched[1]["last_update_at"])
        self.assertIsNone(enriched[1]["last_error"])

        # Mutating returned deep copy does not affect original
        enriched[0]["urls"].append("https://mutated.invalid")
        self.assertEqual(cfg_list[0]["urls"], ["https://example.invalid/one.txt"])

        # Reload manager from disk -> preserves status.json
        reloaded = IPSetManager(self.docker, ipsets_dir=self.ipsets_dir, env=self.env)
        self.assertEqual(reloaded.get_status("set_one").entry_count, 1)
        self.assertIn("set_one", reloaded.get_all_statuses())

        # Remove files & status entry
        reloaded.remove_ipset_files("set_one")
        self.assertFalse((self.ipsets_dir / "set_one.zone").exists())
        self.assertFalse((self.ipsets_dir / "set_one.urls.cache").exists())
        self.assertEqual(reloaded.get_status("set_one").entry_count, 0)
        self.assertIsNone(reloaded.get_status("set_one").last_update_at)

        saved_after = json.loads((self.ipsets_dir / "status.json").read_text(encoding="utf-8"))
        self.assertNotIn("set_one", saved_after)

    def test_corrupted_status_json_recovers_gracefully(self) -> None:
        self.ipsets_dir.mkdir(parents=True, exist_ok=True)
        (self.ipsets_dir / "status.json").write_text("{not valid json", encoding="utf-8")

        manager = IPSetManager(self.docker, ipsets_dir=self.ipsets_dir, env=self.env)
        self.assertEqual(manager.get_all_statuses(), {})
        default_st = manager.get_status("missing")
        self.assertEqual(
            default_st.to_dict(),
            {
                "ipset_id": "missing",
                "last_update_at": None,
                "entry_count": 0,
                "last_error": None,
                "maxelem": IPSET_MIN_MAXELEM,
            },
        )

    def test_fetch_urls_false_falls_back_to_zone_and_preserves_last_error(self) -> None:
        self.ipsets_dir.mkdir(parents=True, exist_ok=True)
        (self.ipsets_dir / "set_zone_only.zone").write_text(
            "198.51.100.42\n",
            encoding="utf-8",
        )
        (self.ipsets_dir / "status.json").write_text(
            json.dumps(
                {
                    "set_zone_only": {
                        "last_update_at": "2026-01-10T08:00:00Z",
                        "entry_count": 1,
                        "last_error": "previous timeout",
                        "maxelem": IPSET_MIN_MAXELEM,
                    }
                }
            ),
            encoding="utf-8",
        )

        called = False

        def should_not_be_called(url: str, timeout: float, max_bytes: int) -> str:
            nonlocal called
            called = True
            return ""

        manager = IPSetManager(
            self.docker,
            ipsets_dir=self.ipsets_dir,
            env=self.env,
            fetcher=should_not_be_called,
        )
        status = manager.sync_ipset(
            "amnezia-awg2",
            {
                "id": "set_zone_only",
                "name": "Zone Fallback",
                "urls": ["https://example.invalid/z.txt"],
                "manual_entries": ["203.0.113.88"],
            },
            fetch_urls=False,
        )
        self.assertFalse(called)
        self.assertEqual(status.entry_count, 2)
        self.assertEqual(status.last_error, "previous timeout")
        self.assertEqual(status.last_update_at, "2026-01-10T08:00:00Z")

    def test_kernel_restore_failure_propagates_mynet_error(self) -> None:
        self.runner.fail_restore = True
        manager = IPSetManager(
            self.docker,
            ipsets_dir=self.ipsets_dir,
            env=self.env,
        )
        with self.assertRaises(MyNetError) as ctx:
            manager.sync_ipset(
                "amnezia-awg2",
                {"id": "set_err", "name": "Err", "urls": [], "manual_entries": ["1.1.1.1"]},
            )
        self.assertEqual(ctx.exception.code, "DOCKER_EXEC_FAILED")

    def test_sync_dynamic_ipset_creates_with_timeout_without_swap_or_fetch(self) -> None:
        fetch_called = False

        def forbidden_fetcher(url: str, timeout: float, max_bytes: int) -> str:
            nonlocal fetch_called
            fetch_called = True
            return "1.1.1.1\n"

        self.runner.single_list_t_outputs["mynet_dyn_yt"] = (
            "Name: mynet_dyn_yt\n"
            "Type: hash:net\n"
            "Header: family inet hashsize 1024 maxelem 262144 timeout 3600\n"
            "Number of entries: 17\n"
        )
        manager = IPSetManager(
            self.docker,
            ipsets_dir=self.ipsets_dir,
            env=self.env,
            fetcher=forbidden_fetcher,
        )
        cfg = {
            "id": "dyn_yt",
            "name": "YouTube Dynamic",
            "mode": "dynamic",
            "dynamic_ttl": 3600,
            "urls": ["https://example.invalid/should-not-fetch.txt"],
            "manual_entries": [],
        }

        status = manager.sync_ipset("amnezia-awg2", cfg, fetch_urls=True)

        self.assertFalse(fetch_called)
        self.assertEqual(status.ipset_id, "dyn_yt")
        self.assertEqual(status.entry_count, 17)
        self.assertIsNone(status.last_error)
        self.assertIsNotNone(status.last_update_at)
        self.assertEqual(status.maxelem, IPSET_MIN_MAXELEM)

        # No .zone file written and no `ipset restore` / `swap` called
        self.assertFalse((self.ipsets_dir / "dyn_yt.zone").exists())
        restore_calls = [cmd for cmd, _, _ in self.runner.calls if "restore" in cmd]
        self.assertEqual(restore_calls, [])

        create_calls = [cmd for cmd, _, _ in self.runner.calls if "create" in cmd]
        self.assertEqual(
            create_calls,
            [
                [
                    "docker",
                    "exec",
                    "amnezia-awg2",
                    "ipset",
                    "create",
                    "mynet_dyn_yt",
                    "hash:net",
                    "family",
                    "inet",
                    "maxelem",
                    str(IPSET_MIN_MAXELEM),
                    "timeout",
                    "3600",
                    "-exist",
                ]
            ],
        )

    def test_sync_dynamic_ipset_default_ttl_and_recreate_on_timeout_mismatch(self) -> None:
        self.runner.existing_ipsets = ["mynet_dyn_swap"]
        self.runner.fail_create_once_names = {"mynet_dyn_swap"}
        self.runner.single_list_t_outputs["mynet_dyn_swap"] = (
            "Name: mynet_dyn_swap\nNumber of entries: 0\n"
        )

        manager = IPSetManager(self.docker, ipsets_dir=self.ipsets_dir, env=self.env)
        status = manager.sync_ipset(
            "amnezia-awg2",
            {"id": "dyn_swap", "name": "Recreated", "mode": "dynamic"},
        )
        self.assertEqual(status.entry_count, 0)
        self.assertIsNone(status.last_error)

        create_calls = [cmd for cmd, _, _ in self.runner.calls if "create" in cmd]
        destroy_calls = [cmd for cmd, _, _ in self.runner.calls if "destroy" in cmd]
        self.assertEqual(len(create_calls), 2)
        self.assertIn(str(DEFAULT_DYNAMIC_IPSET_TTL), create_calls[0])
        self.assertEqual(
            destroy_calls,
            [["docker", "exec", "amnezia-awg2", "ipset", "destroy", "mynet_dyn_swap"]],
        )

    def test_read_kernel_entry_counts_and_enrich_with_live_counts(self) -> None:
        self.runner.list_t_output = (
            "Name: mynet_dyn_a\n"
            "Type: hash:net\n"
            "Number of entries: 42\n"
            "\n"
            "Name: mynet_static_b\n"
            "Type: hash:net\n"
            "Number of entries: 99\n"
            "\n"
            "Name: mynet_tmp_static_b\n"
            "Type: hash:net\n"
            "Number of entries: 5\n"
            "\n"
            "Name: foreign_set\n"
            "Type: hash:net\n"
            "Number of entries: 12\n"
        )
        manager = IPSetManager(self.docker, ipsets_dir=self.ipsets_dir, env=self.env)
        manager.sync_ipset(
            "amnezia-awg2",
            {"id": "static_b", "name": "Static B", "mode": "static", "urls": [], "manual_entries": ["1.1.1.1"]},
        )

        live_counts = manager.read_kernel_entry_counts("amnezia-awg2")
        self.assertEqual(live_counts, {"dyn_a": 42, "static_b": 99})

        enriched = manager.enrich_ipsets_with_status(
            [
                {"id": "dyn_a", "name": "Dyn A", "mode": "dynamic", "dynamic_ttl": 3600},
                {"id": "static_b", "name": "Static B", "mode": "static", "urls": [], "manual_entries": ["1.1.1.1"]},
            ],
            live_counts=live_counts,
        )
        # Dynamic set takes live count from kernel; static set keeps its synced status count (1)
        self.assertEqual(enriched[0]["entry_count"], 42)
        self.assertEqual(enriched[1]["entry_count"], 1)

    def test_flush_ipset_clears_kernel_set_and_resets_status(self) -> None:
        self.runner.single_list_t_outputs["mynet_dyn_flush"] = (
            "Name: mynet_dyn_flush\nNumber of entries: 25\n"
        )
        manager = IPSetManager(self.docker, ipsets_dir=self.ipsets_dir, env=self.env)
        initial = manager.sync_ipset(
            "amnezia-awg2",
            {"id": "dyn_flush", "name": "Flush Me", "mode": "dynamic", "dynamic_ttl": 600},
        )
        self.assertEqual(initial.entry_count, 25)

        flushed = manager.flush_ipset("amnezia-awg2", "dyn_flush")
        self.assertEqual(flushed.ipset_id, "dyn_flush")
        self.assertEqual(flushed.entry_count, 0)
        self.assertIsNone(flushed.last_error)
        self.assertIsNotNone(flushed.last_update_at)

        flush_calls = [cmd for cmd, _, _ in self.runner.calls if "flush" in cmd]
        self.assertEqual(
            flush_calls,
            [["docker", "exec", "amnezia-awg2", "ipset", "flush", "mynet_dyn_flush"]],
        )

        saved = json.loads((self.ipsets_dir / "status.json").read_text(encoding="utf-8"))
        self.assertEqual(saved["dyn_flush"]["entry_count"], 0)

        with self.assertRaises(BadRequestError):
            manager.flush_ipset("amnezia-awg2", "Bad-Id!")

    def test_flush_ipset_ignore_missing_true_ignores_missing_set_and_resets_status(self) -> None:
        missing_cases = [
            ("", "ipset v7.19: The set with the given name does not exist"),
            ("", "ipset v7.19: Set does not exist"),
            ("", "ipset: Set cannot be found"),
            ("no such set", ""),
        ]
        for idx, (stdout_msg, stderr_msg) in enumerate(missing_cases):
            ipset_id = f"dyn_miss_{idx}"
            target_name = f"mynet_{ipset_id}"
            with self.subTest(ipset_id=ipset_id, stderr=stderr_msg, stdout=stdout_msg):
                self.runner.single_list_t_outputs[target_name] = (
                    f"Name: {target_name}\nNumber of entries: 19\n"
                )
                self.runner.fail_flush_errors[target_name] = (stdout_msg, stderr_msg)
                manager = IPSetManager(self.docker, ipsets_dir=self.ipsets_dir, env=self.env)
                initial = manager.sync_ipset(
                    "amnezia-awg2",
                    {"id": ipset_id, "name": "Missing", "mode": "dynamic", "dynamic_ttl": 600},
                )
                self.assertEqual(initial.entry_count, 19)

                flushed = manager.flush_ipset(
                    "amnezia-awg2",
                    ipset_id,
                    ignore_missing=True,
                )
                self.assertEqual(flushed.ipset_id, ipset_id)
                self.assertEqual(flushed.entry_count, 0)
                self.assertIsNone(flushed.last_error)
                self.assertIsNotNone(flushed.last_update_at)

                saved = json.loads((self.ipsets_dir / "status.json").read_text(encoding="utf-8"))
                self.assertEqual(saved[ipset_id]["entry_count"], 0)
                self.assertIsNone(saved[ipset_id]["last_error"])

    def test_flush_ipset_ignore_missing_true_raises_on_other_errors(self) -> None:
        self.runner.single_list_t_outputs["mynet_dyn_perm"] = (
            "Name: mynet_dyn_perm\nNumber of entries: 14\n"
        )
        self.runner.fail_flush_errors["mynet_dyn_perm"] = (
            "",
            "ipset v7.19: Operation not permitted (permission denied)",
        )
        manager = IPSetManager(self.docker, ipsets_dir=self.ipsets_dir, env=self.env)
        initial = manager.sync_ipset(
            "amnezia-awg2",
            {"id": "dyn_perm", "name": "Perm", "mode": "dynamic", "dynamic_ttl": 600},
        )
        self.assertEqual(initial.entry_count, 14)

        with self.assertRaises(MyNetError) as ctx:
            manager.flush_ipset("amnezia-awg2", "dyn_perm", ignore_missing=True)
        self.assertEqual(ctx.exception.code, "DOCKER_EXEC_FAILED")
        self.assertEqual(ctx.exception.http_status, 500)
        self.assertIn("permission denied", ctx.exception.message)
        self.assertEqual(ctx.exception.details.get("container"), "amnezia-awg2")
        self.assertEqual(ctx.exception.details.get("returncode"), 1)
        self.assertEqual(
            ctx.exception.details.get("args"),
            ["ipset", "flush", "mynet_dyn_perm"],
        )
        # Status must remain untouched on real exec failure
        self.assertEqual(manager.get_status("dyn_perm").entry_count, 14)

    def test_flush_ipset_ignore_missing_false_preserves_check_true_behavior(self) -> None:
        self.runner.fail_flush_names.add("mynet_dyn_absent")
        manager = IPSetManager(self.docker, ipsets_dir=self.ipsets_dir, env=self.env)

        with self.assertRaises(MyNetError) as ctx_default:
            manager.flush_ipset("amnezia-awg2", "dyn_absent")
        self.assertEqual(ctx_default.exception.code, "DOCKER_EXEC_FAILED")
        self.assertIn("does not exist", ctx_default.exception.message)

        with self.assertRaises(MyNetError) as ctx_explicit:
            manager.flush_ipset("amnezia-awg2", "dyn_absent", ignore_missing=False)
        self.assertEqual(ctx_explicit.exception.code, "DOCKER_EXEC_FAILED")
        self.assertIn("does not exist", ctx_explicit.exception.message)

    def test_ensure_all_ipsets_handles_mixed_static_and_dynamic(self) -> None:
        fetched_urls: list[str] = []

        def tracking_fetcher(url: str, timeout: float, max_bytes: int) -> str:
            fetched_urls.append(url)
            return "198.51.100.10\n"

        self.runner.single_list_t_outputs["mynet_dyn_mix"] = (
            "Name: mynet_dyn_mix\nNumber of entries: 7\n"
        )
        manager = IPSetManager(
            self.docker,
            ipsets_dir=self.ipsets_dir,
            env=self.env,
            fetcher=tracking_fetcher,
        )
        results = manager.ensure_all_ipsets(
            "amnezia-awg2",
            [
                {
                    "id": "static_mix",
                    "name": "Static Mix",
                    "mode": "static",
                    "urls": ["https://example.invalid/static.txt"],
                    "manual_entries": [],
                },
                {
                    "id": "dyn_mix",
                    "name": "Dynamic Mix",
                    "mode": "dynamic",
                    "dynamic_ttl": 1800,
                    "urls": ["https://example.invalid/ignored.txt"],
                    "manual_entries": [],
                },
            ],
            fetch_missing=True,
        )

        self.assertEqual(fetched_urls, ["https://example.invalid/static.txt"])
        self.assertEqual(results["static_mix"].entry_count, 1)
        self.assertEqual(results["dyn_mix"].entry_count, 7)


class TestParseIpsetListHeaders(unittest.TestCase):
    def test_parses_mynet_sets_and_ignores_tmp_and_foreign(self) -> None:
        raw = (
            "Name: mynet_youtube\n"
            "Type: hash:net\n"
            "Revision: 7\n"
            "Header: family inet hashsize 1024 maxelem 262144 timeout 86400\n"
            "Size in memory: 16560\n"
            "References: 1\n"
            "Number of entries: 123\n"
            "\n"
            "Name: mynet_tmp_youtube\n"
            "Type: hash:net\n"
            "Number of entries: 50\n"
            "\n"
            "Name: other_firewall\n"
            "Type: hash:ip\n"
            "Number of entries: 9\n"
            "\n"
            "Name: mynet_empty\n"
            "Number of entries: 0\n"
        )
        self.assertEqual(
            parse_ipset_list_headers(raw),
            {"youtube": 123, "empty": 0},
        )

    def test_empty_and_malformed_output(self) -> None:
        self.assertEqual(parse_ipset_list_headers(""), {})
        self.assertEqual(
            parse_ipset_list_headers("Name: mynet_broken\nNumber of entries: not_an_int\n"),
            {},
        )


if __name__ == "__main__":
    unittest.main()
