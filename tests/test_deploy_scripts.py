"""Tests for Dockerfile, .dockerignore, and setup-webui.sh deployment artifacts."""

from __future__ import annotations

import ipaddress
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import unittest


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DOCKERFILE_PATH = PROJECT_ROOT / "Dockerfile"
DOCKERIGNORE_PATH = PROJECT_ROOT / ".dockerignore"
SETUP_SCRIPT_PATH = PROJECT_ROOT / "setup-webui.sh"

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _extract_logical_shell_lines(script_text: str) -> list[str]:
    """Join backslash-continued lines in a shell script and drop comments/blanks."""
    logical: list[str] = []
    buffer = ""
    for raw_line in script_text.splitlines():
        stripped = raw_line.strip()
        if not buffer and (not stripped or stripped.startswith("#")):
            continue
        if stripped.endswith("\\"):
            buffer += stripped[:-1] + " "
        else:
            buffer += stripped
            logical.append(buffer.strip())
            buffer = ""
    if buffer.strip():
        logical.append(buffer.strip())
    return logical


def _extract_docker_run_commands(script_text: str) -> list[str]:
    """Extract full logical `docker run ...` command segments from a bash script."""
    commands: list[str] = []
    for line in _extract_logical_shell_lines(script_text):
        match = re.search(r"\bdocker\s+run\b.*$", line)
        if match:
            commands.append(match.group(0))
    return commands


class TestDockerfile(unittest.TestCase):
    """Validate Dockerfile base image, dependencies, assets, healthcheck, and hygiene."""

    def test_dockerfile_exists_and_structure(self) -> None:
        self.assertTrue(DOCKERFILE_PATH.is_file(), "Dockerfile не найден")
        text = DOCKERFILE_PATH.read_text(encoding="utf-8")
        self.assertGreater(len(text.strip()), 0)

        self.assertRegex(text, r"(?m)^FROM\s+python:3\.12-alpine\b")
        self.assertRegex(text, r"(?m)^RUN\s+.*apk\s+add\b.*\bdocker-cli\b")
        self.assertRegex(text, r"(?m)^COPY\s+mynet/\s+/app/mynet/?\s*$")
        self.assertRegex(text, r"(?m)^COPY\s+webui/\s+/app/webui/?\s*$")
        self.assertRegex(text, r"(?m)^HEALTHCHECK\b")
        self.assertIn("/api/health", text)
        self.assertRegex(
            text,
            r'(?m)^CMD\s+\[\s*"python"\s*,\s*"-m"\s*,\s*"mynet"\s*\]\s*$',
        )

    def test_dockerfile_has_no_secrets_or_server_ips(self) -> None:
        text = DOCKERFILE_PATH.read_text(encoding="utf-8")

        for forbidden_pattern in (
            r"(?i)\b(?:ADMIN_PASSWORD|UI_SECRET|API_TOKEN|PRIVATE_KEY)\s*=",
            r"\.ui_secret",
            r"\.admin_initial_password",
            r"AGENTS\.md",
            r"configs/settings\.json",
        ):
            self.assertNotRegex(
                text,
                forbidden_pattern,
                f"В Dockerfile найдена запрещённая чувствительная строка: {forbidden_pattern}",
            )

        for ip_str in _IPV4_RE.findall(text):
            ip_obj = ipaddress.IPv4Address(ip_str)
            self.assertTrue(
                ip_obj.is_loopback or ip_obj.is_unspecified,
                f"В Dockerfile найден нелокальный IP-адрес: {ip_str}",
            )


class TestDockerignore(unittest.TestCase):
    """Ensure .dockerignore strictly excludes secrets, runtime data, VCS, tests, and tasks."""

    REQUIRED_EXCLUSIONS: tuple[str, ...] = (
        "AGENTS.md",
        "configs/",
        "data/",
        ".ui_secret",
        ".admin_initial_password",
        ".env",
        ".git",
        "tests/",
        "tasks/",
    )

    def test_dockerignore_excludes_critical_paths(self) -> None:
        self.assertTrue(DOCKERIGNORE_PATH.is_file(), ".dockerignore не найден")
        entries = {
            line.strip()
            for line in DOCKERIGNORE_PATH.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        }

        for required in self.REQUIRED_EXCLUSIONS:
            alt = required.rstrip("/")
            with self.subTest(entry=required):
                self.assertTrue(
                    required in entries or alt in entries,
                    f"В .dockerignore отсутствует критическое исключение: {required}",
                )


class TestSetupWebUIScript(unittest.TestCase):
    """Validate setup-webui.sh safety invariants, CLI modes, volumes, and syntax."""

    def test_shebang_strict_mode_and_lf_line_endings(self) -> None:
        self.assertTrue(SETUP_SCRIPT_PATH.is_file(), "setup-webui.sh не найден")
        raw_bytes = SETUP_SCRIPT_PATH.read_bytes()
        self.assertNotIn(
            b"\r\n",
            raw_bytes,
            "setup-webui.sh содержит CRLF (\\r\\n); требуются строго LF переносы строк",
        )
        self.assertNotIn(
            b"\r",
            raw_bytes,
            "setup-webui.sh содержит CR (\\r); требуются строго LF переносы строк",
        )

        text = raw_bytes.decode("utf-8")
        lines = text.splitlines()
        self.assertGreater(len(lines), 10)
        self.assertEqual(lines[0], "#!/usr/bin/env bash")
        self.assertIn("set -euo pipefail", lines[:10])

    def test_supports_all_cli_modes(self) -> None:
        text = SETUP_SCRIPT_PATH.read_text(encoding="utf-8")
        self.assertIn('mode="install"', text)
        self.assertRegex(text, r"(?m)^\s*--pass\)")
        self.assertRegex(text, r"(?m)^\s*--pass=\*\)")
        self.assertRegex(text, r"(?m)^\s*--update\)")
        self.assertRegex(text, r"(?m)^\s*--uninstall\)")

    def test_mounts_required_volumes(self) -> None:
        text = SETUP_SCRIPT_PATH.read_text(encoding="utf-8")
        self.assertIn("/var/run/docker.sock:/var/run/docker.sock", text)
        self.assertIn("-v /sys:/host/sys:ro", text)
        self.assertIn("/configs:/app/configs", text)
        self.assertIn("/data:/app/data", text)
        self.assertIn(":/app/.ui_secret", text)

        docker_run_d_cmds = [
            cmd for cmd in _extract_docker_run_commands(text) if "docker run -d" in cmd
        ]
        self.assertEqual(len(docker_run_d_cmds), 1)
        tokens = shlex.split(docker_run_d_cmds[0], posix=True)
        volume_args = [
            tokens[idx + 1]
            for idx, tok in enumerate(tokens)
            if tok == "-v" and idx + 1 < len(tokens)
        ]
        self.assertIn("/sys:/host/sys:ro", volume_args)

    def test_supports_server_network_capacity_mbps_env_var(self) -> None:
        text = SETUP_SCRIPT_PATH.read_text(encoding="utf-8")
        supported_match = re.search(r"SUPPORTED_ENV_VARS=\((.*?)\)", text, re.DOTALL)
        self.assertIsNotNone(supported_match, "Массив SUPPORTED_ENV_VARS не найден в setup-webui.sh")
        assert supported_match is not None
        self.assertIn("SERVER_NETWORK_CAPACITY_MBPS", supported_match.group(1))

        usage_match = re.search(r"usage\(\)\s*\{.*?^EOF$", text, re.DOTALL | re.MULTILINE)
        self.assertIsNotNone(usage_match, "Функция usage() не найдена в setup-webui.sh")
        assert usage_match is not None
        self.assertIn("SERVER_NETWORK_CAPACITY_MBPS", usage_match.group(0))

    def test_install_does_not_autogenerate_initial_password(self) -> None:
        text = SETUP_SCRIPT_PATH.read_text(encoding="utf-8")
        self.assertNotIn(
            ".admin_initial_password",
            text,
            "setup-webui.sh не должен создавать или монтировать .admin_initial_password при установке",
        )
        self.assertNotIn(
            "INIT_PASS_FILE",
            text,
            "setup-webui.sh не должен содержать устаревшую переменную INIT_PASS_FILE",
        )
        self.assertIn("python -m mynet.auth --init", text)
        self.assertIn("python -m mynet.auth --set-password-stdin", text)
        self.assertRegex(text, r"(?m)^\s*--pass\)")

    def test_security_no_host_port_publishing_in_docker_run(self) -> None:
        text = SETUP_SCRIPT_PATH.read_text(encoding="utf-8")
        docker_run_cmds = _extract_docker_run_commands(text)
        self.assertGreater(len(docker_run_cmds), 0, "В setup-webui.sh не найдено команд docker run")
        self.assertTrue(
            any("docker run -d" in cmd for cmd in docker_run_cmds),
            "В setup-webui.sh не найден запуск фонового контейнера `docker run -d`",
        )

        for cmd in docker_run_cmds:
            with self.subTest(cmd=cmd[:100]):
                tokens = shlex.split(cmd, posix=True)
                for idx, tok in enumerate(tokens):
                    self.assertNotEqual(
                        tok,
                        "-p",
                        f"ЗАПРЕЩЕНО публиковать порт (-p) в docker run: {cmd}",
                    )
                    self.assertNotEqual(
                        tok,
                        "-P",
                        f"ЗАПРЕЩЕНО публиковать все порты (-P) в docker run: {cmd}",
                    )
                    self.assertFalse(
                        tok.startswith("-p") and len(tok) > 2 and tok[2].isdigit(),
                        f"ЗАПРЕЩЕНО публиковать порт ({tok}) в docker run: {cmd}",
                    )
                    self.assertNotEqual(
                        tok,
                        "--publish",
                        f"ЗАПРЕЩЕНО использовать --publish в docker run: {cmd}",
                    )
                    self.assertFalse(
                        tok.startswith("--publish="),
                        f"ЗАПРЕЩЕНО использовать {tok} в docker run: {cmd}",
                    )
                    self.assertNotEqual(
                        tok,
                        "--publish-all",
                        f"ЗАПРЕЩЕНО использовать --publish-all в docker run: {cmd}",
                    )
                    self.assertNotEqual(
                        tok,
                        "--network=host",
                        f"ЗАПРЕЩЕНО использовать --network=host в docker run: {cmd}",
                    )
                    self.assertNotEqual(
                        tok,
                        "--net=host",
                        f"ЗАПРЕЩЕНО использовать --net=host в docker run: {cmd}",
                    )
                    if tok in ("--network", "--net") and idx + 1 < len(tokens):
                        self.assertNotEqual(
                            tokens[idx + 1],
                            "host",
                            f"ЗАПРЕЩЕНО использовать {tok} host в docker run: {cmd}",
                        )

    def test_password_passed_via_stdin_not_cli_arg(self) -> None:
        text = SETUP_SCRIPT_PATH.read_text(encoding="utf-8")
        self.assertIn("--set-password-stdin", text)
        self.assertNotRegex(
            text,
            r"--set-password(?:\s|=)",
            "Пароль нельзя передавать открытым CLI-аргументом --set-password",
        )

    def test_uninstall_invokes_apply_engine_uninstall(self) -> None:
        text = SETUP_SCRIPT_PATH.read_text(encoding="utf-8")
        self.assertRegex(text, r"python\s+-m\s+mynet\.apply_engine\s+--uninstall")

    def test_no_hardcoded_public_ips_or_agents_md(self) -> None:
        text = SETUP_SCRIPT_PATH.read_text(encoding="utf-8")
        self.assertNotIn("AGENTS.md", text)
        for ip_str in _IPV4_RE.findall(text):
            ip_obj = ipaddress.IPv4Address(ip_str)
            self.assertTrue(
                ip_obj.is_loopback or ip_obj.is_private,
                f"В setup-webui.sh найден публичный IP-адрес: {ip_str}",
            )

    @staticmethod
    def _find_working_bash() -> str | None:
        """Locate a usable bash binary without hanging on Windows WSL stubs."""
        candidates: list[str] = []
        which_bash = shutil.which("bash")

        if os.name == "nt":
            # Prefer native Git Bash over C:\Windows\System32\bash.exe (WSL launcher)
            program_files = os.environ.get("ProgramFiles", r"C:\Program Files")
            for git_bash in (
                Path(program_files) / "Git" / "bin" / "bash.exe",
                Path(program_files) / "Git" / "usr" / "bin" / "bash.exe",
            ):
                if git_bash.is_file():
                    candidates.append(str(git_bash))
            if which_bash and Path(which_bash).resolve().parent.name.lower() != "system32":
                candidates.append(which_bash)
        elif which_bash:
            candidates.append(which_bash)

        seen: set[str] = set()
        for candidate in candidates:
            norm = os.path.normcase(os.path.abspath(candidate))
            if norm in seen:
                continue
            seen.add(norm)
            try:
                probe = subprocess.run(
                    [candidate, "-c", ":"],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    timeout=3,
                    check=False,
                )
            except (OSError, subprocess.TimeoutExpired):
                continue
            if probe.returncode == 0:
                return candidate
        return None

    def test_bash_syntax_check(self) -> None:
        bash_bin = self._find_working_bash()
        if not bash_bin:
            self.skipTest("Рабочий bash недоступен в текущем окружении")

        res = subprocess.run(
            [bash_bin, "-n"],
            input=SETUP_SCRIPT_PATH.read_bytes(),
            capture_output=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(
            res.returncode,
            0,
            "Синтаксическая ошибка в setup-webui.sh:\n"
            f"{(res.stderr or res.stdout).decode('utf-8', errors='replace')}",
        )


if __name__ == "__main__":
    unittest.main()
