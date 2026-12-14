"""CLI entry point for running MyNet via `python -m mynet`."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
from dataclasses import replace
import logging
from pathlib import Path

from mynet.app import AppPaths, MyNetApp
from mynet.env import load_env_config

__all__ = [
    "_build_arg_parser",
    "main",
]

_LOG_LEVELS: tuple[str, ...] = ("DEBUG", "INFO", "WARNING", "ERROR")


def _parse_port(raw_value: str) -> int:
    try:
        port = int(raw_value, 10)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"Некорректный номер порта: {raw_value!r}") from exc
    if port < 0 or port > 65535:
        raise argparse.ArgumentTypeError(
            f"Порт должен находиться в диапазоне 0..65535, получено: {port}"
        )
    return port


def _build_arg_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for ``python -m mynet``."""
    parser = argparse.ArgumentParser(
        prog="python -m mynet",
        description="MyNet — сервис маршрутизации и каскадирования AmneziaWG-туннелей.",
    )
    parser.add_argument(
        "--host",
        default="0.0.0.0",
        help="IP-адрес для прослушивания HTTP-сервера (по умолчанию: %(default)s).",
    )
    parser.add_argument(
        "--port",
        type=_parse_port,
        default=None,
        help="Порт HTTP-сервера (по умолчанию берётся из WEBUI_PORT / EnvConfig).",
    )
    parser.add_argument(
        "--base-dir",
        default=None,
        help="Базовый каталог для configs/, data/, секретов и webui/.",
    )
    parser.add_argument(
        "--settings",
        default=None,
        help="Явный путь к configs/settings.json (переопределяет --base-dir).",
    )
    parser.add_argument(
        "--static-dir",
        default=None,
        help="Явный путь к каталогу статики Web-UI (переопределяет --base-dir).",
    )
    parser.add_argument(
        "--self-container",
        default="mynet",
        help="Имя собственного Docker-контейнера MyNet (по умолчанию: %(default)s).",
    )
    parser.add_argument(
        "--no-initial-sync",
        action="store_true",
        help="Пропустить первичную синхронизацию с контейнером Amnezia при старте.",
    )
    parser.add_argument(
        "--no-initial-apply",
        action="store_true",
        help="Пропустить первичное применение сетевых правил при старте.",
    )
    parser.add_argument(
        "--log-level",
        type=str.upper,
        choices=_LOG_LEVELS,
        default="INFO",
        help="Уровень логирования (по умолчанию: %(default)s).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Parse CLI arguments, configure logging, and run ``MyNetApp.serve_forever()``."""
    parser = _build_arg_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    logging.basicConfig(
        level=getattr(logging, args.log_level, logging.INFO),
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )

    env = load_env_config(strict=False)
    paths = AppPaths.from_base_dir(args.base_dir) if args.base_dir else AppPaths()
    if args.settings:
        paths = replace(paths, settings_path=Path(args.settings))
    if args.static_dir:
        paths = replace(paths, static_dir=Path(args.static_dir))

    app = MyNetApp(
        env=env,
        paths=paths,
        host=args.host,
        port=args.port,
        self_container=args.self_container,
    )
    app.serve_forever(
        run_initial_sync=not args.no_initial_sync,
        run_initial_apply=not args.no_initial_apply,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
