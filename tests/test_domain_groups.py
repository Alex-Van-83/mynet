"""Unit tests for DomainGroupManager: URL fetching, caching, fault tolerance, and statuses."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from mynet.constants import BadRequestError
from mynet.domain_groups import DomainGroupManager, DomainGroupRuntimeStatus
from mynet.env import EnvConfig


class TestDomainGroupManager(unittest.TestCase):
    """Tests for DomainGroupManager sync, caching, fault tolerance, and status persistence."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base_dir = Path(self._tmp.name)
        self.groups_dir = self.base_dir / "domain_groups"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_sync_group_fetches_normalizes_merges_and_persists_status(self) -> None:
        fetch_calls: list[tuple[str, float, int]] = []

        def fake_fetcher(url: str, timeout: float, max_bytes: int) -> str:
            fetch_calls.append((url, timeout, max_bytes))
            return (
                "# comment\n"
                "*.YouTube.com.\n"
                "domain:googlevideo.com\n"
                "full:ytimg.com # inline\n"
                "regexp:^bad$\n"
                "1.1.1.1\n"
                "youtube.com\n"
            )

        env = EnvConfig(ipset_fetch_timeout=12, ipset_max_response_mb=4)
        mgr = DomainGroupManager(
            groups_dir=self.groups_dir,
            env=env,
            fetcher=fake_fetcher,
        )
        group_cfg = {
            "id": "dg_youtube",
            "name": "YouTube",
            "urls": ["https://example.com/youtube.txt"],
            "manual_domains": ["youtu.be", "YOUTUBE.COM"],
        }

        status = mgr.sync_group(group_cfg, fetch_urls=True)
        self.assertIsInstance(status, DomainGroupRuntimeStatus)
        self.assertEqual(status.group_id, "dg_youtube")
        self.assertEqual(status.domain_count, 4)
        self.assertIsNone(status.last_error)
        self.assertIsNotNone(status.last_update_at)
        self.assertEqual(
            fetch_calls,
            [("https://example.com/youtube.txt", 12.0, 4 * 1024 * 1024)],
        )

        # Verify cache files
        urls_cache = (self.groups_dir / "dg_youtube.urls.cache").read_text(encoding="utf-8")
        self.assertEqual(urls_cache, "youtube.com\ngooglevideo.com\nytimg.com\n")
        domains_file = (self.groups_dir / "dg_youtube.domains").read_text(encoding="utf-8")
        self.assertEqual(domains_file, "youtube.com\ngooglevideo.com\nytimg.com\nyoutu.be\n")

        # Verify status.json persistence and reload in a fresh manager instance
        status_json = json.loads((self.groups_dir / "status.json").read_text(encoding="utf-8"))
        self.assertEqual(status_json["dg_youtube"]["domain_count"], 4)
        self.assertIsNone(status_json["dg_youtube"]["last_error"])

        mgr_reloaded = DomainGroupManager(groups_dir=self.groups_dir, fetcher=fake_fetcher)
        reloaded_status = mgr_reloaded.get_status("dg_youtube")
        self.assertEqual(reloaded_status, status)
        self.assertEqual(
            mgr_reloaded.get_domains("dg_youtube"),
            ["youtube.com", "googlevideo.com", "ytimg.com", "youtu.be"],
        )

    def test_sync_group_url_failure_preserves_previous_cache_and_records_error(self) -> None:
        should_fail = False

        def flaky_fetcher(url: str, timeout: float, max_bytes: int) -> str:
            if should_fail:
                raise OSError("connection timed out")
            return "openai.com\nchatgpt.com\n"

        mgr = DomainGroupManager(groups_dir=self.groups_dir, fetcher=flaky_fetcher)
        group_cfg = {
            "id": "dg_ai",
            "name": "AI",
            "urls": ["https://example.com/ai.txt"],
            "manual_domains": ["claude.ai"],
        }

        first_status = mgr.sync_group(group_cfg, fetch_urls=True)
        self.assertEqual(first_status.domain_count, 3)
        self.assertIsNone(first_status.last_error)

        should_fail = True
        second_status = mgr.sync_group(group_cfg, fetch_urls=True)
        self.assertEqual(second_status.domain_count, 3)
        self.assertEqual(second_status.last_update_at, first_status.last_update_at)
        self.assertIsNotNone(second_status.last_error)
        self.assertIn("connection timed out", second_status.last_error or "")
        self.assertEqual(
            mgr.get_domains("dg_ai"),
            ["openai.com", "chatgpt.com", "claude.ai"],
        )

    def test_sync_group_partial_url_failure_keeps_fetched_and_reports_error(self) -> None:
        def partial_fetcher(url: str, timeout: float, max_bytes: int) -> str:
            if "bad" in url:
                raise ValueError("HTTP 503")
            return "discord.com\ndiscord.gg\n"

        mgr = DomainGroupManager(groups_dir=self.groups_dir, fetcher=partial_fetcher)
        group_cfg = {
            "id": "dg_chat",
            "name": "Chat",
            "urls": ["https://example.com/good.txt", "https://example.com/bad.txt"],
            "manual_domains": ["telegram.org"],
        }
        status = mgr.sync_group(group_cfg, fetch_urls=True)
        self.assertEqual(status.domain_count, 3)
        self.assertIn("HTTP 503", status.last_error or "")
        self.assertEqual(
            mgr.get_domains("dg_chat"),
            ["discord.com", "discord.gg", "telegram.org"],
        )

    def test_ensure_all_groups_fetches_only_missing_caches(self) -> None:
        fetched_urls: list[str] = []

        def fake_fetcher(url: str, timeout: float, max_bytes: int) -> str:
            fetched_urls.append(url)
            return "example.org\n"

        mgr = DomainGroupManager(groups_dir=self.groups_dir, fetcher=fake_fetcher)
        groups = [
            {
                "id": "dg_one",
                "name": "One",
                "urls": ["https://example.com/one.txt"],
                "manual_domains": [],
            },
            {
                "id": "dg_two",
                "name": "Two",
                "urls": [],
                "manual_domains": ["manual.test"],
            },
        ]

        res1 = mgr.ensure_all_groups(groups, fetch_missing=True)
        self.assertEqual(fetched_urls, ["https://example.com/one.txt"])
        self.assertEqual(res1["dg_one"].domain_count, 1)
        self.assertEqual(res1["dg_two"].domain_count, 1)

        # Second call sees existing cache -> no network fetch
        res2 = mgr.ensure_all_groups(groups, fetch_missing=True)
        self.assertEqual(fetched_urls, ["https://example.com/one.txt"])
        self.assertEqual(res2["dg_one"].domain_count, 1)

    def test_get_domains_fallback_enrich_and_remove_group_files(self) -> None:
        mgr = DomainGroupManager(groups_dir=self.groups_dir)
        uncached_cfg = {
            "id": "dg_manual",
            "name": "Manual",
            "urls": [],
            "manual_domains": ["*.Example.NET", "sub.example.net"],
        }
        # Before sync, get_domains with group_cfg falls back to manual_domains
        self.assertEqual(
            mgr.get_domains("dg_manual", group_cfg=uncached_cfg),
            ["example.net", "sub.example.net"],
        )
        self.assertEqual(mgr.get_domains("dg_manual"), [])

        domains_map = mgr.get_all_domains_map([uncached_cfg])
        self.assertEqual(domains_map, {"dg_manual": ["example.net", "sub.example.net"]})

        mgr.sync_group(uncached_cfg, fetch_urls=False)
        enriched = mgr.enrich_groups_with_status([uncached_cfg])
        self.assertEqual(len(enriched), 1)
        self.assertEqual(enriched[0]["domain_count"], 2)
        self.assertIsNone(enriched[0]["last_error"])
        self.assertIsNotNone(enriched[0]["last_update_at"])
        # Original dict must not be mutated
        self.assertNotIn("domain_count", uncached_cfg)

        self.assertIn("dg_manual", mgr.get_all_statuses())
        self.assertTrue((self.groups_dir / "dg_manual.domains").exists())

        mgr.remove_group_files("dg_manual")
        self.assertFalse((self.groups_dir / "dg_manual.domains").exists())
        self.assertNotIn("dg_manual", mgr.get_all_statuses())

    def test_invalid_group_id_rejected(self) -> None:
        mgr = DomainGroupManager(groups_dir=self.groups_dir)
        with self.assertRaises(BadRequestError):
            mgr.sync_group({"id": "BAD-ID", "name": "Bad", "urls": [], "manual_domains": ["a.com"]})
        with self.assertRaises(BadRequestError):
            mgr.remove_group_files("../escape")


if __name__ == "__main__":
    unittest.main()
