# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Zyenra Security
"""GHSA source tests: config validation, gating, mapping, runner dedup.

Exercises the JSON-advisory path without touching the network (fetch_ghsa is
patched). Mirrors tests/test_feeds.py in spirit.
"""
from __future__ import annotations

import shutil
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

from vulncube.config import Category, Config
from vulncube.feeds.ghsa import (
    GhsaSource,
    _build_params,
    advisory_passes,
    advisory_to_entry,
    load_ghsa,
)


def utc(s: str) -> datetime:
    return datetime.fromisoformat(s).replace(tzinfo=timezone.utc)


def _adv(
    ghsa_id: str,
    cve_id: str | None,
    severity: str,
    score: float,
    package: str = "symfony/symfony",
    published: str = "2026-11-25T00:00:00Z",
    updated: str | None = None,
) -> dict:
    return {
        "ghsa_id": ghsa_id,
        "cve_id": cve_id,
        "summary": f"{package} flaw",
        "description": "long description",
        "severity": severity,
        "published_at": published,
        "updated_at": updated or published,
        "html_url": f"https://github.com/advisories/{ghsa_id}",
        "cvss": {"score": score, "vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
        "epss": {"percentage": 0.42, "percentile": 0.9},
        "vulnerabilities": [
            {"package": {"ecosystem": "composer", "name": package}}
        ],
    }


class _FakeDatetime(datetime):
    _now: datetime | None = None

    @classmethod
    def now(cls, tz=None):
        assert cls._now is not None
        return cls._now.astimezone(tz) if tz is not None else cls._now


def _src(**kw) -> GhsaSource:
    base = dict(
        name="GHSA composer",
        ecosystem="composer",
        severity_floor="high",
    )
    base.update(kw)
    return GhsaSource(**base)


class ConfigTest(unittest.TestCase):
    def _load(self, body: str):
        cats = {"default": Category(name="default"), "tier1": Category(name="tier1", accent_color="#cc0000", label="Tier 1")}
        p = Path(tempfile.mktemp(suffix=".yaml"))
        p.write_text(body)
        return load_ghsa(p, cats)

    def test_minimal_loads_with_defaults(self) -> None:
        srcs = self._load("ghsa:\n  - name: a\n    ecosystem: composer\n")
        self.assertEqual(len(srcs), 1)
        s = srcs[0]
        self.assertEqual(s.ecosystem, "composer")
        self.assertEqual(s.severity_floor, "high")
        self.assertEqual(s.packages, [])
        self.assertFalse(s.enrich)
        self.assertEqual(s.state_key(), "ghsa:a")

    def test_unknown_ecosystem_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self._load("ghsa:\n  - name: a\n    ecosystem: cargo-ish\n")

    def test_duplicate_name_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self._load(
                "ghsa:\n"
                "  - name: dup\n    ecosystem: composer\n"
                "  - name: dup\n    ecosystem: npm\n"
            )

    def test_unknown_category_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self._load("ghsa:\n  - name: a\n    ecosystem: composer\n    category: nope\n")

    def test_category_inlines_accent(self) -> None:
        srcs = self._load("ghsa:\n  - name: a\n    ecosystem: composer\n    category: tier1\n")
        self.assertEqual(srcs[0].accent_color, "#cc0000")
        self.assertEqual(srcs[0].category_label, "Tier 1")

    def test_empty_list_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self._load("ghsa: []\n")

    def test_packages_normalized(self) -> None:
        srcs = self._load(
            "ghsa:\n  - name: a\n    ecosystem: composer\n"
            "    packages: ['Symfony/Symfony', ' laravel/framework ', 'Symfony/Symfony']\n"
        )
        self.assertEqual(srcs[0].packages, ["symfony/symfony", "laravel/framework"])


class GatingTest(unittest.TestCase):
    def test_floor_blocks_below(self) -> None:
        src = _src(severity_floor="high")
        self.assertTrue(advisory_passes(src, _adv("G1", "CVE-2026-1", "high", 7.5)))
        self.assertTrue(advisory_passes(src, _adv("G2", "CVE-2026-2", "critical", 9.8)))
        self.assertFalse(advisory_passes(src, _adv("G3", "CVE-2026-3", "medium", 5.0)))
        self.assertFalse(advisory_passes(src, _adv("G4", "CVE-2026-4", "low", 2.0)))

    def test_unknown_severity_blocked(self) -> None:
        self.assertFalse(advisory_passes(_src(), _adv("G5", "CVE-2026-5", "", 0.0)))

    def test_packages_drive_server_side_affects(self) -> None:
        # Package filtering is server-side via `affects`, so advisory_passes is
        # floor-only and the client never re-filters by package (which would
        # drop advisories GitHub returns against split package names).
        whole = _src(severity_floor="low")
        self.assertNotIn("affects", _build_params(whole))

        scoped = _src(severity_floor="low", packages=["symfony/symfony", "laravel/framework"])
        params = _build_params(scoped)
        self.assertEqual(params["affects"], "symfony/symfony,laravel/framework")
        # Floor still applies; package is NOT re-checked on the client.
        self.assertTrue(
            advisory_passes(scoped, _adv("G6", "CVE-2026-6", "high", 7.0, package="symfony/config"))
        )


class MappingTest(unittest.TestCase):
    def test_entry_and_signal(self) -> None:
        entry, signals = advisory_to_entry(_adv("GHSA-xxxx", "CVE-2026-9", "critical", 9.8))
        self.assertEqual(entry.item_id, "GHSA-xxxx")
        self.assertIn("GHSA-xxxx", entry.title)
        self.assertIn("symfony/symfony", entry.title)
        self.assertEqual(entry.link, "https://github.com/advisories/GHSA-xxxx")
        self.assertEqual(entry.published, utc("2026-11-25T00:00:00"))
        self.assertEqual(len(signals), 1)
        s = signals[0]
        self.assertEqual(s.cve_id, "CVE-2026-9")
        self.assertEqual(s.cvss_score, 9.8)
        self.assertEqual(s.epss, 0.42)
        self.assertFalse(s.kev)

    def test_zero_score_is_absent(self) -> None:
        _, signals = advisory_to_entry(_adv("GHSA-z", "CVE-2026-10", "high", 0.0))
        self.assertIsNone(signals[0].cvss_score)

    def test_no_cve_falls_back_to_ghsa_id(self) -> None:
        entry, signals = advisory_to_entry(_adv("GHSA-noc", None, "high", 7.1))
        self.assertEqual(entry.item_id, "GHSA-noc")
        self.assertEqual(signals[0].cve_id, "GHSA-noc")


class _FakeNvdClient:
    def __init__(self, api_key=None, **kw):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def fetch_window(self, start, end):
        return []


class RunnerPhaseTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.mkdtemp()

    def tearDown(self) -> None:
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _cfg(self, **ov) -> Config:
        return Config(
            google_chat_webhook="https://chat.googleapis.com/v1/spaces/X/messages?key=k&token=t",
            state_dir=Path(self.tmpdir),
            severity_floor="low",
            **ov,
        )

    def _run(self, now, advisories, src, alert_mock, alert_on_update=False):
        from vulncube.runner import run_once

        _FakeDatetime._now = now
        with (
            patch("vulncube.runner.NvdClient", _FakeNvdClient),
            patch("vulncube.runner.datetime", _FakeDatetime),
            patch("vulncube.feeds.ghsa.fetch_ghsa", return_value=advisories),
            patch("vulncube.feeds.notify.send_feed_alert", alert_mock),
        ):
            return run_once(
                self._cfg(alert_on_update=alert_on_update), [], dry_run=False, ghsa=[src]
            )

    def test_sends_then_dedups(self) -> None:
        advs = [
            _adv("GHSA-a", "CVE-2026-100", "critical", 9.8),
            _adv("GHSA-b", "CVE-2026-101", "medium", 5.0),  # below default floor 'high'
        ]
        src = _src()  # floor=high
        alert = MagicMock()

        r1 = self._run(utc("2026-11-25T01:00:00"), advs, src, alert)
        self.assertEqual(r1.ghsa_sent, 1)        # only the critical one
        self.assertEqual(alert.call_count, 1)

        # Second run, same advisories: dedup suppresses, nothing re-sent.
        alert2 = MagicMock()
        r2 = self._run(utc("2026-11-25T02:00:00"), advs, src, alert2)
        self.assertEqual(r2.ghsa_sent, 0)
        self.assertEqual(r2.ghsa_suppressed, 1)
        self.assertEqual(alert2.call_count, 0)

    def test_updated_advisory_realerts_when_enabled(self) -> None:
        src = _src()
        a0 = _adv("GHSA-u", "CVE-2026-200", "high", 7.5, updated="2026-11-25T00:00:00Z")
        alert = MagicMock()
        r1 = self._run(utc("2026-11-25T01:00:00"), [a0], src, alert)
        self.assertEqual(r1.ghsa_sent, 1)

        a1 = _adv("GHSA-u", "CVE-2026-200", "critical", 9.1, updated="2026-11-26T00:00:00Z")
        alert2 = MagicMock()
        r2 = self._run(
            utc("2026-11-26T01:00:00"), [a1], _src(), alert2, alert_on_update=True
        )
        self.assertEqual(r2.ghsa_updated, 1)
        self.assertEqual(alert2.call_count, 1)

    def test_alert_on_update_default_off(self) -> None:
        # With alert_on_update off (default), a changed advisory is suppressed.
        src = _src()
        a0 = _adv("GHSA-v", "CVE-2026-300", "high", 7.5, updated="2026-11-25T00:00:00Z")
        self._run(utc("2026-11-25T01:00:00"), [a0], src, MagicMock())
        a1 = _adv("GHSA-v", "CVE-2026-300", "high", 7.5, updated="2026-11-26T00:00:00Z")
        alert2 = MagicMock()
        r2 = self._run(utc("2026-11-26T01:00:00"), [a1], src, alert2)
        self.assertEqual(r2.ghsa_suppressed, 1)
        self.assertEqual(alert2.call_count, 0)


if __name__ == "__main__":
    unittest.main()
