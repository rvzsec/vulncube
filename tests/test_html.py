# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Zyenra Security
"""HTML-source tests: text extraction, id extraction (incl. in attributes),
match gate, page-change mode, signal resolution, runner dedup.

No network: vulncube.feeds.html._get is patched to return canned HTML, and the
enrich/advisory lookups are patched.
"""
from __future__ import annotations

import shutil
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

from vulncube.config import Config, DEFAULT_CATEGORY
from vulncube.feeds.config import FeedSource
from vulncube.feeds.enrichbridge import CveSignal
from vulncube.feeds.fetch import FeedEntry
from vulncube.feeds.html import (
    _classify,
    fetch_html_entries,
    html_to_text,
    resolve_html_signals,
)

SAMPLE = """<!doctype html><html><head><title>  Acme
Releases 2026 </title></head>
<body>
<h1>Security Releases</h1>
<script>var leak = "CVE-9999-0000";</script>
<style>.x{content:"CVE-8888-0000"}</style>
<p>Fixed <a href="https://x/advisories/GHSA-aaaa-bbbb-cccc">GHSA-aaaa-bbbb-cccc</a>.</p>
<p>See <a href="https://x/tree/CVE-2026-11111">the patch</a> for details.</p>
<p>Also CVE-2026-22222 is addressed.</p>
</body></html>"""


def utc(s: str) -> datetime:
    return datetime.fromisoformat(s).replace(tzinfo=timezone.utc)


def _src(**kw) -> FeedSource:
    base = dict(
        name="Acme",
        url="https://acme.example/releases",
        format="html",
        category=DEFAULT_CATEGORY,
    )
    base.update(kw)
    return FeedSource(**base)


class TextTest(unittest.TestCase):
    def test_strips_tags_and_scripts(self) -> None:
        t = html_to_text(SAMPLE)
        self.assertIn("Security Releases", t)
        self.assertIn("the patch", t)
        self.assertNotIn("<", t)
        self.assertNotIn("CVE-9999-0000", t)  # inside <script>
        self.assertNotIn("CVE-8888-0000", t)  # inside <style>

    def test_classify(self) -> None:
        self.assertEqual(_classify("CVE-2026-1"), "cve")
        self.assertEqual(_classify("cve-2026-1"), "cve")
        self.assertEqual(_classify("GHSA-aaaa-bbbb-cccc"), "ghsa")
        self.assertEqual(_classify("DSA-1234-1"), "other")


class FetchTest(unittest.TestCase):
    def _fetch(self, src):
        with patch("vulncube.feeds.html._get", return_value=SAMPLE):
            return fetch_html_entries(src)

    def test_identifier_mode_extracts_from_attributes(self) -> None:
        src = _src(extract={"cves": {"from": "content", "regex": r"CVE-\d{4}-\d+"}})
        entries = self._fetch(src)
        ids = sorted(e.item_id for e in entries)
        # CVE in an href (CVE-2026-11111) and in text (CVE-2026-22222) both found;
        # the one inside <script> (CVE-9999-0000) is NOT.
        self.assertEqual(ids, ["CVE-2026-11111", "CVE-2026-22222"])
        self.assertTrue(all(e.fields["ident_type"] == "cve" for e in entries))
        self.assertTrue(all(e.title.startswith("Acme") and "2026" in e.title for e in entries))

    def test_multiple_extract_rules(self) -> None:
        src = _src(extract={
            "cves": {"from": "content", "regex": r"CVE-\d{4}-\d+"},
            "ghsa": {"from": "content", "regex": r"GHSA-\w{4}-\w{4}-\w{4}"},
        })
        entries = self._fetch(src)
        kinds = {e.item_id: e.fields["ident_type"] for e in entries}
        self.assertEqual(kinds.get("GHSA-aaaa-bbbb-cccc"), "ghsa")
        self.assertEqual(kinds.get("CVE-2026-11111"), "cve")

    def test_match_gate_blocks_non_matching_page(self) -> None:
        src = _src(
            match={"any": [{"field": "summary", "contains": ["no such words here"]}]},
            extract={"cves": {"from": "content", "regex": r"CVE-\d{4}-\d+"}},
        )
        self.assertEqual(self._fetch(src), [])

    def test_match_gate_passes_on_keyword(self) -> None:
        src = _src(
            match={"any": [{"field": "summary", "contains": ["Security Releases"]}]},
            extract={"cves": {"from": "content", "regex": r"CVE-\d{4}-\d+"}},
        )
        self.assertEqual(len(self._fetch(src)), 2)

    def test_page_change_mode_when_no_extract(self) -> None:
        src = _src(match={"any": [{"field": "summary", "contains": ["security"]}]})
        entries = self._fetch(src)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].fields["ident_type"], "page")
        self.assertEqual(entries[0].item_id, src.url.__str__())
        self.assertNotIn("<", entries[0].content)  # visible text only

    def test_page_title_parsed(self) -> None:
        src = _src()
        entries = self._fetch(src)  # page mode (no extract, no match)
        self.assertEqual(entries[0].title, "Acme Releases 2026")


class ResolveTest(unittest.TestCase):
    def setUp(self) -> None:
        self.sd = Path(tempfile.mkdtemp())

    def tearDown(self) -> None:
        shutil.rmtree(self.sd, ignore_errors=True)

    def _entry(self, ident, kind, content=""):
        return FeedEntry(
            item_id=ident, title="t", link="l", published=None, updated=None,
            summary="", content=content, fields={"ident": ident, "ident_type": kind},
        )

    def test_cve_enriched(self) -> None:
        src = _src(enrich=True, extract={"c": {"from": "content", "regex": "CVE"}})
        fake = [CveSignal(cve_id="CVE-2026-1", cvss_score=9.1, cvss_severity="critical")]
        with patch("vulncube.feeds.html.enrich_cves", return_value=fake) as m:
            sigs = resolve_html_signals(self._entry("CVE-2026-1", "cve"), src, self.sd, None, None)
        m.assert_called_once()
        self.assertEqual(sigs[0].cvss_score, 9.1)

    def test_cve_bare_when_enrich_off(self) -> None:
        src = _src(enrich=False, extract={"c": {"from": "content", "regex": "CVE"}})
        with patch("vulncube.feeds.html.enrich_cves") as m:
            sigs = resolve_html_signals(self._entry("CVE-2026-1", "cve"), src, self.sd, None, None)
        m.assert_not_called()
        self.assertEqual(sigs[0].cve_id, "CVE-2026-1")
        self.assertIsNone(sigs[0].cvss_score)

    def test_ghsa_resolved_via_advisory_api(self) -> None:
        src = _src(enrich=True, extract={"g": {"from": "content", "regex": "GHSA"}})
        adv = {"ghsa_id": "GHSA-aaaa-bbbb-cccc", "cve_id": "CVE-2026-5",
               "severity": "high", "cvss": {"score": 7.5, "vector_string": "V"}}
        with patch("vulncube.feeds.ghsa.fetch_advisory", return_value=adv):
            sigs = resolve_html_signals(
                self._entry("GHSA-aaaa-bbbb-cccc", "ghsa"), src, self.sd, None, None
            )
        self.assertEqual(sigs[0].cve_id, "CVE-2026-5")
        self.assertEqual(sigs[0].cvss_score, 7.5)

    def test_ghsa_falls_back_to_bare_on_lookup_failure(self) -> None:
        src = _src(enrich=True, extract={"g": {"from": "content", "regex": "GHSA"}})
        with patch("vulncube.feeds.ghsa.fetch_advisory", return_value=None):
            sigs = resolve_html_signals(
                self._entry("GHSA-aaaa-bbbb-cccc", "ghsa"), src, self.sd, None, None
            )
        self.assertEqual(sigs[0].cve_id, "GHSA-aaaa-bbbb-cccc")
        self.assertIsNone(sigs[0].cvss_score)

    def test_page_mode_enriches_cves_in_text(self) -> None:
        src = _src(enrich=True)
        entry = self._entry("", "page", content="fixed CVE-2026-0007 and CVE-2026-0008")
        fake = [CveSignal(cve_id="CVE-2026-0007"), CveSignal(cve_id="CVE-2026-0008")]
        with patch("vulncube.feeds.html.enrich_cves", return_value=fake) as m:
            resolve_html_signals(entry, src, self.sd, None, None)
        self.assertEqual(sorted(m.call_args[0][0]), ["CVE-2026-0007", "CVE-2026-0008"])


class _FakeNvdClient:
    def __init__(self, api_key=None, **kw):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def fetch_window(self, start, end):
        return []


class _FakeDatetime(datetime):
    _now: datetime | None = None

    @classmethod
    def now(cls, tz=None):
        assert cls._now is not None
        return cls._now.astimezone(tz) if tz is not None else cls._now


class RunnerTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.mkdtemp()

    def tearDown(self) -> None:
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _cfg(self):
        return Config(
            google_chat_webhook="https://chat.googleapis.com/v1/spaces/X/messages?key=k&token=t",
            state_dir=Path(self.tmpdir),
            severity_floor="low",
        )

    def _run(self, now, feed, alert_mock):
        from vulncube.runner import run_once
        _FakeDatetime._now = now
        with (
            patch("vulncube.runner.NvdClient", _FakeNvdClient),
            patch("vulncube.runner.datetime", _FakeDatetime),
            patch("vulncube.feeds.html._get", return_value=SAMPLE),
            patch("vulncube.feeds.notify.send_feed_alert", alert_mock),
        ):
            return run_once(self._cfg(), [], dry_run=False, feeds=[feed])

    def test_html_feed_sends_then_dedups(self) -> None:
        feed = _src(
            enrich=False,
            extract={"cves": {"from": "content", "regex": r"CVE-\d{4}-\d+"}},
        )
        alert = MagicMock()
        r1 = self._run(utc("2026-11-25T01:00:00"), feed, alert)
        self.assertEqual(r1.feed_sent, 2)       # two CVE ids on the page
        self.assertEqual(alert.call_count, 2)

        alert2 = MagicMock()
        r2 = self._run(utc("2026-11-25T02:00:00"), feed, alert2)
        self.assertEqual(r2.feed_sent, 0)       # same ids -> suppressed
        self.assertEqual(r2.feed_suppressed, 2)
        self.assertEqual(alert2.call_count, 0)


if __name__ == "__main__":
    unittest.main()
