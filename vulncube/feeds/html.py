# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Zyenra Security
"""Watch an arbitrary HTML release/advisory page (`format: html`).

Many vendors publish the authoritative, timely list of fixed CVEs on a plain
HTML release or changelog page, not in an Atom/RSS feed (php.net's archive is a
canonical example: the CVE ids live in the page, and often inside `href`
attributes, while the Atom feed carries only release names). This module makes
any such page a source, so vulncube stays a universal CVE-alerting tool rather than
one tied to feeds that happen to exist.

Two modes, chosen by whether the source defines `extract:` rules:

  identifier mode (extract present)
    Pull every CVE / GHSA / custom id out of the RAW page HTML with the
    operator's regex(es), and emit one entry PER id. Dedup is per id, so each
    new id on the page alerts exactly once. CVE ids enrich via NVD/KEV/EPSS;
    GHSA ids resolve via the GHSA advisory API (both best-effort).

  page-change mode (no extract)
    Emit one entry for the page; dedup on a hash of its VISIBLE TEXT, so it
    alerts when the readable content changes. Use it to watch a release page
    whose security content has no stable id yet.

Both modes honour `match:` as a gate: if the page does not match, nothing is
emitted. Parsing uses the stdlib html.parser (no new dependency, no XML entity
surface). All interpolated page text is attacker-influenced and is escaped by
the shared feed card renderer.
"""
from __future__ import annotations

import re
from html.parser import HTMLParser
from typing import Any

import httpx

from vulncube._logging import log
from vulncube.feeds.enrichbridge import CveSignal, enrich_cves
from vulncube.feeds.fetch import FeedEntry, FeedError
from vulncube.feeds.filter import entry_matches, run_extracts

# Cap the download so a pathological page cannot exhaust memory. Release pages
# are tens to a few hundred KB; 5 MB is deep headroom.
MAX_BYTES = 5 * 1024 * 1024
# Context shown around each extracted id on the card.
SNIPPET_PAD = 120

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
# Drop <script>/<style> bodies before id extraction so a JS string literal
# like "CVE-9999-0000" is never mistaken for a real advisory on the page.
_SCRIPT_RE = re.compile(r"(?is)<(script|style)\b[^>]*>.*?</\1\s*>")


def fetch_html_entries(
    feed: Any,
    timeout: float = 30.0,
    user_agent: str = "vulncube/0.2 (+https://github.com/rvzsec/vulncube)",
) -> list[FeedEntry]:
    """Fetch the page, gate on `match`, and return entries. Raises FeedError.

    Returns one entry per extracted id (identifier mode) or a single page
    entry (page-change mode). An empty list means the page did not match or
    had no ids to alert on - a normal, non-error outcome.
    """
    raw = _get(str(feed.url), timeout, user_agent)
    text = html_to_text(raw)
    page_title = _page_title(raw) or feed.name
    # Extract/match against the markup with <script>/<style> bodies removed:
    # ids in href/attrs are kept, JS/CSS string literals are not.
    markup = _SCRIPT_RE.sub(" ", raw)

    # Gate: build a page-level entry and test it against match. `content` is the
    # script-free markup so a regex rule can match ids in attributes; `summary`
    # is the visible text so a keyword rule reads cleanly either way.
    gate = FeedEntry(
        item_id=str(feed.url),
        title=page_title,
        link=str(feed.url),
        published=None,
        updated=None,
        summary=text,
        content=markup,
    )
    if not entry_matches(gate, feed.match):
        return []

    if not feed.extract:
        # Page-change mode: one entry, dedup on visible text (set as content so
        # the shared hash_feed_entry signature tracks readable changes, not
        # markup/attribute churn).
        return [
            FeedEntry(
                item_id=str(feed.url),
                title=page_title,
                link=str(feed.url),
                published=None,
                updated=None,
                summary=text,
                content=text,
                fields={"ident_type": "page"},
            )
        ]

    # Identifier mode: extract ids from the raw html, one entry per unique id.
    found = run_extracts(gate, feed.extract)  # {rule_name: [id, ...]}
    seen: dict[str, str] = {}  # id -> kind, first occurrence wins
    for ids in found.values():
        for ident in ids:
            if ident not in seen:
                seen[ident] = _classify(ident)

    entries: list[FeedEntry] = []
    for ident, kind in seen.items():
        entries.append(
            FeedEntry(
                item_id=ident,
                title=f"{page_title}: {ident}",
                link=str(feed.url),
                published=None,
                updated=None,
                summary=_snippet(markup, ident),
                content=_snippet(markup, ident),
                fields={"ident": ident, "ident_type": kind},
            )
        )
    log.info("html %r: %d id(s) extracted", feed.name, len(entries))
    return entries


def resolve_html_signals(
    entry: FeedEntry,
    feed: Any,
    state_dir: Any,
    nvd_api_key: str | None,
    github_token: str | None,
) -> list[CveSignal]:
    """Turn one html entry into CVE signal(s). Best-effort; honours feed.enrich.

    - page entry : enrich every CVE id found in the page text (when enrich on).
    - cve id      : enrich via NVD/KEV/EPSS (when enrich on), else the bare id.
    - ghsa id     : resolve via the GHSA advisory API (when enrich on), else bare.
    - other id    : the bare id (no lookup table for arbitrary schemes).
    """
    kind = entry.fields.get("ident_type", "page")
    ident = entry.fields.get("ident", "")

    if kind == "page":
        if not feed.enrich:
            return []
        cve_ids: list[str] = []
        for m in CVE_RE.finditer(entry.content):
            v = m.group(0).upper()
            if v not in cve_ids:
                cve_ids.append(v)
        return enrich_cves(cve_ids, state_dir, nvd_api_key) if cve_ids else []

    if not feed.enrich:
        return [CveSignal(cve_id=ident)]

    if kind == "cve":
        sigs = enrich_cves([ident], state_dir, nvd_api_key)
        return sigs or [CveSignal(cve_id=ident)]

    if kind == "ghsa":
        # Imported here so the html path pays for the ghsa module only when a
        # GHSA id actually needs resolving.
        from vulncube.feeds.ghsa import advisory_to_signal, fetch_advisory

        adv = fetch_advisory(ident, github_token)
        if adv:
            return [advisory_to_signal(adv)]
        return [CveSignal(cve_id=ident)]

    return [CveSignal(cve_id=ident)]


# ---------- parsing (pure) ----------

def _classify(ident: str) -> str:
    up = ident.upper()
    if up.startswith("CVE-"):
        return "cve"
    if up.startswith("GHSA-"):
        return "ghsa"
    return "other"


class _TextExtractor(HTMLParser):
    """Collect visible text, dropping <script>/<style> bodies."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag: str, attrs: Any) -> None:
        if tag in ("script", "style"):
            self._skip += 1

    def handle_endtag(self, tag: str) -> None:
        if tag in ("script", "style") and self._skip:
            self._skip -= 1

    def handle_data(self, data: str) -> None:
        if not self._skip:
            self.parts.append(data)


def html_to_text(raw: str) -> str:
    """Strip tags to a single whitespace-collapsed line of visible text."""
    p = _TextExtractor()
    try:
        p.feed(raw)
    except Exception as e:  # malformed html must not crash the run
        log.debug("html parse degraded: %s", e)
    return re.sub(r"\s+", " ", " ".join(p.parts)).strip()


def _page_title(raw: str) -> str:
    m = _TITLE_RE.search(raw)
    if not m:
        return ""
    return re.sub(r"\s+", " ", m.group(1)).strip()


def _snippet(raw: str, ident: str) -> str:
    """A short, tag-stripped window of context around an id's first occurrence."""
    i = raw.find(ident)
    if i < 0:
        return ident
    window = raw[max(0, i - SNIPPET_PAD): i + len(ident) + SNIPPET_PAD]
    return html_to_text(window)


# ---------- transport ----------

def _get(url: str, timeout: float, user_agent: str) -> str:
    headers = {"User-Agent": user_agent, "Accept": "text/html, application/xhtml+xml, */*"}
    try:
        with httpx.Client(timeout=timeout, headers=headers, follow_redirects=True) as client:
            resp = client.get(url)
    except httpx.HTTPError as e:
        raise FeedError(f"html request failed: {e}") from e
    if resp.status_code >= 400:
        raise FeedError(f"html HTTP {resp.status_code}: {resp.text[:200]}")
    raw = resp.content[:MAX_BYTES]
    return raw.decode(resp.encoding or "utf-8", errors="replace")
