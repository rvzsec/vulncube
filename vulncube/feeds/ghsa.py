# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Zyenra Security
"""GitHub Security Advisory (GHSA) sources.

GitHub's Advisory Database publishes ecosystem-scoped vulnerability advisories
that routinely land BEFORE the matching CVE appears in NVD. It exposes them as
a JSON REST API, not an Atom/RSS feed, so the Atom/RSS feed reader in
`vulncube.feeds.fetch` cannot consume it - this module is the JSON equivalent.

Ecosystem-agnostic by design: `ecosystem` is required (no default) and accepts
any GHSA ecosystem (see GHSA_ECOSYSTEMS). No ecosystem is privileged in the
logic; the operator names whichever ones match their stack.

A GHSA source is declarative, like a feed, but filters by ecosystem + optional
package allowlist + severity floor instead of regex match rules:

  ghsa:
    - name: "GHSA npm"
      ecosystem: npm              # any of GHSA_ECOSYSTEMS
      severity_floor: high        # low|medium|high|critical
      packages: []                # empty = whole ecosystem; or a package allowlist
      enrich: false               # true => also add KEV/EPSS via NVD/FIRST
      category: tier1             # reuses products.yaml categories

Each advisory already carries CVSS score + vector + severity + CVE id, so an
alert is fully populated with no NVD lookup. `enrich: true` is opt-in and only
adds KEV membership + authoritative EPSS (paced NVD/FIRST calls).

The fetched advisories are mapped onto the SAME `FeedEntry` / `CveSignal`
records the feed path uses, so dedup (`check_and_mark_feed`), the card
renderer (`send_feed_alert` / `send_feed_digest`) and the batch digest store
are all reused unchanged. Loaded with yaml.safe_load (NEVER yaml.load).
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from vulncube._logging import log
from vulncube.config import (
    DEFAULT_CATEGORY,
    SEVERITY_SCORES,
    AlertMode,
    BatchPeriod,
    Category,
    Severity,
)
from vulncube.feeds.enrichbridge import CveSignal
from vulncube.feeds.fetch import FeedEntry

# GitHub's documented advisory ecosystems (the `ecosystem` query parameter).
GHSA_ECOSYSTEMS = frozenset(
    {
        "composer", "go", "maven", "npm", "nuget", "pip", "pub",
        "rubygems", "rust", "erlang", "actions", "swift", "other",
    }
)

GHSA_API = "https://api.github.com/advisories"
# GHSA id shape: GHSA-xxxx-xxxx-xxxx (base32-ish). Validated before it is ever
# interpolated into the single-advisory URL (no path injection on a page value).
GHSA_ID_RE = re.compile(r"^GHSA(-[0-9a-zA-Z]{4}){3}$")
# Newest N advisories per ecosystem per run. Dedup collapses repeats, so this
# only has to exceed the volume published between two runs (hours apart). A
# fast-moving ecosystem rarely clears a dozen a day; 100 is deep headroom.
PER_PAGE = 100


class GhsaError(Exception):
    """GHSA fetch/parse failed. Non-fatal: the run continues with other sources."""


class GhsaSource(BaseModel):
    """One GHSA ecosystem to watch (category attrs already inlined)."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=1)
    ecosystem: str
    severity_floor: Severity = "high"
    packages: list[str] = Field(default_factory=list)
    enrich: bool = False
    alert_mode: AlertMode = "individual"
    category: str = DEFAULT_CATEGORY
    # Inlined from the category (same pattern as config.Product / FeedSource):
    batch_period: BatchPeriod = "daily"
    accent_color: str | None = None
    category_label: str | None = None

    @field_validator("ecosystem")
    @classmethod
    def _known_ecosystem(cls, v: str) -> str:
        key = v.strip().lower()
        if key not in GHSA_ECOSYSTEMS:
            raise ValueError(
                f"unknown ecosystem {v!r}. Known: {sorted(GHSA_ECOSYSTEMS)}"
            )
        return key

    @field_validator("packages")
    @classmethod
    def _norm_packages(cls, v: list[str]) -> list[str]:
        # Case-insensitive compare downstream; store lowercased, drop blanks.
        out: list[str] = []
        for p in v:
            s = (p or "").strip().lower()
            if s and s not in out:
                out.append(s)
        return out

    def floor_score(self) -> float:
        return SEVERITY_SCORES[self.severity_floor]

    # State store is shared with Atom/RSS feeds; namespace the key so a GHSA
    # source can never collide with (or be pruned by) a same-named feed.
    def state_key(self) -> str:
        return f"ghsa:{self.name}"


def load_ghsa(path: Path, categories: dict[str, Category]) -> list[GhsaSource]:
    """Load + validate ghsa.yaml against a known category map.

    Raises FileNotFoundError if absent (caller decides whether that is fatal -
    normally it just means "no GHSA sources configured"). Structural/value
    errors raise ValueError with a path-qualified message.
    """
    with path.open("r", encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    if not isinstance(data, dict):
        raise ValueError("ghsa.yaml root must be a mapping with a 'ghsa' key")

    raw_list = data.get("ghsa")
    if not isinstance(raw_list, list) or not raw_list:
        raise ValueError("ghsa.yaml must have a non-empty 'ghsa' list")

    seen_names: set[str] = set()
    out: list[GhsaSource] = []
    for i, entry in enumerate(raw_list):
        if not isinstance(entry, dict):
            raise ValueError(f"ghsa[{i}]: must be a mapping, got {type(entry).__name__}")

        cat_name = entry.get("category", DEFAULT_CATEGORY)
        if cat_name not in categories:
            raise ValueError(
                f"ghsa[{i}]: unknown category {cat_name!r}. "
                f"Known categories: {sorted(categories)}"
            )
        cat = categories[cat_name]

        payload = dict(entry)
        payload.setdefault("alert_mode", cat.alert_mode)
        payload["batch_period"] = cat.batch_period
        payload["accent_color"] = cat.accent_color
        payload["category_label"] = cat.label or (
            None if cat_name == DEFAULT_CATEGORY else cat_name
        )

        try:
            src = GhsaSource(**payload)
        except Exception as e:  # pydantic ValidationError et al.
            raise ValueError(f"ghsa[{i}] ({entry.get('name', '?')!r}): {e}") from e

        if src.name in seen_names:
            raise ValueError(f"ghsa[{i}]: duplicate source name {src.name!r}")
        seen_names.add(src.name)
        out.append(src)

    return out


# ---------- transport ----------

def fetch_ghsa(
    source: GhsaSource,
    token: str | None = None,
    timeout: float = 30.0,
    user_agent: str = "vulncube/0.2 (+https://github.com/rvzsec/vulncube)",
) -> list[dict[str, Any]]:
    """GET the newest advisories for `source.ecosystem`. Raises GhsaError.

    Unauthenticated works (60 req/hr); a token raises the limit to 5000/hr.
    One request per source per run, so unauthenticated is fine at hourly cadence.
    """
    headers = {
        "User-Agent": user_agent,
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    params = _build_params(source)
    try:
        with httpx.Client(timeout=timeout, headers=headers, follow_redirects=True) as client:
            resp = client.get(GHSA_API, params=params)
    except httpx.HTTPError as e:
        raise GhsaError(f"GHSA request failed: {e}") from e
    if resp.status_code >= 400:
        raise GhsaError(f"GHSA HTTP {resp.status_code}: {resp.text[:200]}")
    try:
        data = resp.json()
    except ValueError as e:
        raise GhsaError(f"GHSA response was not JSON: {e}") from e
    if not isinstance(data, list):
        raise GhsaError(f"GHSA response was not a JSON array: {type(data).__name__}")
    return data


def _build_params(source: GhsaSource) -> dict[str, str]:
    """Query params for the advisories API.

    When `packages` is set we pass `affects` so GitHub filters by package
    server-side: this catches advisories for a rarely-updated package that
    would fall outside the newest-`PER_PAGE`-by-published window, and it
    matches a project's split packages the way GitHub records them (so we do
    NOT re-filter by package on the client, which would drop those).
    """
    params = {
        "ecosystem": source.ecosystem,
        "per_page": str(PER_PAGE),
        "sort": "published",
        "direction": "desc",
    }
    if source.packages:
        params["affects"] = ",".join(source.packages)
    return params


# ---------- mapping (pure) ----------

def advisory_passes(source: GhsaSource, adv: dict[str, Any]) -> bool:
    """True if the advisory clears the source's severity floor.

    Package filtering is done server-side via `affects` (see _build_params),
    not here - re-checking the package list on the client would drop advisories
    GitHub returns against a project's split package names.
    """
    sev = (adv.get("severity") or "").strip().lower()
    score = SEVERITY_SCORES.get(sev)
    return score is not None and score >= source.floor_score()


def _advisory_packages(adv: dict[str, Any]) -> list[str]:
    names: list[str] = []
    for v in adv.get("vulnerabilities") or []:
        pkg = (v.get("package") or {}) if isinstance(v, dict) else {}
        n = (pkg.get("name") or "").strip().lower()
        if n and n not in names:
            names.append(n)
    return names


def advisory_to_entry(adv: dict[str, Any]) -> tuple[FeedEntry, list[CveSignal]]:
    """Map one GHSA advisory onto a (FeedEntry, [CveSignal]) pair.

    The signal is built from the advisory's own CVSS/severity/EPSS, so no NVD
    call is needed to render a complete card.
    """
    ghsa_id = (adv.get("ghsa_id") or "").strip()
    cve_id = (adv.get("cve_id") or "").strip()
    summary = (adv.get("summary") or "").strip()
    pkgs = _advisory_packages(adv)

    ident = ghsa_id or cve_id or "GHSA advisory"
    # Title carries the advisory id + first affected package so the card is
    # self-describing even before the CVE line.
    pkg_hint = f" [{pkgs[0]}]" if pkgs else ""
    title = f"{ident}{pkg_hint}: {summary}" if summary else f"{ident}{pkg_hint}"

    published = _parse_iso(adv.get("published_at"))
    updated = _parse_iso(adv.get("updated_at"))
    link = (adv.get("html_url") or "").strip()
    content = (adv.get("description") or summary or "").strip()

    entry = FeedEntry(
        item_id=ghsa_id or cve_id or link or title,
        title=title,
        link=link,
        published=published,
        updated=updated,
        summary=summary,
        content=content,
        fields={"ecosystem": _first_ecosystem(adv), "packages": ", ".join(pkgs)},
    )
    return entry, [advisory_to_signal(adv)]


def advisory_to_signal(adv: dict[str, Any]) -> CveSignal:
    """Build a CveSignal from one advisory's own CVSS/severity/EPSS (no NVD call).

    Shared by the GHSA phase and by HTML sources that resolve a GHSA id found
    on a page.
    """
    ghsa_id = (adv.get("ghsa_id") or "").strip()
    cve_id = (adv.get("cve_id") or "").strip()
    cvss = adv.get("cvss") or {}
    signal = CveSignal(
        cve_id=cve_id or ghsa_id,
        cvss_score=_as_float(cvss.get("score")),
        cvss_severity=(adv.get("severity") or None),
        cvss_vector=(cvss.get("vector_string") or None),
        kev=False,
        epss=_epss_fraction(adv.get("epss")),
    )
    signal.enriched = signal.cvss_score is not None or signal.epss is not None
    return signal


def fetch_advisory(
    ghsa_id: str,
    token: str | None = None,
    timeout: float = 20.0,
    user_agent: str = "vulncube/0.2 (+https://github.com/rvzsec/vulncube)",
) -> dict[str, Any] | None:
    """Look up one advisory by GHSA id. Returns the advisory dict, or None.

    Best-effort: any transport/parse failure returns None so an HTML source
    that found a GHSA id still alerts (with the bare id) when GitHub is down.
    """
    if not GHSA_ID_RE.match(ghsa_id or ""):
        return None
    headers = {
        "User-Agent": user_agent,
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        with httpx.Client(timeout=timeout, headers=headers, follow_redirects=True) as client:
            resp = client.get(f"{GHSA_API}/{ghsa_id}")
        if resp.status_code >= 400:
            log.warning("GHSA lookup %s: HTTP %d", ghsa_id, resp.status_code)
            return None
        data = resp.json()
    except (httpx.HTTPError, ValueError) as e:
        log.warning("GHSA lookup %s failed: %s", ghsa_id, e)
        return None
    return data if isinstance(data, dict) else None


def _first_ecosystem(adv: dict[str, Any]) -> str:
    for v in adv.get("vulnerabilities") or []:
        pkg = (v.get("package") or {}) if isinstance(v, dict) else {}
        eco = (pkg.get("ecosystem") or "").strip()
        if eco:
            return eco
    return ""


def _as_float(v: Any) -> float | None:
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    # GHSA uses 0.0 as "no score"; treat it as absent, not a real CVSS 0.
    return f if f > 0 else None


def _epss_fraction(v: Any) -> float | None:
    """GHSA epss is {percentage, percentile} where percentage is a 0..1 fraction."""
    if not isinstance(v, dict):
        return None
    return _as_float(v.get("percentage"))


def _parse_iso(raw: Any) -> datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    s = raw.strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        log.debug("unparseable GHSA timestamp: %r", raw)
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)
