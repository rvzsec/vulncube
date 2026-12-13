# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Zyenra Security
"""One poll cycle.

Pure orchestration: fetch -> enrich -> match -> dedup -> alert -> persist.
No `click`, no `sys.exit`, no stdout writes. Returns a `RunReport` or raises
a typed exception that `cli.py` translates into an exit code.

This is the seam between "what does vulncube do" (here) and "what's the CLI
contract" (cli.py).
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from vulncube._logging import log
from vulncube.config import BatchPeriod, Config, Product
from vulncube.enrich import EnrichError, fetch_epss, fetch_kev
from vulncube.matcher import Match, find_matches
from vulncube.notifier import (
    NotifyError,
    match_to_entry,
    send_alert,
    send_digest_alert,
)
from vulncube.nvd import NvdClient, NvdError
from vulncube.state import (
    audit_alert,
    check_and_mark,
    compute_window,
    hash_alert,
    load_pending,
    load_recent,
    save_pending,
    save_recent,
    write_last_run,
)


@dataclass
class RunReport:
    """Result of one poll cycle. The CLI prints this; tests assert on it."""

    cves_fetched: int = 0
    matched: int = 0
    sent: int = 0
    updated: int = 0
    suppressed: int = 0
    batch_digests: int = 0
    batch_individual: int = 0
    window_start: datetime | None = None
    window_end: datetime | None = None
    # Feed phase counters (custom Atom/RSS sources).
    feed_sent: int = 0
    feed_updated: int = 0
    feed_suppressed: int = 0
    # GHSA phase counters (GitHub Security Advisory sources).
    ghsa_sent: int = 0
    ghsa_updated: int = 0
    ghsa_suppressed: int = 0

    @property
    def summary_line(self) -> str:
        parts = [f"sent={self.sent}", f"updated={self.updated}", f"suppressed={self.suppressed}"]
        if self.batch_digests:
            parts.append(f"batch_digests={self.batch_digests}")
            parts.append(f"batch_cves={self.batch_individual}")
        if self.feed_sent or self.feed_updated or self.feed_suppressed:
            parts.append(f"feed_sent={self.feed_sent}")
            parts.append(f"feed_updated={self.feed_updated}")
            parts.append(f"feed_suppressed={self.feed_suppressed}")
        if self.ghsa_sent or self.ghsa_updated or self.ghsa_suppressed:
            parts.append(f"ghsa_sent={self.ghsa_sent}")
            parts.append(f"ghsa_updated={self.ghsa_updated}")
            parts.append(f"ghsa_suppressed={self.ghsa_suppressed}")
        return " ".join(parts)


class RunnerError(Exception):
    """Base for runner failures the CLI translates to non-zero exits."""

    exit_code: int = 1


class NvdFailure(RunnerError):
    """NVD fetch failed; do NOT advance last_run; next run retries window."""

    exit_code = 2


class EnrichFailure(RunnerError):
    """KEV enrichment failed and no usable cache; do NOT advance last_run."""

    exit_code = 2


class DeliveryFailure(RunnerError):
    """Webhook (or post-webhook state save) failed mid-batch.

    Already-sent individual CVEs are durable on disk; the failing CVE's hash
    is rolled back so the next run retries it. Accumulated digest entries
    stay in pending_batches.json so a failed (or never-attempted) flush is
    retried on the next run. last_run NOT advanced.
    """

    exit_code = 3


def _audit_one(
    cfg: Config,
    cve: Any,
    is_update: bool,
    kev: bool,
    epss: float | None,
    match: Any,
    now: datetime,
    dry_run: bool,
) -> None:
    """Audit-log one alert (best-effort, disk-full must not block)."""
    try:
        audit_alert(
            cfg.state_dir,
            {
                "ts": now.isoformat(timespec="seconds"),
                "cve": cve.cve_id,
                "is_update": is_update,
                "kev": kev,
                "epss": epss,
                "cvss": cve.cvss_score,
                "severity": cve.cvss_severity,
                "products": [p.name for p in match.products],
                "dry_run": dry_run,
            },
        )
    except OSError as audit_err:
        log.warning("audit log write failed for %s: %s", cve.cve_id, audit_err)


def _audit_digest(
    cfg: Config,
    tier_name: str,
    entry: dict[str, Any],
    now: datetime,
    dry_run: bool,
) -> None:
    """Audit-log one tier-digest entry (best-effort, disk-full must not block)."""
    try:
        audit_alert(
            cfg.state_dir,
            {
                "ts": now.isoformat(timespec="seconds"),
                "cve": entry["cve_id"],
                "is_update": False,
                "kev": bool(entry.get("kev")),
                "epss": entry.get("epss"),
                "cvss": entry.get("cvss_score"),
                "severity": entry.get("severity"),
                "products": entry.get("products") or [tier_name],
                "tier": tier_name,
                "digest": True,
                "dry_run": dry_run,
            },
        )
    except OSError as audit_err:
        log.warning("audit log write failed for %s: %s", entry["cve_id"], audit_err)


def _period_delta(period: BatchPeriod) -> timedelta:
    """Digest cadence -> timedelta. daily = 1 day, weekly = 7 days."""
    return timedelta(days=7) if period == "weekly" else timedelta(days=1)


def _bucket_period(period_map: dict[str, BatchPeriod], name: str) -> BatchPeriod:
    """Effective digest period for a tier bucket (defaults to daily)."""
    p = period_map.get(name)
    return p if p is not None else "daily"


def run_once(
    cfg: Config,
    products: list[Product],
    dry_run: bool,
    webhook_url: str | None = None,
    feeds: list[Any] | None = None,
    ghsa: list[Any] | None = None,
) -> RunReport:
    """Execute one poll cycle.

    `webhook_url` defaults to `str(cfg.google_chat_webhook)` - extracted as
    a parameter so tests can drive the runner without a real URL.

    `feeds` is an optional list of vulncube.feeds.config.FeedSource. When provided,
    a feed phase runs after the NVD phase (same webhook, same `now`). Feed
    fetch/parse failures are non-fatal; a feed webhook failure rolls back that
    entry's seen-mark and raises DeliveryFailure like the NVD path.

    `ghsa` is an optional list of vulncube.feeds.ghsa.GhsaSource. When provided, a
    GHSA phase runs after the feed phase with the same non-fatal-fetch /
    rollback-on-delivery-failure contract.
    """
    now = datetime.now(timezone.utc)
    start, end = compute_window(
        cfg.state_dir,
        now,
        overlap_minutes=cfg.poll_overlap_minutes,
        max_lookback_hours=cfg.max_lookback_hours,
    )
    report = RunReport(window_start=start, window_end=end)

    log.info(
        "window %s -> %s (%.1fh)",
        start.isoformat(timespec="seconds"),
        end.isoformat(timespec="seconds"),
        (end - start).total_seconds() / 3600,
    )

    # 1. fetch NVD
    cves = []
    try:
        with NvdClient(api_key=cfg.nvd_api_key) as client:
            for cve in client.fetch_window(start, end):
                cves.append(cve)
    except NvdError as e:
        raise NvdFailure(f"NVD failure: {e}") from e

    report.cves_fetched = len(cves)
    log.info("NVD returned %d CVE(s) in window", len(cves))

    # 2. enrich + match + gate (skipped entirely on an empty window)
    matches: list[Match] = []
    if cves:
        try:
            kev_map = fetch_kev(cfg.state_dir)
        except EnrichError as e:
            raise EnrichFailure(f"KEV failure: {e}") from e
        epss_map = fetch_epss([c.cve_id for c in cves])
        matches = find_matches(cves, products, cfg, kev_map, epss_map)
    report.matched = len(matches)
    log.info("%d CVE(s) matched products and passed gate", len(matches))

    # 3. delivery phase - runs even with zero matches so accumulated
    #    digests still flush when their period comes due.
    recent = load_recent(cfg.state_dir)
    pending = load_pending(cfg.state_dir)
    # Drop buckets for tiers that no longer exist in config.
    valid_tiers = {p.category for p in products}
    for stale in [n for n in pending if n not in valid_tiers]:
        del pending[stale]

    url = webhook_url if webhook_url is not None else str(cfg.google_chat_webhook)
    # Batch period + accent color + display label come from the product's
    # category; every product in a tier shares them, so lookups are keyed by
    # tier name.
    period_map: dict[str, BatchPeriod] = {p.category: p.batch_period for p in products}
    accent_map: dict[str, str | None] = {p.category: p.accent_color for p in products}
    label_map: dict[str, str | None] = {}
    for p in products:
        if p.category not in label_map:
            label_map[p.category] = p.category_label or p.category

    # Route each match. Individual-mode products alert immediately (one card
    # per CVE, dedup via recent.json). Batch-mode products accumulate entries
    # in pending_batches.json keyed by TIER (category) and flush as ONE digest
    # per tier when the period elapses - grouped by product inside the card.
    # A CVE matching BOTH types gets the individual alert AND a line in the
    # tier digest (mirrors the old dual behavior).
    individual_queue: list[tuple[Match, bool]] = []  # (match, is_update)

    for m in matches:
        cid = m.cve.cve_id
        cid_in_recent = cid in recent  # snapshot before individual marks it
        batch_products = [p for p in m.products if p.alert_mode == "batch"]
        individual_products = [p for p in m.products if p.alert_mode == "individual"]

        if individual_products:
            should_alert, is_update = check_and_mark(
                recent,
                cid,
                m.cve.cvss_score,
                m.kev,
                m.epss,
                m.cve.vuln_status,
                now,
            )
            if not should_alert:
                report.suppressed += 1
                continue
            # Suppress UPDATED re-alerts unless explicitly enabled in config.
            if is_update and not cfg.alert_on_update:
                report.suppressed += 1
                continue
            individual_queue.append((m, is_update))

        if not batch_products or cid_in_recent:
            # Already alerted (individual or a previous flush) - skip.
            if batch_products and cid_in_recent:
                report.suppressed += 1
            continue

        # Group the matched batch products by tier; a CVE matching products
        # in several tiers lands in each tier's digest.
        by_tier: dict[str, list[str]] = {}
        for bp in batch_products:
            by_tier.setdefault(bp.category, []).append(bp.name)

        for tier_name, prod_names in by_tier.items():
            bucket = pending.setdefault(
                tier_name, {"period_start": None, "next_due": None, "entries": []}
            )
            entry = match_to_entry(m)
            entry["products"] = sorted(prod_names)
            existing = next(
                (e for e in bucket["entries"] if e["cve_id"] == cid), None
            )
            if existing is not None:
                # NVD re-emitted the same CVE inside the window - refresh.
                existing.update(entry)
            else:
                if bucket["period_start"] is None:
                    bucket["period_start"] = now.isoformat()
                    bucket["next_due"] = (
                        now + _period_delta(_bucket_period(period_map, tier_name))
                    ).isoformat()
                bucket["entries"].append(entry)

    delivery_error: DeliveryFailure | None = None

    # --- individual alerts (one cardsV2 per CVE) ---
    for m, is_update in individual_queue:
        try:
            send_alert(url, m, is_update, dry_run=dry_run)
        except NotifyError as e:
            log.error("webhook FAILED on %s: %s", m.cve.cve_id, e)
            recent.pop(m.cve.cve_id, None)
            try:
                save_recent(cfg.state_dir, recent, now)
            except OSError as save_err:
                log.warning("save_recent failed during rollback: %s", save_err)
            delivery_error = DeliveryFailure(f"webhook failed on {m.cve.cve_id}: {e}")
            break

        try:
            save_recent(cfg.state_dir, recent, now)
        except OSError as save_err:
            log.error(
                "state save FAILED after sending %s: %s", m.cve.cve_id, save_err
            )
            delivery_error = DeliveryFailure(
                f"state save failed after webhook on {m.cve.cve_id}: {save_err}"
            )
            break

        report.sent += 1
        if is_update:
            report.updated += 1

        _audit_one(cfg, m.cve, is_update, m.kev, m.epss, m, now, dry_run)

    # --- flush due pending digests (ONE cardsV2 per tier) ---
    if delivery_error is None:
        for tier_name, bucket in pending.items():
            entries = bucket.get("entries") or []
            if not entries:
                continue
            due = (
                datetime.fromisoformat(bucket["next_due"])
                if bucket.get("next_due")
                else None
            )
            if due is None or now < due:
                continue
            try:
                send_digest_alert(
                    url, tier_name, entries,
                    dry_run=dry_run,
                    accent_color=accent_map.get(tier_name),
                    category=label_map.get(tier_name),
                )
            except NotifyError as e:
                log.error(
                    "digest webhook FAILED for %s (%d CVEs): %s",
                    tier_name, len(entries), e,
                )
                # Entries stay pending; the next run retries the flush.
                delivery_error = DeliveryFailure(
                    f"digest webhook failed for {tier_name}: {e}"
                )
                break

            # Mark flushed CVEs in recent.json so they never re-alert.
            for e in entries:
                recent[e["cve_id"]] = {
                    "hash": hash_alert(
                        e["cve_id"],
                        e.get("cvss_score"),
                        bool(e.get("kev")),
                        e.get("epss"),
                        e.get("vuln_status", ""),
                    ),
                    "seen_at": now.isoformat(),
                }
            try:
                save_recent(cfg.state_dir, recent, now)
            except OSError as save_err:
                log.error(
                    "state save FAILED after digest for %s: %s",
                    tier_name, save_err,
                )
                delivery_error = DeliveryFailure(
                    f"state save failed after digest {tier_name}: {save_err}"
                )
                break

            report.batch_digests += 1
            report.batch_individual += len(entries)
            for e in entries:
                _audit_digest(cfg, tier_name, e, now, dry_run)

            bucket["entries"] = []
            bucket["period_start"] = now.isoformat()
            bucket["next_due"] = (
                now + _period_delta(_bucket_period(period_map, tier_name))
            ).isoformat()

    # Persist pending on BOTH paths: entries added this run must survive a
    # mid-run failure, and flushed buckets are pruned by save_pending.
    try:
        save_pending(cfg.state_dir, pending)
    except OSError as save_err:
        log.error("pending state save FAILED: %s", save_err)
        if delivery_error is None:
            delivery_error = DeliveryFailure(
                f"pending state save failed: {save_err}"
            )

    # 4. feed phase - custom Atom/RSS sources. Runs only if the NVD phase
    #    delivered cleanly (a prior delivery error rolls the window back, so
    #    feeds retry next cycle too). Per-feed fetch failures are non-fatal.
    if feeds and delivery_error is None:
        try:
            _run_feed_phase(cfg, feeds, dry_run, url, now, report)
        except DeliveryFailure as e:
            delivery_error = e

    # 5. GHSA phase - GitHub Security Advisory sources (JSON API). Same
    #    gating as the feed phase: runs only after clean delivery upstream.
    if ghsa and delivery_error is None:
        try:
            _run_ghsa_phase(cfg, ghsa, dry_run, url, now, report)
        except DeliveryFailure as e:
            delivery_error = e

    log.info(report.summary_line + f" dry_run={dry_run}")

    if delivery_error is not None:
        raise delivery_error

    if not dry_run:
        write_last_run(cfg.state_dir, now)

    return report


def _run_feed_phase(
    cfg: Config,
    feeds: list[Any],
    dry_run: bool,
    url: str,
    now: datetime,
    report: RunReport,
) -> None:
    """Fetch, filter, dedup, enrich, and alert each configured feed.

    Imports are local so the NVD-only path never pays for the feeds package
    (and so defusedxml is only required when feeds are actually configured).
    """
    from vulncube.feeds.enrichbridge import enrich_cves
    from vulncube.feeds.fetch import FeedError, fetch_feed
    from vulncube.feeds.filter import entry_matches, run_extracts
    from vulncube.feeds.html import fetch_html_entries, resolve_html_signals
    from vulncube.feeds.notify import entry_to_pending, send_feed_alert, send_feed_digest
    from vulncube.notifier import NotifyError
    from vulncube.state import (
        check_and_mark_feed,
        hash_feed_entry,
        load_feed_pending,
        load_feed_seen,
        save_feed_pending,
        save_feed_seen,
    )

    feed_seen = load_feed_seen(cfg.state_dir)
    feed_pending = load_feed_pending(cfg.state_dir)
    # Batch cadence + presentation, keyed by feed name.
    period_map = {f.name: f.batch_period for f in feeds}
    accent_map = {f.name: f.accent_color for f in feeds}
    label_map = {f.name: f.category_label for f in feeds}
    # Drop pending buckets for feeds that no longer exist in config.
    valid = {f.name for f in feeds}
    for stale in [n for n in feed_pending if n not in valid]:
        del feed_pending[stale]
    delivery_error: DeliveryFailure | None = None

    def _resolve_signals(entry: Any, feed: Any) -> list[Any]:
        entry.extracted = run_extracts(entry, feed.extract)
        if not feed.enrich:
            return []
        cve_ids = entry.extracted.get("cves") or []
        if not cve_ids:
            import re as _re

            cve_ids = []
            for m in _re.finditer(r"CVE-\d{4}-\d{4,7}", entry.content):
                if m.group(0) not in cve_ids:
                    cve_ids.append(m.group(0))
        if not cve_ids:
            return []
        return enrich_cves(cve_ids, cfg.state_dir, cfg.nvd_api_key)

    for feed in feeds:
        try:
            if feed.format == "html":
                # The html fetch applies the page-level match gate itself and
                # returns per-id (or one page-change) entries already.
                entries = fetch_html_entries(feed)
            else:
                entries = fetch_feed(str(feed.url), feed.format)
        except FeedError as e:
            # A broken/unreachable feed must not fail the whole run.
            log.warning("feed %r fetch failed: %s", feed.name, e)
            continue

        log.info("feed %r returned %d entr(y/ies)", feed.name, len(entries))

        for entry in entries:
            # html entries were already gated at the page level; re-matching the
            # per-id snippet would wrongly drop ids whose context lacks the term.
            if feed.format != "html" and not entry_matches(entry, feed.match):
                continue

            stamp = ""
            if entry.updated:
                stamp = entry.updated.isoformat()
            elif entry.published:
                stamp = entry.published.isoformat()
            sig = hash_feed_entry(entry.title, stamp, entry.content)

            should_alert, is_update = check_and_mark_feed(
                feed_seen, feed.name, entry.item_id, sig, now
            )
            if not should_alert:
                report.feed_suppressed += 1
                continue
            if is_update and not cfg.alert_on_update:
                report.feed_suppressed += 1
                continue

            if feed.format == "html":
                signals = resolve_html_signals(
                    entry, feed, cfg.state_dir, cfg.nvd_api_key, cfg.github_token
                )
            else:
                signals = _resolve_signals(entry, feed)

            if feed.alert_mode == "batch":
                # Accumulate; flushed as one digest when the period elapses.
                bucket = feed_pending.setdefault(
                    feed.name, {"period_start": None, "next_due": None, "entries": []}
                )
                if bucket["period_start"] is None:
                    bucket["period_start"] = now.isoformat()
                    bucket["next_due"] = (now + _period_delta(feed.batch_period)).isoformat()
                bucket["entries"].append(entry_to_pending(entry, signals))
                continue

            try:
                send_feed_alert(
                    url, feed.name, entry, signals, is_update,
                    dry_run=dry_run,
                    accent_color=feed.accent_color,
                    category_label=feed.category_label,
                )
            except NotifyError as e:
                log.error("feed webhook FAILED on %r/%s: %s", feed.name, entry.item_id, e)
                # Roll back this entry's seen-mark so it re-fires next run.
                bucket = feed_seen.get(feed.name)
                if bucket is not None:
                    bucket.pop(entry.item_id, None)
                delivery_error = DeliveryFailure(
                    f"feed webhook failed on {feed.name}/{entry.item_id}: {e}"
                )
                break

            report.feed_sent += 1
            if is_update:
                report.feed_updated += 1

        if delivery_error is not None:
            break

    # Flush due batch digests (ONE card per feed). Runs even with zero new
    # entries so an accumulated digest flushes when its period comes due.
    if delivery_error is None:
        for feed_name, bucket in feed_pending.items():
            entries_b = bucket.get("entries") or []
            if not entries_b:
                continue
            due = (
                datetime.fromisoformat(bucket["next_due"]) if bucket.get("next_due") else None
            )
            if due is None or now < due:
                continue
            try:
                send_feed_digest(
                    url, feed_name, entries_b,
                    dry_run=dry_run,
                    accent_color=accent_map.get(feed_name),
                    category_label=label_map.get(feed_name),
                )
            except NotifyError as e:
                log.error("feed digest webhook FAILED for %r: %s", feed_name, e)
                delivery_error = DeliveryFailure(f"feed digest failed for {feed_name}: {e}")
                break
            report.feed_sent += len(entries_b)
            bucket["entries"] = []
            bucket["period_start"] = now.isoformat()
            bucket["next_due"] = (
                now + _period_delta(period_map.get(feed_name, "daily"))
            ).isoformat()

    # Persist seen + pending on all paths (seen prunes scrolled-off entries).
    try:
        save_feed_seen(cfg.state_dir, feed_seen, now)
    except OSError as save_err:
        log.error("feed_seen save FAILED: %s", save_err)
        if delivery_error is None:
            delivery_error = DeliveryFailure(f"feed_seen save failed: {save_err}")
    try:
        save_feed_pending(cfg.state_dir, feed_pending)
    except OSError as save_err:
        log.error("feed_pending save FAILED: %s", save_err)
        if delivery_error is None:
            delivery_error = DeliveryFailure(f"feed_pending save failed: {save_err}")

    if delivery_error is not None:
        raise delivery_error


# GHSA sources keep a separate state store from Atom/RSS feeds so the feed
# phase's stale-bucket prune never deletes a GHSA source's seen marks.
GHSA_SEEN_FILE = "ghsa_seen.json"
GHSA_PENDING_FILE = "ghsa_pending.json"


def _merge_enriched(base: Any, enriched: list[Any]) -> Any:
    """Overlay a KEV/EPSS enrichment onto a GHSA-derived signal.

    GHSA already supplies CVSS + severity; enrichment adds KEV membership and
    authoritative EPSS. Keep GHSA's CVSS when NVD has none (e.g. not yet in NVD).
    """
    match = next((e for e in enriched if e.cve_id == base.cve_id), None)
    if match is None:
        return base
    if match.cvss_score is not None:
        base.cvss_score = match.cvss_score
        base.cvss_severity = match.cvss_severity or base.cvss_severity
        base.cvss_vector = match.cvss_vector or base.cvss_vector
    base.kev = base.kev or match.kev
    base.kev_name = match.kev_name or base.kev_name
    if match.epss is not None:
        base.epss = match.epss
    base.enriched = True
    return base


def _run_ghsa_phase(
    cfg: Config,
    sources: list[Any],
    dry_run: bool,
    url: str,
    now: datetime,
    report: RunReport,
) -> None:
    """Fetch, gate, dedup, (optionally enrich) and alert each GHSA source.

    Mirrors `_run_feed_phase`: per-source fetch failures are non-fatal; a
    webhook failure rolls back that advisory's seen-mark and raises
    DeliveryFailure so the window is not advanced and the next run retries.
    Local imports keep the GHSA/feeds packages off the NVD-only hot path.
    """
    from vulncube.feeds.enrichbridge import enrich_cves
    from vulncube.feeds.ghsa import (
        GhsaError,
        advisory_passes,
        advisory_to_entry,
        fetch_ghsa,
    )
    from vulncube.feeds.notify import entry_to_pending, send_feed_alert, send_feed_digest
    from vulncube.notifier import NotifyError
    from vulncube.state import (
        check_and_mark_feed,
        hash_feed_entry,
        load_feed_pending,
        load_feed_seen,
        save_feed_pending,
        save_feed_seen,
    )

    token = cfg.github_token
    seen = load_feed_seen(cfg.state_dir, GHSA_SEEN_FILE)
    pending = load_feed_pending(cfg.state_dir, GHSA_PENDING_FILE)
    period_map = {s.state_key(): s.batch_period for s in sources}
    accent_map = {s.state_key(): s.accent_color for s in sources}
    label_map = {s.state_key(): s.category_label for s in sources}
    valid = {s.state_key() for s in sources}
    for stale in [n for n in pending if n not in valid]:
        del pending[stale]
    delivery_error: DeliveryFailure | None = None

    for src in sources:
        key = src.state_key()
        try:
            advisories = fetch_ghsa(src, token=token)
        except GhsaError as e:
            log.warning("GHSA source %r fetch failed: %s", src.name, e)
            continue

        gated = [a for a in advisories if advisory_passes(src, a)]
        log.info(
            "GHSA %r: %d advisor(y/ies), %d past floor/package filter",
            src.name, len(advisories), len(gated),
        )

        for adv in gated:
            entry, signals = advisory_to_entry(adv)

            stamp = ""
            if entry.updated:
                stamp = entry.updated.isoformat()
            elif entry.published:
                stamp = entry.published.isoformat()
            sig = hash_feed_entry(entry.title, stamp, entry.content)

            should_alert, is_update = check_and_mark_feed(
                seen, key, entry.item_id, sig, now
            )
            if not should_alert:
                report.ghsa_suppressed += 1
                continue
            if is_update and not cfg.alert_on_update:
                report.ghsa_suppressed += 1
                continue

            if src.enrich:
                cve_ids = [s.cve_id for s in signals if s.cve_id.startswith("CVE-")]
                if cve_ids:
                    enriched = enrich_cves(cve_ids, cfg.state_dir, cfg.nvd_api_key)
                    signals = [_merge_enriched(s, enriched) for s in signals]

            if src.alert_mode == "batch":
                bucket = pending.setdefault(
                    key, {"period_start": None, "next_due": None, "entries": []}
                )
                if bucket["period_start"] is None:
                    bucket["period_start"] = now.isoformat()
                    bucket["next_due"] = (now + _period_delta(src.batch_period)).isoformat()
                bucket["entries"].append(entry_to_pending(entry, signals))
                continue

            try:
                send_feed_alert(
                    url, src.name, entry, signals, is_update,
                    dry_run=dry_run,
                    accent_color=src.accent_color,
                    category_label=src.category_label,
                )
            except NotifyError as e:
                log.error("GHSA webhook FAILED on %r/%s: %s", src.name, entry.item_id, e)
                bucket = seen.get(key)
                if bucket is not None:
                    bucket.pop(entry.item_id, None)
                delivery_error = DeliveryFailure(
                    f"GHSA webhook failed on {src.name}/{entry.item_id}: {e}"
                )
                break

            report.ghsa_sent += 1
            if is_update:
                report.ghsa_updated += 1

        if delivery_error is not None:
            break

    # Flush due batch digests (ONE card per source).
    if delivery_error is None:
        for key, bucket in pending.items():
            entries_b = bucket.get("entries") or []
            if not entries_b:
                continue
            due = (
                datetime.fromisoformat(bucket["next_due"]) if bucket.get("next_due") else None
            )
            if due is None or now < due:
                continue
            display = key[len("ghsa:"):] if key.startswith("ghsa:") else key
            try:
                send_feed_digest(
                    url, display, entries_b,
                    dry_run=dry_run,
                    accent_color=accent_map.get(key),
                    category_label=label_map.get(key),
                )
            except NotifyError as e:
                log.error("GHSA digest webhook FAILED for %r: %s", display, e)
                delivery_error = DeliveryFailure(f"GHSA digest failed for {display}: {e}")
                break
            report.ghsa_sent += len(entries_b)
            bucket["entries"] = []
            bucket["period_start"] = now.isoformat()
            bucket["next_due"] = (
                now + _period_delta(period_map.get(key, "daily"))
            ).isoformat()

    try:
        save_feed_seen(cfg.state_dir, seen, now, GHSA_SEEN_FILE)
    except OSError as save_err:
        log.error("ghsa_seen save FAILED: %s", save_err)
        if delivery_error is None:
            delivery_error = DeliveryFailure(f"ghsa_seen save failed: {save_err}")
    try:
        save_feed_pending(cfg.state_dir, pending, GHSA_PENDING_FILE)
    except OSError as save_err:
        log.error("ghsa_pending save FAILED: %s", save_err)
        if delivery_error is None:
            delivery_error = DeliveryFailure(f"ghsa_pending save failed: {save_err}")

    if delivery_error is not None:
        raise delivery_error
