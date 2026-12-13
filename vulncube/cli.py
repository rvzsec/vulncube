# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Zyenra Security
"""C³ CLI entry point.

Subcommands:
  run            - one poll cycle (the cron/systemd entry)
  test-webhook   - send a fake card to verify Google Chat webhook
  version        - print version + brand

Exit codes:
  0  success (or another instance is running)
  1  config / usage error
  2  NVD API failure  (last_run NOT advanced - next run retries window)
  3  webhook failure  (last_run NOT advanced - next run retries window)
"""
from __future__ import annotations

import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import click

from vulncube import __brand__, __version__
from vulncube._logging import configure as configure_logging
from vulncube.config import (
    AlertMode,
    BatchPeriod,
    Config,
    Product,
    build_product,
    load_categories_and_products,
    load_config,
)
from vulncube.feeds.config import FeedSource, load_feeds
from vulncube.feeds.ghsa import GhsaSource, load_ghsa
from vulncube.notifier import NotifyError, send_test
from vulncube.resolver import ResolveError, resolve_names
from vulncube.lock import acquire_or_exit
from vulncube.runner import RunnerError, run_once

DEFAULT_CONFIG = Path(
    os.environ.get("VULNCUBE_CONFIG", str(Path.home() / ".config/vulncube/config.yaml"))
)


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(__version__, prog_name=__brand__)
@click.option(
    "--verbose",
    "-v",
    is_flag=True,
    default=False,
    help="Enable DEBUG-level logging on stderr.",
)
def main(verbose: bool) -> None:
    """vulncube - Vulnerability alerts for the software you run. Polls NVD/GHSA/feeds for matches and alerts Google Chat."""
    configure_logging(verbose=verbose)


@main.command("version")
def version_cmd() -> None:
    """Print version."""
    click.echo(f"{__brand__} {__version__}")


@main.command("run")
@click.option(
    "--config",
    "config_path",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=DEFAULT_CONFIG,
    show_default=True,
    help="Path to config.yaml.",
)
@click.option(
    "--dry-run",
    is_flag=True,
    default=False,
    help="Print alerts to stdout. Send NOTHING. State is still updated.",
)
def run_cmd(config_path: Path, dry_run: bool) -> None:
    """One poll cycle. Designed to be called by cron / systemd timer."""
    cfg = _load_or_die(config_path)
    products = _load_products_or_die(cfg)
    feeds = _load_feeds_or_die(cfg)
    ghsa = _load_ghsa_or_die(cfg)

    # Acquire lock BEFORE any I/O. Released on process exit.
    lock = acquire_or_exit(cfg.state_dir / "vulncube.lock")
    try:
        run_once(cfg, products, dry_run, feeds=feeds, ghsa=ghsa)
    except RunnerError as e:
        click.echo(f"vulncube: {e}", err=True)
        sys.exit(e.exit_code)
    finally:
        lock.release()


@main.command("validate")
@click.option(
    "--config",
    "config_path",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=DEFAULT_CONFIG,
    show_default=True,
)
def validate_cmd(config_path: Path) -> None:
    """Validate config + products without running a poll.

    Loads config.yaml (catches misspelled keys, bad webhook, etc.) and
    resolves every product name to a CPE (catches typos, ambiguous names,
    NVD-unknown products). Cached resolutions are instant; uncached names
    hit NVD with 6s pacing. Exits 0 if everything's valid, 1 otherwise.
    """
    cfg = _load_or_die(config_path)
    products = _load_products_or_die(cfg)

    # Catch the obvious "operator never edited the example webhook" case.
    # Pydantic accepts the placeholder URL as syntactically valid; real
    # delivery later fails with HTTP 400 / API_KEY_INVALID.
    webhook = str(cfg.google_chat_webhook)
    placeholder_signals = ("AAAA", "key=...", "token=...", "X/messages")
    if any(s in webhook for s in placeholder_signals):
        click.echo("")
        click.echo(
            "vulncube: WARN: google_chat_webhook looks like the example placeholder. "
            "Edit config/config.yaml and paste your real Incoming Webhook URL "
            "from your Chat space (Apps & integrations -> Webhooks).",
            err=True,
        )
        sys.exit(1)

    feeds = _load_feeds_or_die(cfg)
    ghsa = _load_ghsa_or_die(cfg)

    click.echo("")
    click.echo(f"vulncube: validation OK. {len(products)} product(s) ready to monitor:")
    for p in products:
        click.echo(f"  - {p.name}  ->  {p.cpe}")
    if feeds:
        click.echo("")
        click.echo(f"vulncube: {len(feeds)} feed(s) configured:")
        for feed in feeds:
            enr = " [enrich]" if feed.enrich else ""
            click.echo(f"  - {feed.name}  ({feed.format}){enr}  ->  {feed.url}")
    if ghsa:
        click.echo("")
        click.echo(f"vulncube: {len(ghsa)} GHSA source(s) configured:")
        for src in ghsa:
            pkgs = f" packages={src.packages}" if src.packages else " (whole ecosystem)"
            enr = " [enrich]" if src.enrich else ""
            click.echo(f"  - {src.name}  ({src.ecosystem}, floor={src.severity_floor}){enr}{pkgs}")
    click.echo("")
    click.echo("Config + webhook URL syntax also valid (webhook deliverability")
    click.echo("not tested here; use 'vulncube test-webhook' for that).")


@main.command("test-webhook")
@click.option(
    "--config",
    "config_path",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=DEFAULT_CONFIG,
    show_default=True,
)
@click.option("--dry-run", is_flag=True, default=False)
def test_webhook_cmd(config_path: Path, dry_run: bool) -> None:
    """Send a fake card to verify the webhook works."""
    cfg = _load_or_die(config_path)
    try:
        send_test(str(cfg.google_chat_webhook), dry_run=dry_run)
        click.echo("vulncube: webhook test " + ("dry-run OK." if dry_run else "delivered."))
    except NotifyError as e:
        click.echo(f"vulncube: webhook test FAILED: {e}", err=True)
        sys.exit(3)


@main.command("test-feed")
@click.option(
    "--config",
    "config_path",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=DEFAULT_CONFIG,
    show_default=True,
)
@click.option("--name", "feed_name", default=None, help="Only test this feed (by name).")
def test_feed_cmd(config_path: Path, feed_name: str | None) -> None:
    """Fetch + parse + filter feeds and print what WOULD alert. Sends nothing.

    The feed analogue of test-webhook: use it to author match:/extract: rules.
    """
    from vulncube.feeds.fetch import FeedError, fetch_feed
    from vulncube.feeds.filter import entry_matches, run_extracts
    from vulncube.feeds.html import fetch_html_entries

    cfg = _load_or_die(config_path)
    feeds = _load_feeds_or_die(cfg)
    if not feeds:
        click.echo("vulncube: no feeds configured (feeds.yaml missing or empty).", err=True)
        sys.exit(1)

    if feed_name is not None:
        feeds = [f for f in feeds if f.name == feed_name]
        if not feeds:
            click.echo(f"vulncube: no feed named {feed_name!r}.", err=True)
            sys.exit(1)

    for feed in feeds:
        click.echo("")
        click.echo(f"=== {feed.name} ({feed.format}) ===")
        try:
            if feed.format == "html":
                # html gates on match + extracts ids internally; each returned
                # entry is already one id (or the whole page in page-change mode).
                entries = fetch_html_entries(feed)
                click.echo(f"  {len(entries)} id(s) / page entr(y/ies) would alert:")
                for e in entries:
                    click.echo(f"    - {e.title[:90]}")
                continue
            entries = fetch_feed(str(feed.url), feed.format)
        except FeedError as e:
            click.echo(f"  FETCH FAILED: {e}", err=True)
            continue
        matched = [e for e in entries if entry_matches(e, feed.match)]
        click.echo(f"  {len(entries)} entr(y/ies), {len(matched)} match the filter:")
        for e in matched:
            extracted = run_extracts(e, feed.extract)
            cves = extracted.get("cves") or []
            tail = f"   cves={cves}" if cves else ""
            click.echo(f"    - {e.title[:80]}{tail}")


@main.command("test-ghsa")
@click.option(
    "--config",
    "config_path",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=DEFAULT_CONFIG,
    show_default=True,
)
@click.option("--name", "src_name", default=None, help="Only test this GHSA source (by name).")
def test_ghsa_cmd(config_path: Path, src_name: str | None) -> None:
    """Fetch GHSA advisories and print what WOULD alert. Sends nothing.

    The GHSA analogue of test-feed: use it to tune ecosystem/package/floor.
    """
    from vulncube.feeds.ghsa import GhsaError, advisory_passes, advisory_to_entry, fetch_ghsa

    cfg = _load_or_die(config_path)
    sources = _load_ghsa_or_die(cfg)
    if not sources:
        click.echo("vulncube: no GHSA sources configured (ghsa.yaml missing or empty).", err=True)
        sys.exit(1)

    if src_name is not None:
        sources = [s for s in sources if s.name == src_name]
        if not sources:
            click.echo(f"vulncube: no GHSA source named {src_name!r}.", err=True)
            sys.exit(1)

    for src in sources:
        click.echo("")
        click.echo(f"=== {src.name} ({src.ecosystem}, floor={src.severity_floor}) ===")
        try:
            advisories = fetch_ghsa(src, token=cfg.github_token)
        except GhsaError as e:
            click.echo(f"  FETCH FAILED: {e}", err=True)
            continue
        gated = [a for a in advisories if advisory_passes(src, a)]
        click.echo(f"  {len(advisories)} advisor(y/ies), {len(gated)} past the filter:")
        for adv in gated:
            entry, signals = advisory_to_entry(adv)
            s = signals[0] if signals else None
            tail = ""
            if s and s.cvss_score is not None:
                tail = f"   {s.cvss_score:.1f} {(s.cvss_severity or '').capitalize()}"
            click.echo(f"    - {entry.title[:90]}{tail}")


# ---------- helpers ----------
# Orchestration moved to vulncube/runner.py. cli.py only handles argparse,
# config loading, lock acquisition, and exit-code mapping.

def _load_or_die(path: Path) -> Config:
    try:
        return load_config(path)
    except FileNotFoundError:
        click.echo(f"vulncube: config not found: {path}", err=True)
        sys.exit(1)
    except Exception as e:
        click.echo(f"vulncube: config invalid ({path}): {e}", err=True)
        sys.exit(1)


def _load_products_or_die(cfg: Config) -> list[Product]:
    """Load products.yaml and resolve plain-name entries to CPEs.

    Each entry is either a plain string (auto-resolved via NVD CPE API
    + on-disk cache) or a full {name, cpe} dict (operator override).
    Categories supply the default alert_mode + batch_period; a per-product
    `alert_mode` override wins over the category.
    Resolution failure aborts startup with a helpful message.
    """
    path = cfg.products_file
    try:
        categories, raw_entries = load_categories_and_products(path)
    except FileNotFoundError:
        click.echo(f"vulncube: products file not found: {path}", err=True)
        sys.exit(1)
    except Exception as e:
        click.echo(f"vulncube: products invalid ({path}): {e}", err=True)
        sys.exit(1)

    # Split entries: plain strings need resolution, dicts pass through.
    plain_names: list[str] = []
    direct_entries: list[tuple[str, str, AlertMode, str, BatchPeriod]] = []
    for entry in raw_entries:
        if isinstance(entry, str):
            plain_names.append(entry)
        else:
            cat_name = entry.get("category", "default")
            cat = categories[cat_name]
            direct_entries.append((
                entry["name"],
                entry["cpe"],
                entry.get("alert_mode", cat.alert_mode),
                cat_name,
                cat.batch_period,
            ))

    # Resolve plain names via NVD + cache.
    resolutions = []
    if plain_names:
        try:
            resolutions = resolve_names(
                plain_names,
                state_dir=cfg.state_dir,
                nvd_api_key=cfg.nvd_api_key,
            )
        except ResolveError as e:
            click.echo(f"vulncube: CPE resolution failed:\n{e}", err=True)
            sys.exit(1)

        # Show operator what resolved to what so they can sanity-check.
        for r in resolutions:
            tag = "[cached]" if r.source == "cache" else "[NVD]"
            click.echo(f"vulncube: resolved {tag} {r.name!r} -> {r.cpe}")

    default_cat = categories["default"]
    products: list[Product] = []
    for r in resolutions:
        try:
            products.append(
                build_product(
                    r.name,
                    r.cpe,
                    default_cat.alert_mode,
                    category=default_cat.name,
                    batch_period=default_cat.batch_period,
                    accent_color=default_cat.accent_color,
                    category_label=default_cat.label,
                )
            )
        except Exception as e:
            click.echo(
                f"vulncube: resolved CPE for {r.name!r} failed validation: {e}",
                err=True,
            )
            sys.exit(1)
    for name, cpe, alert_mode, cat_name, batch_period in direct_entries:
        try:
            cat = categories[cat_name]
            products.append(
                build_product(
                    name, cpe, alert_mode, category=cat_name,
                    batch_period=batch_period,
                    accent_color=cat.accent_color,
                    category_label=cat.label,
                )
            )
        except Exception as e:
            click.echo(f"vulncube: override CPE {cpe!r} invalid: {e}", err=True)
            sys.exit(1)

    if not products:
        click.echo("vulncube: products list is empty", err=True)
        sys.exit(1)
    return products


def _load_feeds_or_die(cfg: Config) -> list[FeedSource]:
    """Load feeds.yaml if present. Missing file = no feeds (NVD-only, fine).

    Categories are shared with products.yaml (single source of truth), so we
    read the category map from there before validating feed category refs.
    """
    path = cfg.feeds_file
    if not path.exists():
        return []

    try:
        categories, _ = load_categories_and_products(cfg.products_file)
    except Exception:
        # If products.yaml has no categories (or is itself broken), fall back
        # to just the implicit default so a feed-only config still validates.
        from vulncube.config import DEFAULT_CATEGORY, Category

        categories = {DEFAULT_CATEGORY: Category(name=DEFAULT_CATEGORY)}

    try:
        return load_feeds(path, categories)
    except Exception as e:
        click.echo(f"vulncube: feeds invalid ({path}): {e}", err=True)
        sys.exit(1)


def _load_ghsa_or_die(cfg: Config) -> list[GhsaSource]:
    """Load ghsa.yaml if present. Missing file = no GHSA sources (fine).

    Categories are shared with products.yaml (single source of truth), same as
    the feed loader.
    """
    path = cfg.ghsa_file
    if not path.exists():
        return []

    try:
        categories, _ = load_categories_and_products(cfg.products_file)
    except Exception:
        from vulncube.config import DEFAULT_CATEGORY, Category

        categories = {DEFAULT_CATEGORY: Category(name=DEFAULT_CATEGORY)}

    try:
        return load_ghsa(path, categories)
    except Exception as e:
        click.echo(f"vulncube: GHSA sources invalid ({path}): {e}", err=True)
        sys.exit(1)


if __name__ == "__main__":
    main()
