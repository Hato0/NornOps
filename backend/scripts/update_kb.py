#!/usr/bin/env python3
"""Refresh the executable KB from xCyclopedia, LOLBAS, GTFOBins, and optional NSRL.

Examples::

    python scripts/update_kb.py
    python scripts/update_kb.py --dry-run
    python scripts/update_kb.py --only xcyclopedia,lolbas
    python scripts/update_kb.py --loop   # used by the kb-updater sidecar

Cron / compose loop refreshes daily by default (``KB_UPDATE_INTERVAL_SECONDS``).

NSRL is not auto-downloaded (multi-GB). Set ``NSRL_KB_PATH`` to a local
minimal CSV/SQLite export if you want those product names merged in.
"""

from __future__ import annotations

import argparse
import logging
import sys
import time
from pathlib import Path

_BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(_BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(_BACKEND_ROOT))

LOGGER = logging.getLogger("nornops.kb_update")


def main(argv: list[str] | None = None) -> int:
    from app.config import settings
    from app.kb_update import run_all_kb_updates, run_kb_update

    parser = argparse.ArgumentParser(description="Refresh the executable KB from external sources")
    parser.add_argument(
        "--input",
        default=None,
        help="Single local path or URL (bypasses multi-source defaults)",
    )
    parser.add_argument(
        "--only",
        default=None,
        help="Comma-separated sources: xcyclopedia,lolbas,gtfobins,nsrl,software,winget",
    )
    parser.add_argument("--default-os", choices=["windows", "linux", "macos"], default="windows")
    parser.add_argument("--batch-size", type=int, default=500)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument(
        "--loop",
        action="store_true",
        help="Run forever, sleeping KB_UPDATE_INTERVAL_SECONDS between refreshes",
    )
    parser.add_argument("--log-level", default="INFO")
    args = parser.parse_args(argv)

    if args.batch_size < 1:
        parser.error("--batch-size must be positive")

    logging.basicConfig(
        level=getattr(logging, args.log_level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )

    selected = {
        item.strip().lower()
        for item in (args.only or "xcyclopedia,lolbas,gtfobins,nsrl,software,winget").split(",")
        if item.strip()
    }

    def _once() -> int:
        try:
            if args.input:
                result = run_kb_update(
                    source=args.input,
                    default_os=args.default_os,
                    batch_size=args.batch_size,
                    dry_run=args.dry_run,
                )
            else:
                result = run_all_kb_updates(
                    batch_size=args.batch_size,
                    dry_run=args.dry_run,
                    include_xcyclopedia="xcyclopedia" in selected,
                    include_lolbas="lolbas" in selected,
                    include_gtfobins="gtfobins" in selected,
                    include_nsrl="nsrl" in selected,
                    include_software="software" in selected,
                    include_winget="winget" in selected,
                )
        except Exception:
            LOGGER.exception("KB update failed")
            return 1

        LOGGER.info(
            "KB update complete: source_records=%d accepted=%d rejected=%d merged=%d "
            "inserted=%d updated=%d sources=%s",
            result.source_records,
            result.accepted_records,
            result.rejected_records,
            result.merged_records,
            result.inserted,
            result.updated,
            result.source,
        )
        if result.source_records == 0:
            LOGGER.error("Source contained zero records; refusing to treat as success")
            return 2
        return 0

    if not args.loop:
        return _once()

    interval = max(60, int(settings.kb_update_interval_seconds))
    LOGGER.info("KB updater loop enabled; interval=%ss", interval)
    while True:
        code = _once()
        if code not in {0, 2}:
            LOGGER.warning("KB update returned %s; will retry after sleep", code)
        LOGGER.info("Sleeping %ss until next KB refresh", interval)
        time.sleep(interval)


if __name__ == "__main__":
    raise SystemExit(main())
