#!/usr/bin/env python3
"""Backward-compatible wrapper around ``scripts/update_kb.py`` (xCyclopedia-only)."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

_SCRIPT = Path(__file__).with_name("update_kb.py")
_SPEC = importlib.util.spec_from_file_location("nornops_update_kb", _SCRIPT)
if _SPEC is None or _SPEC.loader is None:
    raise SystemExit(f"Unable to load {_SCRIPT}")
_MOD = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_MOD)

if __name__ == "__main__":
    argv = list(sys.argv[1:])
    if "--only" not in argv and "--input" not in argv and "--loop" not in argv:
        argv = ["--only", "xcyclopedia", *argv]
    raise SystemExit(_MOD.main(argv))
