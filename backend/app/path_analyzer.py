"""Classify executable paths with configured location rules and the executable KB.

Scores are trust-oriented: higher means more consistent with a legitimate install.
The rules file documents why common Windows locations receive their defaults.
Final score/verdict/explanation come from ``path_scoring.merge_signals``.
"""

from __future__ import annotations

import json
import ntpath
import posixpath
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.connectors.vt_file_reputation import FileReputation, VirusTotalFileReputation
from app.models import ExecutableKBEntry
from app.path_matching import paths_match
from app.path_scoring import KBMatchInfo, PathCategoryInfo, ReputationInfo, merge_signals

_WINDOWS_DRIVE_RE = re.compile(r"^[a-zA-Z]:")
DEFAULT_PATH_RULES_PATH = Path(__file__).with_name("data") / "path_rules.json"


@dataclass(frozen=True)
class PathRule:
    name: str
    risk: str
    default_score: int
    meaning: str
    patterns: dict[str, list[str]]


@lru_cache(maxsize=1)
def load_path_rules(path: Path = DEFAULT_PATH_RULES_PATH) -> tuple[dict, tuple[PathRule, ...]]:
    """Load human-readable path categories and their trust-score defaults."""
    with path.open(encoding="utf-8") as rules_file:
        config = json.load(rules_file)
    categories = tuple(PathRule(**category) for category in config["categories"])
    return config, categories


@dataclass(frozen=True)
class KBPathSnippet:
    canonical_paths: list[str]
    product_name: str | None
    vendor: str | None
    description: str | None
    expected_signer: str | None
    known_misuse_notes: str | None
    tags: list[str]


@dataclass(frozen=True)
class PathAnalysis:
    input_path: str
    normalized_path: str
    filename: str
    os: str
    directories: list[str]
    drive: str | None
    path_category: str
    kb_match: bool
    kb_entry_id: int | None
    score: int
    verdict: str
    explanation: str
    kb: KBPathSnippet | None
    reputation: FileReputation


def _infer_os(file_path: str, os_name: str | None) -> str:
    if os_name:
        normalized = os_name.lower().strip()
        if normalized in {"win", "windows", "win32"}:
            return "windows"
        if normalized in {"mac", "macos", "osx"}:
            return "macos"
        if normalized == "linux":
            return normalized
    if file_path.startswith(("\\\\", "//")) or _WINDOWS_DRIVE_RE.match(file_path):
        return "windows"
    if file_path.replace("\\", "/").lower().startswith("/users/"):
        return "macos"
    return "linux"


def _normalize_path(file_path: str, os_name: str) -> str:
    raw = file_path.strip()
    if os_name == "windows":
        return ntpath.normpath(raw.replace("/", "\\")).lower()
    return posixpath.normpath(raw.replace("\\", "/"))


def _filename(file_path: str, os_name: str, supplied: str | None) -> str:
    if supplied and supplied.strip():
        return supplied.strip().lower() if os_name == "windows" else supplied.strip()
    if os_name == "windows":
        return ntpath.basename(file_path.replace("/", "\\")).lower()
    return posixpath.basename(file_path.replace("\\", "/"))


def _path_parts(normalized_path: str, os_name: str) -> tuple[str | None, list[str]]:
    if os_name == "windows":
        drive, tail = ntpath.splitdrive(normalized_path)
        parts = [part for part in tail.split("\\") if part]
        return drive or None, parts[:-1]
    parts = [part for part in normalized_path.split("/") if part]
    return None, parts[:-1]


def _path_rule(normalized_path: str, os_name: str) -> PathRule:
    _, rules = load_path_rules()
    path_style = "windows" if os_name == "windows" else "unix"
    for rule in rules:
        if any(
            re.search(pattern, normalized_path, re.IGNORECASE)
            for pattern in rule.patterns[path_style]
        ):
            return rule
    return next(rule for rule in rules if rule.name == "unknown")


def categorize_path(normalized_path: str, os_name: str) -> str:
    """Return the first matching configured path category."""
    return _path_rule(normalized_path, os_name).name


def _kb_snippet(entry: ExecutableKBEntry) -> KBPathSnippet:
    return KBPathSnippet(
        canonical_paths=list(entry.canonical_paths),
        product_name=entry.product_name,
        vendor=entry.vendor,
        description=entry.description,
        expected_signer=entry.expected_signer,
        known_misuse_notes=entry.known_misuse_notes,
        tags=list(entry.tags or []),
    )


def _expected_path(path: str, canonical_path: str, os_name: str) -> bool:
    return paths_match(path, canonical_path, os_name)


def _reputation_info(reputation: FileReputation) -> ReputationInfo:
    return ReputationInfo.from_verdict(
        reputation.verdict,
        detection_count=reputation.detection_count,
        total_engines=reputation.total_engines,
    )


def analyze_path(
    db: Session,
    file_path: str,
    filename: str | None = None,
    os_name: str | None = None,
    file_hash: str | None = None,
    reputation_client: VirusTotalFileReputation | None = None,
) -> PathAnalysis:
    """Analyze a path and return a scored, explainable result."""
    if not file_path or not file_path.strip():
        raise ValueError("file_path must not be blank")
    if any(ord(character) < 32 for character in file_path if character not in "\t\n\r"):
        raise ValueError("file_path contains an invalid control character")

    detected_os = _infer_os(file_path, os_name)
    normalized_path = _normalize_path(file_path, detected_os)
    detected_filename = _filename(file_path, detected_os, filename)
    drive, directories = _path_parts(normalized_path, detected_os)
    category_rule = _path_rule(normalized_path, detected_os)
    category = category_rule.name
    entry = db.scalar(
        select(ExecutableKBEntry).where(
            ExecutableKBEntry.os == detected_os,
            func.lower(ExecutableKBEntry.filename) == detected_filename.lower(),
        )
    )
    kb_match = bool(
        entry
        and any(
            _expected_path(normalized_path, canonical, detected_os)
            for canonical in entry.canonical_paths
        )
    )

    reputation = (
        (reputation_client or VirusTotalFileReputation()).lookup(file_hash=file_hash)
        if file_hash
        else FileReputation.unknown("No file hash supplied")
    )

    kb_info = (
        KBMatchInfo.from_tags_and_notes(
            found=True,
            canonical_path_match=kb_match,
            filename=detected_filename,
            tags=list(entry.tags or []),
            known_misuse_notes=entry.known_misuse_notes,
            canonical_paths=list(entry.canonical_paths or []),
        )
        if entry
        else KBMatchInfo.none()
    )
    merged = merge_signals(
        kb=kb_info,
        path=PathCategoryInfo(
            name=category_rule.name,
            risk=category_rule.risk,
            default_score=category_rule.default_score,
            meaning=category_rule.meaning,
        ),
        reputation=_reputation_info(reputation),
    )

    return PathAnalysis(
        input_path=file_path,
        normalized_path=normalized_path,
        filename=detected_filename,
        os=detected_os,
        directories=directories,
        drive=drive,
        path_category=category,
        kb_match=kb_match,
        kb_entry_id=entry.id if entry else None,
        score=merged.score,
        verdict=merged.verdict,
        explanation=merged.explanation,
        kb=_kb_snippet(entry) if entry else None,
        reputation=reputation,
    )
