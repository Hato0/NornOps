"""Merge KB match, path category, and external reputation into one trust verdict.

Score is trust-oriented (0–100, higher = more consistent with a legitimate binary).
Verdict labels match the path encyclopedia: likely_legit | suspicious | high_risk | unknown.

Weights and thresholds are explicit module constants / MergeConfig fields so analysts
can audit and tune without digging through branching logic.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace

# ---------------------------------------------------------------------------
# Tunable weights (points added to the path-category base score)
# ---------------------------------------------------------------------------

WEIGHT_KB_CANONICAL_MATCH = 15  # strong positive: filename + expected install path
WEIGHT_KB_UNEXPECTED_PATH = -10  # known binary outside canonical paths
WEIGHT_KB_KNOWN_MISUSE = -15  # lolbin / known-misuse tag (only when path is unexpected)
WEIGHT_REPUTATION_MALICIOUS = -45  # strong negative: external engines say malicious
WEIGHT_REPUTATION_SUSPICIOUS = -20  # moderate negative
WEIGHT_REPUTATION_CLEAN = 5  # slight positive when reputation is affirmatively clean

# Trust-score → fallback label boundaries (used when no priority rule fires).
THRESHOLD_LIKELY_LEGIT = 70
THRESHOLD_HIGH_RISK = 25

VERDICT_LIKELY_LEGIT = "likely_legit"
VERDICT_SUSPICIOUS = "suspicious"
VERDICT_HIGH_RISK = "high_risk"
VERDICT_UNKNOWN = "unknown"

KNOWN_MISUSE_TAGS = frozenset({"lolbin", "known_misuse"})


@dataclass(frozen=True)
class MergeConfig:
    """Explicit, overridable weight and threshold knobs."""

    kb_canonical_match: int = WEIGHT_KB_CANONICAL_MATCH
    kb_unexpected_path: int = WEIGHT_KB_UNEXPECTED_PATH
    kb_known_misuse: int = WEIGHT_KB_KNOWN_MISUSE
    reputation_malicious: int = WEIGHT_REPUTATION_MALICIOUS
    reputation_suspicious: int = WEIGHT_REPUTATION_SUSPICIOUS
    reputation_clean: int = WEIGHT_REPUTATION_CLEAN
    likely_legit_min: int = THRESHOLD_LIKELY_LEGIT
    high_risk_max: int = THRESHOLD_HIGH_RISK


DEFAULT_MERGE_CONFIG = MergeConfig()


@dataclass(frozen=True)
class KBMatchInfo:
    """KB signal for a path analysis.

    ``found`` means the filename exists in the executable KB.
    ``canonical_path_match`` means the observed path equals a KB canonical path.
    ``has_expected_paths`` is False for pathless catalog hits (e.g. NSRL names).
    ``known_misuse`` is True when tags or misuse notes indicate dual-use / LOLBin risk.
    """

    found: bool = False
    canonical_path_match: bool = False
    has_expected_paths: bool = False
    known_misuse: bool = False
    filename: str | None = None
    tags: tuple[str, ...] = ()
    known_misuse_notes: str | None = None

    @classmethod
    def none(cls) -> KBMatchInfo:
        return cls()

    @classmethod
    def from_tags_and_notes(
        cls,
        *,
        found: bool,
        canonical_path_match: bool,
        filename: str | None = None,
        tags: list[str] | tuple[str, ...] | None = None,
        known_misuse_notes: str | None = None,
        canonical_paths: list[str] | tuple[str, ...] | None = None,
    ) -> KBMatchInfo:
        tag_tuple = tuple(tags or ())
        misuse = bool(known_misuse_notes) or any(
            tag.lower() in KNOWN_MISUSE_TAGS for tag in tag_tuple
        )
        return cls(
            found=found,
            canonical_path_match=canonical_path_match,
            has_expected_paths=bool(canonical_paths),
            known_misuse=misuse,
            filename=filename,
            tags=tag_tuple,
            known_misuse_notes=known_misuse_notes,
        )


@dataclass(frozen=True)
class PathCategoryInfo:
    name: str
    risk: str  # high | medium | low
    default_score: int
    meaning: str = ""


@dataclass(frozen=True)
class ReputationInfo:
    """External file reputation (e.g. VirusTotal).

    ``available`` is False when no hash was supplied or the lookup did not return
    a usable clean/suspicious/malicious verdict (treated as a no-op for scoring).
    """

    verdict: str = "unknown"  # clean | suspicious | malicious | unknown
    detection_count: int = 0
    total_engines: int = 0
    available: bool = False

    @classmethod
    def none(cls) -> ReputationInfo:
        return cls()

    @classmethod
    def from_verdict(
        cls,
        verdict: str,
        *,
        detection_count: int = 0,
        total_engines: int = 0,
    ) -> ReputationInfo:
        normalized = (verdict or "unknown").lower()
        usable = normalized in {"clean", "suspicious", "malicious"}
        return cls(
            verdict=normalized,
            detection_count=detection_count,
            total_engines=total_engines,
            available=usable,
        )


@dataclass(frozen=True)
class MergedVerdict:
    score: int
    verdict: str
    explanation: str
    contributions: tuple[str, ...] = field(default_factory=tuple)


def _clamp(score: int) -> int:
    return max(0, min(100, score))


def _apply_kb(
    kb: KBMatchInfo,
    config: MergeConfig,
    parts: list[str],
    contributions: list[str],
) -> int:
    if not kb.found:
        parts.append("no KB match for this filename")
        return 0

    name = kb.filename or "binary"
    if kb.canonical_path_match:
        delta = config.kb_canonical_match
        parts.append(f"{name} matches a KB canonical path ({delta:+d})")
        contributions.append(f"kb_canonical_match={delta:+d}")
        return delta

    if not kb.has_expected_paths:
        # Pathless catalog hit (e.g. NSRL): weak positive, not an unexpected-path hit.
        parts.append(f"{name} is a known software name in the KB (no expected path listed)")
        contributions.append("kb_known_name=+0")
        return 0

    delta = config.kb_unexpected_path
    parts.append(f"{name} is known in the KB but not on a canonical path ({delta:+d})")
    contributions.append(f"kb_unexpected_path={delta:+d}")
    # Misuse / LOLBin tags matter most when the binary is out of place.
    if kb.known_misuse:
        misuse_delta = config.kb_known_misuse
        parts.append(f"KB known-misuse / LOLBin signal ({misuse_delta:+d})")
        contributions.append(f"kb_known_misuse={misuse_delta:+d}")
        delta += misuse_delta
    return delta


def _apply_reputation(
    reputation: ReputationInfo,
    config: MergeConfig,
    parts: list[str],
    contributions: list[str],
) -> int:
    if not reputation.available:
        parts.append("no usable external reputation")
        return 0

    if reputation.verdict == "malicious":
        delta = config.reputation_malicious
        detail = (
            f"{reputation.detection_count}/{reputation.total_engines} detections"
            if reputation.total_engines
            else "malicious"
        )
        parts.append(f"external reputation malicious ({detail}, {delta:+d})")
        contributions.append(f"reputation_malicious={delta:+d}")
        return delta

    if reputation.verdict == "suspicious":
        delta = config.reputation_suspicious
        parts.append(f"external reputation suspicious ({delta:+d})")
        contributions.append(f"reputation_suspicious={delta:+d}")
        return delta

    # clean
    delta = config.reputation_clean
    parts.append(f"external reputation clean ({delta:+d})")
    contributions.append(f"reputation_clean={delta:+d}")
    return delta


def _decide_verdict(
    score: int,
    kb: KBMatchInfo,
    path: PathCategoryInfo,
    reputation: ReputationInfo,
    config: MergeConfig,
) -> str:
    """Priority rules a SOC analyst would apply, then score thresholds as fallback.

    Order matters and is intentional:
    1. Malicious reputation → high_risk (even System32 lookalikes).
    2. KB canonical + healthy score + no adverse reputation → likely_legit.
    3. KB hit off-canonical (often LOLBin) → suspicious.
    4. Unknown binary in a high-risk location → high_risk.
    5. Suspicious reputation alone → suspicious.
    6. Score-band fallback → high_risk / suspicious / unknown.
       (Never promotes to likely_legit without a canonical KB match.)
    """
    if reputation.available and reputation.verdict == "malicious":
        return VERDICT_HIGH_RISK

    if kb.found and kb.canonical_path_match:
        if reputation.available and reputation.verdict == "suspicious":
            return VERDICT_SUSPICIOUS
        if score >= config.likely_legit_min:
            return VERDICT_LIKELY_LEGIT
        return VERDICT_SUSPICIOUS

    if kb.found and not kb.canonical_path_match and kb.has_expected_paths:
        return VERDICT_SUSPICIOUS

    if kb.found and kb.known_misuse and not kb.canonical_path_match:
        return VERDICT_SUSPICIOUS

    if not kb.found and path.risk == "high":
        return VERDICT_HIGH_RISK

    if reputation.available and reputation.verdict == "suspicious":
        return VERDICT_SUSPICIOUS

    if score < config.high_risk_max:
        return VERDICT_HIGH_RISK
    # Mid scores without KB canonical evidence stay unknown (needs more context).
    return VERDICT_UNKNOWN


def merge_signals(
    kb: KBMatchInfo | None,
    path: PathCategoryInfo,
    reputation: ReputationInfo | None = None,
    config: MergeConfig | None = None,
) -> MergedVerdict:
    """Combine KB, path category, and optional reputation into score + verdict.

    Parameters
    ----------
    kb:
        Executable KB match info, or None / ``KBMatchInfo.none()`` if unknown.
    path:
        Categorized path (name, risk, default_score from path_rules).
    reputation:
        External reputation, or None if not looked up.
    config:
        Optional weight overrides; defaults to ``DEFAULT_MERGE_CONFIG``.
    """
    cfg = config or DEFAULT_MERGE_CONFIG
    kb_info = kb or KBMatchInfo.none()
    rep_info = reputation or ReputationInfo.none()

    parts: list[str] = []
    contributions: list[str] = []

    base = path.default_score
    parts.append(f"path category {path.name} (base {base})")
    contributions.append(f"path_category_base={base}")

    score = base
    score += _apply_kb(kb_info, cfg, parts, contributions)
    score += _apply_reputation(rep_info, cfg, parts, contributions)
    score = _clamp(score)

    verdict = _decide_verdict(score, kb_info, path, rep_info, cfg)
    explanation = f"{verdict} ({score}/100): " + "; ".join(parts) + "."

    return MergedVerdict(
        score=score,
        verdict=verdict,
        explanation=explanation,
        contributions=tuple(contributions),
    )


def with_weights(**overrides: int) -> MergeConfig:
    """Return a MergeConfig with selected weight fields overridden."""
    return replace(DEFAULT_MERGE_CONFIG, **overrides)
