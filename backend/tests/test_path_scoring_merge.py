"""Unit tests for KB + path + reputation merge scoring."""

from __future__ import annotations

from app.path_scoring.merging import (
    DEFAULT_MERGE_CONFIG,
    KBMatchInfo,
    MergeConfig,
    PathCategoryInfo,
    ReputationInfo,
    VERDICT_HIGH_RISK,
    VERDICT_LIKELY_LEGIT,
    VERDICT_SUSPICIOUS,
    VERDICT_UNKNOWN,
    merge_signals,
    with_weights,
)

SYSTEM32 = PathCategoryInfo(
    name="system_dir",
    risk="low",
    default_score=80,
    meaning="OS-managed system directories are the expected home for core binaries.",
)
APPDATA = PathCategoryInfo(
    name="appdata_dir",
    risk="high",
    default_score=20,
    meaning="Per-user AppData is writable and commonly used for persistence.",
)
TEMP = PathCategoryInfo(
    name="temp_dir",
    risk="high",
    default_score=15,
    meaning="Temporary directories are writable and frequently used for dropped payloads.",
)
PROGRAM_FILES = PathCategoryInfo(
    name="program_files",
    risk="low",
    default_score=75,
    meaning="Installed applications commonly live under Program Files.",
)


def test_known_system_binary_canonical_path_no_bad_reputation_is_likely_legit() -> None:
    """SOC: cmd.exe in System32 with no adverse VT → trust the OS path + KB."""
    result = merge_signals(
        kb=KBMatchInfo.from_tags_and_notes(
            found=True,
            canonical_path_match=True,
            filename="cmd.exe",
            tags=["system_binary", "lolbin"],
            known_misuse_notes="Common LOLBin for command execution.",
        ),
        path=SYSTEM32,
        reputation=ReputationInfo.none(),
    )
    assert result.verdict == VERDICT_LIKELY_LEGIT
    assert result.score == 95  # 80 base + 15 canonical; misuse not applied on-canonical
    assert "canonical path" in result.explanation
    assert "path category system_dir" in result.explanation
    assert "no usable external reputation" in result.explanation


def test_known_lolbin_in_appdata_no_bad_reputation_is_suspicious() -> None:
    """SOC: PowerShell under AppData is dual-use abuse territory, not confirmed malware."""
    result = merge_signals(
        kb=KBMatchInfo.from_tags_and_notes(
            found=True,
            canonical_path_match=False,
            filename="powershell.exe",
            tags=["system_binary", "lolbin", "scripting"],
            known_misuse_notes="Frequently abused for download and execution.",
            canonical_paths=[
                r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            ],
        ),
        path=APPDATA,
        reputation=ReputationInfo.none(),
    )
    assert result.verdict == VERDICT_SUSPICIOUS
    assert result.score == 0  # 20 - 10 unexpected - 15 misuse → clamped
    assert "not on a canonical path" in result.explanation
    assert "known-misuse" in result.explanation.lower() or "LOLBin" in result.explanation


def test_unknown_binary_in_temp_with_bad_reputation_is_high_risk() -> None:
    """SOC: unknown dropper in Temp + malicious VT → escalate."""
    result = merge_signals(
        kb=KBMatchInfo.none(),
        path=TEMP,
        reputation=ReputationInfo.from_verdict(
            "malicious",
            detection_count=42,
            total_engines=70,
        ),
    )
    assert result.verdict == VERDICT_HIGH_RISK
    assert result.score == 0  # 15 - 45 → clamped
    assert "no KB match" in result.explanation
    assert "malicious" in result.explanation
    assert "42/70" in result.explanation


def test_unknown_binary_in_program_files_no_reputation_is_unknown() -> None:
    """SOC: unsigned/unknown app under Program Files with no hash → neutral, investigate."""
    result = merge_signals(
        kb=None,
        path=PROGRAM_FILES,
        reputation=None,
    )
    assert result.verdict == VERDICT_UNKNOWN
    assert result.score == 75
    assert "path category program_files" in result.explanation
    assert "no KB match" in result.explanation
    assert "no usable external reputation" in result.explanation


def test_malicious_reputation_overrides_canonical_kb_match() -> None:
    """SOC: System32 path + KB hit but VT malicious → treat as high risk (masquerade)."""
    result = merge_signals(
        kb=KBMatchInfo.from_tags_and_notes(
            found=True,
            canonical_path_match=True,
            filename="cmd.exe",
            tags=["system_binary", "lolbin"],
        ),
        path=SYSTEM32,
        reputation=ReputationInfo.from_verdict("malicious", detection_count=12, total_engines=70),
    )
    assert result.verdict == VERDICT_HIGH_RISK
    assert result.score == 50  # 80 + 15 - 45
    assert "malicious" in result.explanation


def test_clean_reputation_slightly_boosts_but_stays_unknown_without_kb() -> None:
    """SOC: VT clean alone must not upgrade an unknown Program Files binary to likely_legit."""
    result = merge_signals(
        kb=KBMatchInfo.none(),
        path=PROGRAM_FILES,
        reputation=ReputationInfo.from_verdict("clean", detection_count=0, total_engines=70),
    )
    assert result.score == 80  # 75 + 5
    assert result.verdict == VERDICT_UNKNOWN
    assert "clean" in result.explanation


def test_weights_are_configurable() -> None:
    config = with_weights(kb_canonical_match=25, reputation_malicious=-60)
    assert isinstance(config, MergeConfig)
    assert config.kb_canonical_match == 25
    assert config.reputation_malicious == -60
    # Unrelated knobs stay at defaults.
    assert config.kb_unexpected_path == DEFAULT_MERGE_CONFIG.kb_unexpected_path

    result = merge_signals(
        kb=KBMatchInfo(found=True, canonical_path_match=True, filename="cmd.exe"),
        path=SYSTEM32,
        config=config,
    )
    assert result.score == 100  # 80 + 25 clamped
    assert result.verdict == VERDICT_LIKELY_LEGIT


def test_unknown_verdict_string_from_vt_is_ignored() -> None:
    """VT 'unknown' (hash miss / error) must not move the score."""
    result = merge_signals(
        kb=KBMatchInfo.none(),
        path=PROGRAM_FILES,
        reputation=ReputationInfo.from_verdict("unknown"),
    )
    assert result.score == 75
    assert result.verdict == VERDICT_UNKNOWN
    assert not result.contributions or "reputation" not in " ".join(result.contributions)
