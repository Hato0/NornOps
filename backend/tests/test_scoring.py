from app.enrichment.base import EnrichmentData
from app.enrichment.orchestrator import EnrichmentBundle, SourceResult
from app.enrichment.scoring import (
    LABEL_CLEAN,
    LABEL_MALICIOUS,
    LABEL_SUSPICIOUS,
    compute_risk,
    score_bundle,
)


def _vt(malicious: int = 0, suspicious: int = 0, found: bool = True) -> EnrichmentData:
    return EnrichmentData(
        source="virustotal",
        type="hash",
        value="d41d8cd98f00b204e9800998ecf8427e",
        found=found,
        verdict="unknown",
        stats={"malicious": malicious, "suspicious": suspicious, "harmless": 0},
    )


def _abuse(confidence: int) -> EnrichmentData:
    return EnrichmentData(
        source="abuseipdb",
        type="ip",
        value="1.2.3.4",
        found=True,
        verdict="unknown",
        stats={"abuse_confidence_score": confidence, "total_reports": confidence},
    )


def _anyrun(verdict: str = "unknown", families: list[str] | None = None) -> EnrichmentData:
    return EnrichmentData(
        source="anyrun",
        type="hash",
        value="d41d8cd98f00b204e9800998ecf8427e",
        found=True,
        verdict=verdict,
        details={"malware_families": families or [], "threat_level": verdict},
    )


def test_clean_when_no_signals() -> None:
    result = compute_risk([_vt(malicious=0), _abuse(confidence=0)])
    assert result.score == 0
    assert result.label == LABEL_CLEAN
    assert "no risk signals" in result.explanation


def test_suspicious_from_moderate_abuse_confidence() -> None:
    result = compute_risk([_abuse(confidence=80)])
    assert result.score == 40
    assert result.label == LABEL_SUSPICIOUS
    assert "AbuseIPDB · 80% abuse confidence" in result.explanation


def test_suspicious_from_a_few_virustotal_hits() -> None:
    result = compute_risk([_vt(malicious=5)])
    assert result.score == 35
    assert result.label == LABEL_SUSPICIOUS


def test_malicious_from_many_virustotal_hits() -> None:
    result = compute_risk([_vt(malicious=40)])
    # Capped at 10 engines * 7 = 70.
    assert result.score == 70
    assert result.label == LABEL_MALICIOUS


def test_malicious_from_sandbox_and_family() -> None:
    result = compute_risk([_anyrun(verdict="malicious", families=["RedLine"])])
    # 45 (verdict) + 25 (family) = 70.
    assert result.score == 70
    assert result.label == LABEL_MALICIOUS
    assert "RedLine" in result.explanation


def test_score_is_clamped_to_100() -> None:
    result = compute_risk(
        [_vt(malicious=100), _anyrun(verdict="malicious", families=["RedLine"])]
    )
    assert result.score == 100
    assert result.label == LABEL_MALICIOUS


def test_signals_are_additive_across_sources() -> None:
    result = compute_risk([_vt(malicious=3), _abuse(confidence=40)])
    # 3*7 + 40*0.5 = 21 + 20 = 41.
    assert result.score == 41
    assert result.label == LABEL_SUSPICIOUS


def test_not_found_results_are_ignored() -> None:
    result = compute_risk([_vt(malicious=50, found=False)])
    assert result.score == 0
    assert result.label == LABEL_CLEAN


def test_virustotal_engine_cap_prevents_domination() -> None:
    result = compute_risk([_vt(malicious=1000)])
    assert result.score == 70


def test_score_bundle_uses_only_ok_results() -> None:
    bundle = EnrichmentBundle(
        type="ip",
        value="1.2.3.4",
        results=[
            SourceResult(source="abuseipdb", status="ok", data=_abuse(confidence=80)),
            SourceResult(source="virustotal", status="error", error="rate limit"),
            SourceResult(source="anyrun", status="timeout", error="source timed out"),
        ],
    )
    result = score_bundle(bundle)
    assert result.score == 40
    assert result.label == LABEL_SUSPICIOUS
