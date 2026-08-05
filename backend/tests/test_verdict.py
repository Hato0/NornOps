from datetime import datetime, timezone

from app.enrichment.base import EnrichmentData
from app.enrichment.orchestrator import EnrichmentBundle, SourceResult
from app.enrichment.verdict import Verdict, build_verdict


def _abuse(confidence: int) -> EnrichmentData:
    return EnrichmentData(
        source="abuseipdb",
        type="ip",
        value="1.2.3.4",
        found=True,
        verdict="unknown",
        stats={"abuse_confidence_score": confidence, "total_reports": confidence},
        permalink="https://www.abuseipdb.com/check/1.2.3.4",
    )


def _bundle() -> EnrichmentBundle:
    return EnrichmentBundle(
        type="ip",
        value="1.2.3.4",
        results=[
            SourceResult(source="abuseipdb", status="ok", data=_abuse(confidence=80)),
            SourceResult(source="virustotal", status="error", error="rate limit exceeded"),
            SourceResult(source="anyrun", status="timeout", error="source timed out"),
        ],
    )


def test_verdict_has_stable_top_level_shape() -> None:
    verdict = build_verdict(_bundle())
    dumped = verdict.model_dump()
    assert set(dumped) == {
        "type",
        "value",
        "score",
        "label",
        "explanation",
        "score_reasons",
        "confidence",
        "confidence_label",
        "sources",
        "ai_context",
        "site_meta",
        "timestamp",
    }


def test_verdict_carries_score_label_and_explanation() -> None:
    verdict = build_verdict(_bundle())
    assert verdict.type == "ip"
    assert verdict.value == "1.2.3.4"
    assert verdict.score == 40  # 80% * 0.5 weight
    assert verdict.label == "suspicious"
    assert "AbuseIPDB · 80% abuse confidence" in verdict.explanation
    assert any("AbuseIPDB" in r for r in verdict.score_reasons)


def test_source_breakdown_is_preserved_for_all_sources() -> None:
    verdict = build_verdict(_bundle())
    by_source = {s.source: s for s in verdict.sources}
    assert set(by_source) == {"abuseipdb", "virustotal", "anyrun"}

    ok = by_source["abuseipdb"]
    assert ok.status == "ok"
    assert ok.found is True
    assert ok.stats["abuse_confidence_score"] == 80
    assert ok.permalink == "https://www.abuseipdb.com/check/1.2.3.4"
    assert ok.error is None

    errored = by_source["virustotal"]
    assert errored.status == "error"
    assert errored.error == "rate limit exceeded"
    assert errored.found is False

    timed_out = by_source["anyrun"]
    assert timed_out.status == "timeout"
    assert timed_out.error == "source timed out"


def test_confidence_reflects_source_coverage() -> None:
    verdict = build_verdict(_bundle())
    # 1 of 3 sources succeeded -> 33% -> low.
    assert verdict.confidence == 33
    assert verdict.confidence_label == "low"


def test_confidence_is_none_without_sources() -> None:
    verdict = build_verdict(EnrichmentBundle(type="ip", value="1.2.3.4"))
    assert verdict.confidence is None
    assert verdict.confidence_label is None
    assert verdict.score == 0
    assert verdict.label == "clean"
    assert verdict.sources == []


def test_timestamp_is_timezone_aware_utc() -> None:
    verdict = build_verdict(_bundle())
    assert isinstance(verdict.timestamp, datetime)
    assert verdict.timestamp.tzinfo is not None
    assert verdict.timestamp.utcoffset() == timezone.utc.utcoffset(None)


def test_verdict_json_roundtrips() -> None:
    verdict = build_verdict(_bundle())
    restored = Verdict.model_validate_json(verdict.model_dump_json())
    assert restored.score == verdict.score
    assert restored.label == verdict.label
    assert len(restored.sources) == 3
