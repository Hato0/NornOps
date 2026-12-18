"""Tests for NVIDIA AI context summarization helpers."""

from __future__ import annotations

import json

import httpx
import pytest

from app.config import DEFAULT_NVIDIA_MODEL, NVIDIA_HOSTED_URL, Settings
from app.enrichment.ai_context import (
    _parse_model_json,
    gather_context_snippets,
    summarize_ioc_context,
)
from app.enrichment.base import EnrichmentData
from app.enrichment.orchestrator import EnrichmentBundle, SourceResult
from app.enrichment.scoring import RiskScore, apply_ai_adjustment
from app.enrichment.verdict import build_verdict


def _bundle_with_comments() -> EnrichmentBundle:
    vt = EnrichmentData(
        source="virustotal",
        type="ip",
        value="1.2.3.4",
        found=True,
        verdict="suspicious",
        stats={"malicious": 2, "suspicious": 1, "harmless": 50, "undetected": 10, "timeout": 0},
        details={
            "comments": [
                {
                    "text": "C2 server for Emotet campaign observed in enterprise telemetry",
                    "votes_positive": 5,
                    "votes_negative": 0,
                }
            ]
        },
    )
    return EnrichmentBundle(
        type="ip",
        value="1.2.3.4",
        results=[SourceResult(source="virustotal", status="ok", data=vt)],
    )


def test_gather_context_includes_vt_comments() -> None:
    snippets = gather_context_snippets(_bundle_with_comments())
    assert any("Emotet" in item for item in snippets)
    assert any(item.startswith("[virustotal]") for item in snippets)


def test_apply_ai_adjustment_is_bounded() -> None:
    base = RiskScore(
        score=40,
        label="suspicious",
        explanation="Score 40/100 (suspicious): engines.",
        reasons=["engines"],
    )
    adjusted = apply_ai_adjustment(base, delta=100, summary="Likely C2 based on comments")
    assert adjusted.score == 65  # 40 + 25 max
    assert "AI context · score adjustment (+25)" in adjusted.explanation
    assert "Likely C2" not in adjusted.explanation
    assert any("AI context" in r for r in adjusted.reasons)


def test_parse_model_json_repairs_leading_plus_and_fences() -> None:
    raw = """Here is the response in the requested JSON format:

```
{
  "summary": "Known Emotet C2 despite low sandbox score.",
  "key_points": [
    "Low engine score",
    "Emotet C2 claim"
  ],
  "risk_adjustment": +10,
  "suggested_label": "suspicious",
  "confidence": 0.7
}
```

**Rationale:** Extra braces {should be ignored}.
"""
    parsed = _parse_model_json(raw)
    assert parsed["risk_adjustment"] == 10
    assert parsed["suggested_label"] == "suspicious"
    assert "Emotet" in parsed["summary"]


def test_parse_model_json_repairs_trailing_comma_and_python_literals() -> None:
    raw = '{"summary":"ok","key_points":["a",],"risk_adjustment":-3,"suggested_label":None,"confidence":True,}'
    parsed = _parse_model_json(raw)
    assert parsed["risk_adjustment"] == -3
    assert parsed["suggested_label"] is None
    assert parsed["confidence"] is True


@pytest.mark.parametrize("model", [
    "nvidia/llama-3.3-nemotron-super-49b-v1.5",
    "nvidia/nemotron-3-super-120b-a12b",
])
def test_retired_nvidia_model_migration_is_hosted_only(model) -> None:
    hosted = Settings(nvidia_base_url=NVIDIA_HOSTED_URL + "/", nvidia_model=model)
    private = Settings(nvidia_base_url="http://nim.local/v1", nvidia_model=model)
    assert hosted.nvidia_model == DEFAULT_NVIDIA_MODEL
    assert private.nvidia_model == model


def test_nvidia_retirement_error_is_actionable_and_redacted(monkeypatch, caplog) -> None:
    from app.config import settings

    monkeypatch.setattr(settings, "nvidia_ai_context_enabled", True)
    monkeypatch.setattr(settings, "nvidia_api_key", "nvapi-test")

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(410, json={"detail": "private upstream text"})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = summarize_ioc_context(
            _bundle_with_comments(), base_score=20, base_label="clean", client=client
        )
    assert result is not None
    assert result.error == "AI model retired. Update NVIDIA_MODEL (HTTP 410)"
    assert "private upstream text" not in caplog.text


def test_summarize_ioc_context_parses_nvidia_json(monkeypatch) -> None:
    from app.config import settings

    monkeypatch.setattr(settings, "nvidia_ai_context_enabled", True)
    monkeypatch.setattr(settings, "nvidia_api_key", "nvapi-test")
    monkeypatch.setattr(settings, "nvidia_model", DEFAULT_NVIDIA_MODEL)

    payload = {
        "choices": [
            {
                "message": {
                    "content": json.dumps(
                        {
                            "summary": "Community comments describe Emotet C2 activity.",
                            "key_points": ["Emotet C2 claim", "Positive community votes"],
                            "risk_adjustment": 12,
                            "suggested_label": "malicious",
                            "confidence": 0.82,
                        }
                    )
                }
            }
        ]
    }

    def handler(request: httpx.Request) -> httpx.Response:
        assert "chat/completions" in str(request.url)
        assert json.loads(request.content)["model"] == DEFAULT_NVIDIA_MODEL
        return httpx.Response(200, json=payload)

    transport = httpx.MockTransport(handler)
    with httpx.Client(transport=transport) as client:
        result = summarize_ioc_context(
            _bundle_with_comments(),
            base_score=20,
            base_label="clean",
            client=client,
        )

    assert result is not None
    assert result.error is None
    assert "Emotet" in result.summary
    assert result.risk_adjustment == 12
    assert result.suggested_label == "malicious"


def test_summarize_ioc_context_handles_null_content(monkeypatch) -> None:
    from app.config import settings

    monkeypatch.setattr(settings, "nvidia_ai_context_enabled", True)
    monkeypatch.setattr(settings, "nvidia_api_key", "nvapi-test")

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": None}, "finish_reason": "stop"}]},
        )

    transport = httpx.MockTransport(handler)
    with httpx.Client(transport=transport) as client:
        result = summarize_ioc_context(
            _bundle_with_comments(),
            base_score=20,
            base_label="clean",
            client=client,
        )

    assert result is not None
    assert result.error == "AI response could not be parsed"
    assert result.summary == ""


def test_summarize_ioc_context_parses_messy_nemotron_output(monkeypatch) -> None:
    from app.config import settings

    monkeypatch.setattr(settings, "nvidia_ai_context_enabled", True)
    monkeypatch.setattr(settings, "nvidia_api_key", "nvapi-test")

    messy = """Here is the response:

```
{
  "summary": "Community comments describe Emotet C2 activity.",
  "key_points": ["Emotet C2 claim"],
  "risk_adjustment": +12,
  "suggested_label": "malicious",
  "confidence": 0.82
}
```
"""

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"choices": [{"message": {"content": messy}}]})

    transport = httpx.MockTransport(handler)
    with httpx.Client(transport=transport) as client:
        result = summarize_ioc_context(
            _bundle_with_comments(),
            base_score=20,
            base_label="clean",
            client=client,
        )

    assert result is not None
    assert result.error is None
    assert result.risk_adjustment == 12
    assert result.suggested_label == "malicious"


def test_build_verdict_applies_ai_delta(monkeypatch) -> None:
    from app.config import settings
    from app.enrichment import verdict as verdict_module
    from app.enrichment.ai_context import AIContextSummary

    monkeypatch.setattr(settings, "nvidia_ai_context_enabled", True)
    monkeypatch.setattr(
        verdict_module,
        "summarize_ioc_context",
        lambda *args, **kwargs: AIContextSummary(
            summary="Comments consistently describe malware C2.",
            key_points=["C2"],
            risk_adjustment=20,
            suggested_label="malicious",
            confidence=0.9,
            model=DEFAULT_NVIDIA_MODEL,
        ),
    )
    verdict = build_verdict(_bundle_with_comments())
    assert verdict.ai_context is not None
    assert verdict.ai_context.summary.startswith("Comments consistently")
    # virustotal: 2 malicious * 7 = 14, 1 suspicious * 2 = 2 → 16; +20 → 36
    assert verdict.score == 36
    assert any("AI context" in r for r in verdict.score_reasons)
    assert "AI summary" not in verdict.explanation


def test_build_verdict_skips_ai_when_disabled(monkeypatch) -> None:
    from app.enrichment import verdict as verdict_module

    called = {"value": False}

    def _should_not_run(*args, **kwargs):
        called["value"] = True
        raise AssertionError("AI should not run when enable_ai=False")

    monkeypatch.setattr(verdict_module, "summarize_ioc_context", _should_not_run)
    verdict = build_verdict(_bundle_with_comments(), enable_ai=False)
    assert called["value"] is False
    assert verdict.ai_context is None
    # Engine score only: 2*7 + 1*2 = 16
    assert verdict.score == 16
