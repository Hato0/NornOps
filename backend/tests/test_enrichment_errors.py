"""Error-handling behavior for the enrichment pipeline.

Covers client-level timeouts, wall-clock timeouts, per-source API errors,
failure isolation, error-message bounding, and visibility of failures in the
normalized verdict output.
"""

from __future__ import annotations

import time

import httpx
import pytest

from app.enrichment import (
    AbuseIPDBClient,
    AnyRunClient,
    EnrichmentError,
    EnrichmentOrchestrator,
    EnrichmentTimeout,
    Source,
    VirusTotalClient,
    build_verdict,
)
from app.enrichment.base import EnrichmentData
from app.ioc_normalization import NormalizedIOC


def _ioc() -> NormalizedIOC:
    return NormalizedIOC(type="ip", value="8.8.8.8", valid=True)


def _timeout_transport() -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("read timed out", request=request)

    return httpx.MockTransport(handler)


# --- client-level timeouts map to EnrichmentTimeout ---------------------------


def test_virustotal_client_timeout_raises_enrichment_timeout() -> None:
    client = httpx.Client(transport=_timeout_transport())
    with pytest.raises(EnrichmentTimeout):
        VirusTotalClient(api_key="k", client=client).enrich("ip", "8.8.8.8")


def test_abuseipdb_client_timeout_raises_enrichment_timeout() -> None:
    client = httpx.Client(transport=_timeout_transport())
    with pytest.raises(EnrichmentTimeout):
        AbuseIPDBClient(api_key="k", client=client).enrich("ip", "8.8.8.8")


def test_anyrun_client_timeout_raises_enrichment_timeout() -> None:
    client = httpx.Client(transport=_timeout_transport())
    with pytest.raises(EnrichmentTimeout):
        AnyRunClient(api_key="k", client=client).enrich("ip", "8.8.8.8")


# --- orchestrator classification ---------------------------------------------


class _RaisesTimeout:
    def enrich(self, ioc_type: str, value: str) -> EnrichmentData:
        raise EnrichmentTimeout("provider timed out")


class _RaisesError:
    def __init__(self, message: str = "boom") -> None:
        self._message = message

    def enrich(self, ioc_type: str, value: str) -> EnrichmentData:
        raise EnrichmentError(self._message)


class _Ok:
    def __init__(self, source: str) -> None:
        self._source = source

    def enrich(self, ioc_type: str, value: str) -> EnrichmentData:
        return EnrichmentData(
            source=self._source, type=ioc_type, value=value, found=True, verdict="malicious"
        )


class _Slow:
    def enrich(self, ioc_type: str, value: str) -> EnrichmentData:
        time.sleep(0.2)
        return EnrichmentData(
            source="slow", type=ioc_type, value=value, found=True, verdict="harmless"
        )


def test_client_timeout_recorded_as_timeout_status() -> None:
    orch = EnrichmentOrchestrator([Source("vt", _RaisesTimeout())], timeout=5.0)
    result = orch.enrich(_ioc()).results[0]
    assert result.status == "timeout"
    assert result.error == "provider timed out"


def test_wall_clock_timeout_recorded_as_timeout_status() -> None:
    orch = EnrichmentOrchestrator([Source("slow", _Slow())], timeout=0.01)
    result = orch.enrich(_ioc()).results[0]
    assert result.status == "timeout"
    assert result.error == "source timed out"


def test_api_error_recorded_per_source() -> None:
    orch = EnrichmentOrchestrator([Source("vt", _RaisesError("rate limit exceeded"))], timeout=5.0)
    result = orch.enrich(_ioc()).results[0]
    assert result.status == "error"
    assert result.error == "rate limit exceeded"


def test_one_provider_failure_does_not_kill_the_result() -> None:
    orch = EnrichmentOrchestrator(
        [
            Source("ok", _Ok("ok")),
            Source("bad", _RaisesError("kaput")),
            Source("slow_bad", _RaisesTimeout()),
        ],
        timeout=5.0,
    )
    bundle = orch.enrich(_ioc())
    by_source = {r.source: r.status for r in bundle.results}
    assert by_source == {"ok": "ok", "bad": "error", "slow_bad": "timeout"}
    # The healthy source still carries usable data.
    ok = next(r for r in bundle.results if r.source == "ok")
    assert ok.data is not None and ok.data.verdict == "malicious"


def test_error_message_is_bounded_but_not_hidden() -> None:
    orch = EnrichmentOrchestrator([Source("noisy", _RaisesError("x" * 1000))], timeout=5.0)
    result = orch.enrich(_ioc()).results[0]
    assert result.status == "error"
    assert result.error is not None
    assert result.error.startswith("x")  # useful content preserved
    assert len(result.error) <= 301  # 300 chars + ellipsis, not the full 1000


def test_failures_are_visible_in_normalized_verdict() -> None:
    orch = EnrichmentOrchestrator(
        [Source("ok", _Ok("ok")), Source("bad", _RaisesError("nope"))],
        timeout=5.0,
    )
    verdict = build_verdict(orch.enrich(_ioc()))
    statuses = {s.source: s.status for s in verdict.sources}
    assert statuses == {"ok": "ok", "bad": "error"}
    bad = next(s for s in verdict.sources if s.source == "bad")
    assert bad.error == "nope"  # surfaced, not swallowed
    # Coverage-based confidence reflects that half the sources failed.
    assert verdict.confidence == 50
