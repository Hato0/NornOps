import time

import pytest

from app.enrichment import EnrichmentError, UnsupportedIOCType
from app.enrichment.base import EnrichmentData
from app.enrichment.orchestrator import EnrichmentOrchestrator, Source
from app.ioc_normalization import NormalizedIOC


def _data(source: str, value: str = "8.8.8.8", verdict: str = "malicious") -> EnrichmentData:
    return EnrichmentData(source=source, type="ip", value=value, found=True, verdict=verdict)


class _Ok:
    def __init__(self, source: str) -> None:
        self._source = source

    def enrich(self, ioc_type: str, value: str) -> EnrichmentData:
        return _data(self._source, value)


class _Raises:
    def __init__(self, exc: Exception) -> None:
        self._exc = exc

    def enrich(self, ioc_type: str, value: str) -> EnrichmentData:
        raise self._exc


class _Slow:
    def __init__(self, source: str, delay: float) -> None:
        self._source = source
        self._delay = delay

    def enrich(self, ioc_type: str, value: str) -> EnrichmentData:
        time.sleep(self._delay)
        return _data(self._source, value)


def _ioc(valid: bool = True) -> NormalizedIOC:
    return NormalizedIOC(type="ip", value="8.8.8.8", valid=valid)


def test_success_merges_all_sources_and_preserves_detail() -> None:
    orch = EnrichmentOrchestrator(
        [Source("vt", _Ok("vt")), Source("abuse", _Ok("abuse"))],
        timeout=5.0,
    )
    bundle = orch.enrich(_ioc())

    assert bundle.type == "ip"
    assert [r.source for r in bundle.results] == ["vt", "abuse"]
    assert all(r.status == "ok" for r in bundle.results)
    assert bundle.results[0].data.source == "vt"
    assert bundle.results[1].data.source == "abuse"


def test_partial_failure_is_isolated() -> None:
    orch = EnrichmentOrchestrator(
        [
            Source("vt", _Ok("vt")),
            Source("abuse", _Raises(EnrichmentError("rate limit exceeded"))),
        ],
        timeout=5.0,
    )
    bundle = orch.enrich(_ioc())

    by_source = {r.source: r for r in bundle.results}
    assert by_source["vt"].status == "ok"
    assert by_source["vt"].data is not None
    assert by_source["abuse"].status == "error"
    assert by_source["abuse"].error == "rate limit exceeded"
    assert by_source["abuse"].data is None


def test_unsupported_type_is_reported() -> None:
    orch = EnrichmentOrchestrator(
        [Source("abuse", _Raises(UnsupportedIOCType("no")))],
        timeout=5.0,
    )
    bundle = orch.enrich(_ioc())
    assert bundle.results[0].status == "unsupported"
    assert bundle.results[0].data is None


def test_unexpected_exception_is_isolated() -> None:
    orch = EnrichmentOrchestrator(
        [Source("vt", _Ok("vt")), Source("boom", _Raises(RuntimeError("kaboom")))],
        timeout=5.0,
    )
    bundle = orch.enrich(_ioc())
    by_source = {r.source: r for r in bundle.results}
    assert by_source["vt"].status == "ok"
    assert by_source["boom"].status == "error"
    assert "kaboom" in by_source["boom"].error


def test_timeout_marks_slow_source_without_failing_others() -> None:
    orch = EnrichmentOrchestrator(
        [Source("fast", _Ok("fast")), Source("slow", _Slow("slow", 1.0))],
        timeout=0.15,
    )
    bundle = orch.enrich(_ioc())
    by_source = {r.source: r for r in bundle.results}
    assert by_source["fast"].status == "ok"
    assert by_source["slow"].status == "timeout"
    assert by_source["slow"].error == "source timed out"


def test_sources_run_in_parallel() -> None:
    orch = EnrichmentOrchestrator(
        [Source("a", _Slow("a", 0.3)), Source("b", _Slow("b", 0.3))],
        timeout=5.0,
    )
    start = time.monotonic()
    bundle = orch.enrich(_ioc())
    elapsed = time.monotonic() - start

    assert all(r.status == "ok" for r in bundle.results)
    # Sequential would be ~0.6s; parallel should be well under.
    assert elapsed < 0.5


def test_invalid_ioc_skips_all_sources() -> None:
    orch = EnrichmentOrchestrator([Source("vt", _Ok("vt"))], timeout=5.0)
    bundle = orch.enrich(_ioc(valid=False))
    assert bundle.results == []


def test_no_sources_returns_empty_bundle() -> None:
    orch = EnrichmentOrchestrator([], timeout=5.0)
    bundle = orch.enrich(_ioc())
    assert bundle.type == "ip"
    assert bundle.value == "8.8.8.8"
    assert bundle.results == []
