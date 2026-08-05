"""Shared types for IOC enrichment sources.

The normalized `EnrichmentData` is what every source returns; its `model_dump()`
is stored in `EnrichmentResult.data` (JSONB) with `EnrichmentResult.source`.
"""

from __future__ import annotations

from pydantic import BaseModel, Field

# Verdicts, ordered by severity.
VERDICT_MALICIOUS = "malicious"
VERDICT_SUSPICIOUS = "suspicious"
VERDICT_HARMLESS = "harmless"
VERDICT_UNKNOWN = "unknown"


class EnrichmentError(Exception):
    """A recoverable failure while contacting or reading from a source."""


class EnrichmentTimeout(EnrichmentError):
    """A source did not respond within its own client timeout."""


class UnsupportedIOCType(EnrichmentError):
    """The source cannot enrich the given IOC type."""


class EnrichmentData(BaseModel):
    source: str
    type: str
    value: str
    found: bool
    verdict: str
    stats: dict[str, int] = Field(default_factory=dict)
    reputation: int | None = None
    permalink: str | None = None
    # Free-form, source-specific context (e.g. sandbox indicators, threat level).
    tags: list[str] = Field(default_factory=list)
    details: dict = Field(default_factory=dict)
