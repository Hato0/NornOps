"""v1 IOC risk scoring.

A deliberately simple, transparent scoring model: each known signal contributes
explicit, tunable points; the total is clamped to 0-100 and mapped to a label.
No machine learning. Adjust WEIGHTS / THRESHOLDS below to tune.
"""

from __future__ import annotations

from typing import Iterable

from pydantic import BaseModel, Field

from app.enrichment.base import EnrichmentData
from app.enrichment.orchestrator import EnrichmentBundle

# Points contributed by each signal. Tune these freely.
WEIGHTS = {
    "virustotal_malicious": 7,  # per VT engine flagging malicious (capped)
    "virustotal_suspicious": 2,  # per VT engine flagging suspicious (capped)
    "abuseipdb_confidence": 0.5,  # per AbuseIPDB confidence percent (0-100 -> up to 50)
    "anyrun_malicious": 45,  # flat, ANY.RUN sandbox verdict malicious
    "anyrun_suspicious": 20,  # flat, ANY.RUN sandbox verdict suspicious
    "malware_family_identified": 25,  # flat, a named malware family
    "otx_pulse": 5,  # per OTX pulse (capped)
    "threatfox_hit": 30,  # flat when ThreatFox lists the IOC
    "urlhaus_online": 30,  # flat when URLhaus lists online/malicious
}

# Cap how many VT engines / OTX pulses can contribute, so one noisy source can't dominate.
CAP_VT_MALICIOUS_ENGINES = 10
CAP_VT_SUSPICIOUS_ENGINES = 10
CAP_OTX_PULSES = 3

# Score -> label boundaries.
SUSPICIOUS_THRESHOLD = 30
MALICIOUS_THRESHOLD = 70

LABEL_CLEAN = "clean"
LABEL_SUSPICIOUS = "suspicious"
LABEL_MALICIOUS = "malicious"


class RiskScore(BaseModel):
    score: int
    label: str
    explanation: str
    reasons: list[str] = Field(default_factory=list)


def _label(score: int) -> str:
    if score >= MALICIOUS_THRESHOLD:
        return LABEL_MALICIOUS
    if score >= SUSPICIOUS_THRESHOLD:
        return LABEL_SUSPICIOUS
    return LABEL_CLEAN


def _format_explanation(score: int, label: str, reasons: list[str]) -> str:
    if reasons:
        return f"Score {score}/100 ({label}): " + "; ".join(reasons) + "."
    return f"Score {score}/100 ({label}): no risk signals found."


def _score_virustotal(data: EnrichmentData, reasons: list[str]) -> float:
    points = 0.0
    malicious = data.stats.get("malicious", 0)
    suspicious = data.stats.get("suspicious", 0)
    if malicious:
        capped = min(malicious, CAP_VT_MALICIOUS_ENGINES)
        pts = capped * WEIGHTS["virustotal_malicious"]
        points += pts
        noun = "engine" if malicious == 1 else "engines"
        reasons.append(f"VirusTotal · {malicious} malicious {noun} (+{pts:g})")
    if suspicious:
        capped = min(suspicious, CAP_VT_SUSPICIOUS_ENGINES)
        pts = capped * WEIGHTS["virustotal_suspicious"]
        points += pts
        noun = "engine" if suspicious == 1 else "engines"
        reasons.append(f"VirusTotal · {suspicious} suspicious {noun} (+{pts:g})")
    return points


def _score_abuseipdb(data: EnrichmentData, reasons: list[str]) -> float:
    confidence = data.stats.get("abuse_confidence_score", 0)
    if not confidence:
        return 0.0
    pts = confidence * WEIGHTS["abuseipdb_confidence"]
    reasons.append(f"AbuseIPDB · {confidence}% abuse confidence (+{pts:g})")
    return pts


def _score_anyrun(data: EnrichmentData, reasons: list[str]) -> float:
    points = 0.0
    if data.verdict == LABEL_MALICIOUS:
        pts = WEIGHTS["anyrun_malicious"]
        points += pts
        reasons.append(f"ANY.RUN · sandbox malicious (+{pts:g})")
    elif data.verdict == LABEL_SUSPICIOUS:
        pts = WEIGHTS["anyrun_suspicious"]
        points += pts
        reasons.append(f"ANY.RUN · sandbox suspicious (+{pts:g})")
    families = data.details.get("malware_families") or []
    if families:
        pts = WEIGHTS["malware_family_identified"]
        points += pts
        reasons.append(f"Malware family · {', '.join(map(str, families[:4]))} (+{pts:g})")
    return points


def _score_otx(data: EnrichmentData, reasons: list[str]) -> float:
    count = int(data.stats.get("pulse_count") or 0)
    if count <= 0:
        return 0.0
    capped = min(count, CAP_OTX_PULSES)
    pts = capped * WEIGHTS["otx_pulse"]
    noun = "pulse" if count == 1 else "pulses"
    reasons.append(f"OTX · {count} {noun} (+{pts:g})")
    return pts


def _score_threatfox(data: EnrichmentData, reasons: list[str]) -> float:
    if not data.found:
        return 0.0
    pts = WEIGHTS["threatfox_hit"]
    families = data.details.get("malware_families") or []
    label = ", ".join(map(str, families[:3])) if families else "listed IOC"
    reasons.append(f"ThreatFox · {label} (+{pts:g})")
    return pts


def _score_urlhaus(data: EnrichmentData, reasons: list[str]) -> float:
    if not data.found:
        return 0.0
    if data.verdict not in {LABEL_MALICIOUS, LABEL_SUSPICIOUS, "malicious", "suspicious"}:
        # Harmless/unknown listings contribute no risk points.
        if data.verdict in {"harmless", "unknown"}:
            return 0.0
    pts = WEIGHTS["urlhaus_online"]
    online = data.stats.get("online_urls", 0)
    reasons.append(f"URLhaus · listed ({online} online) (+{pts:g})")
    return pts


_SCORERS = {
    "virustotal": _score_virustotal,
    "abuseipdb": _score_abuseipdb,
    "anyrun": _score_anyrun,
    "otx": _score_otx,
    "threatfox": _score_threatfox,
    "urlhaus": _score_urlhaus,
}


def compute_risk(results: Iterable[EnrichmentData]) -> RiskScore:
    total = 0.0
    reasons: list[str] = []
    for data in results:
        if not data.found:
            continue
        scorer = _SCORERS.get(data.source)
        if scorer is not None:
            total += scorer(data, reasons)

    score = int(round(min(100.0, max(0.0, total))))
    label = _label(score)
    return RiskScore(
        score=score,
        label=label,
        explanation=_format_explanation(score, label, reasons),
        reasons=reasons,
    )


def apply_ai_adjustment(
    risk: RiskScore,
    *,
    delta: int,
    summary: str | None = None,
    min_delta: int = -15,
    max_delta: int = 25,
) -> RiskScore:
    """Apply a bounded AI-suggested delta to an existing risk score.

    The AI narrative stays in ``ai_context`` on the verdict — it is not stuffed
    into the explanation string (that made the hero unreadable).
    """
    clamped = max(min_delta, min(max_delta, int(delta)))
    if clamped == 0:
        return risk
    score = int(round(min(100.0, max(0.0, risk.score + clamped))))
    label = _label(score)
    reasons = list(risk.reasons)
    reasons.append(f"AI context · score adjustment ({clamped:+d})")
    return RiskScore(
        score=score,
        label=label,
        explanation=_format_explanation(score, label, reasons),
        reasons=reasons,
    )


def score_bundle(bundle: EnrichmentBundle) -> RiskScore:
    """Score an orchestrator bundle, using only successful source results."""
    return compute_risk(r.data for r in bundle.results if r.status == "ok" and r.data is not None)
