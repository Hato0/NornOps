"""NVIDIA NIM summarizer for multi-source IOC community/context comments.

Fail-open: API/parse failures return an error summary so enrichment still works on
sandbox/engine scores alone. The model may suggest a bounded score delta; it
never exclusively decides the verdict.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any

import httpx
from pydantic import BaseModel, Field, field_validator

from app.config import settings
from app.enrichment.orchestrator import EnrichmentBundle
from app.enrichment.site_categories import site_category_choices_prompt

LOGGER = logging.getLogger("nornops.ai_context")

_CODE_FENCE_RE = re.compile(r"```(?:json)?\s*([\s\S]*?)\s*```", re.IGNORECASE)
_THINK_RE = re.compile(r"<think>[\s\S]*?</think>", re.IGNORECASE)
_LEADING_PLUS_RE = re.compile(r"(:\s*)\+(\d+(?:\.\d+)?)")
_TRAILING_COMMA_RE = re.compile(r",(\s*[}\]])")
_PY_LITERAL_RE = re.compile(r"\b(None|True|False)\b")


class AIContextSummary(BaseModel):
    summary: str
    key_points: list[str] = Field(default_factory=list)
    risk_adjustment: int = 0
    suggested_label: str | None = None
    confidence: float = 0.0
    model: str | None = None
    error: str | None = None
    site_category: str | None = None
    site_summary: str | None = None

    @field_validator("suggested_label", mode="before")
    @classmethod
    def _normalize_label(cls, value: Any) -> str | None:
        if value is None or value == "":
            return None
        text = str(value).strip().lower()
        if text in {"clean", "harmless"}:
            return "clean"
        if text in {"suspicious", "malicious"}:
            return text
        return None


def _clip(text: str, limit: int = 400) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def gather_context_snippets(bundle: EnrichmentBundle, *, max_comments: int = 8) -> list[str]:
    """Flatten analyst-relevant free text from enrichment sources."""
    snippets: list[str] = []
    for result in bundle.results:
        data = result.data
        if result.status != "ok" or data is None or not data.found:
            continue
        header = f"[{data.source}] verdict={data.verdict} stats={data.stats}"
        snippets.append(header)
        if data.tags:
            snippets.append(f"[{data.source}] tags: {', '.join(data.tags[:10])}")
        details = data.details or {}
        comments = details.get("comments") or []
        if isinstance(comments, list):
            # Prefer higher-voted comments first to keep the prompt short.
            ranked: list[tuple[int, dict | str]] = []
            for comment in comments:
                if isinstance(comment, dict):
                    ranked.append((int(comment.get("votes_positive", 0) or 0), comment))
                elif isinstance(comment, str) and comment.strip():
                    ranked.append((0, comment))
            ranked.sort(key=lambda item: item[0], reverse=True)
            for _, comment in ranked[:max_comments]:
                if isinstance(comment, dict):
                    text = str(comment.get("text") or "").strip()
                    if text:
                        votes = comment.get("votes_positive", 0)
                        snippets.append(
                            f"[{data.source} comment +{votes}] {_clip(text, 280)}"
                        )
                elif isinstance(comment, str) and comment.strip():
                    snippets.append(f"[{data.source} comment] {_clip(comment, 280)}")
        for key in (
            "isp",
            "domain",
            "usage_type",
            "country_code",
            "classification",
            "name",
            "threat_level",
            "threat",
            "url_status",
            "host",
        ):
            value = details.get(key)
            if value not in (None, "", []):
                snippets.append(f"[{data.source}] {key}={value}")
        families = details.get("malware_families") or []
        if families:
            snippets.append(f"[{data.source}] malware_families={', '.join(map(str, families[:8]))}")
        threat_types = details.get("threat_types") or []
        if threat_types:
            snippets.append(
                f"[{data.source}] threat_types={', '.join(map(str, threat_types[:8]))}"
            )
        pulse_names = details.get("pulse_names") or []
        if pulse_names:
            snippets.append(
                f"[{data.source}] pulse_names={', '.join(map(str, pulse_names[:6]))}"
            )
        categories = details.get("categories") or []
        if categories:
            snippets.append(
                f"[{data.source}] categories={', '.join(map(str, categories[:10]))}"
            )
        classification = details.get("popular_threat_classification")
        if classification:
            snippets.append(f"[{data.source}] popular_threat_classification={classification}")
        flagged = details.get("flagged_engines") or []
        if flagged:
            snippets.append(
                f"[{data.source}] flagged_engines={', '.join(map(str, flagged[:10]))}"
            )
    return snippets


def _system_prompt(*, include_site: bool) -> str:
    # /no_think turns off Nemotron Super reasoning mode so the model returns
    # JSON in message.content instead of burning max_tokens on chain-of-thought.
    site_fields = (
        f',"site_category":"{site_category_choices_prompt()}",'
        '"site_summary":"1-2 sentence plain-language what the site appears to be"'
        if include_site
        else ""
    )
    site_rules = (
        " For domain/url IOCs also set site_category and site_summary from page metadata, "
        "public identity text, vendor categories, and TI evidence. "
        "Pick the single best site_category from the allowed list — prefer specific labels "
        "like blog, portfolio, personal, corporate, commerce, saas, docs over unknown. "
        "Use unknown only when there is truly no signal. "
        "site_category must not invent malware/phishing labels without evidence. "
        if include_site
        else " "
    )
    return (
        "/no_think\n"
        "You are a senior SOC detection engineer assisting IOC triage. "
        "Given multi-source enrichment (sandbox/engine scores plus community comments), "
        "produce a concise analyst summary. Community comments are noisy: discount jokes, "
        "unverified claims, and marketing; weigh consistent technical claims higher. "
        "Reply with ONLY one minified JSON object and nothing else "
        "(no markdown fences, no rationale, no prose). Example:\n"
        '{"summary":"Analyst summary here.","key_points":["point"],'
        '"risk_adjustment":10,"suggested_label":"suspicious","confidence":0.7'
        f"{site_fields}"
        "}\n"
        "Rules: risk_adjustment is an integer from -15 to 25 with no leading plus sign "
        "(use 10 or -5, never +10). Prefer 0 when comments add no clear signal. "
        "suggested_label is clean, suspicious, malicious, or null. "
        "confidence is a number from 0.0 to 1.0."
        f"{site_rules}"
        "Do not invent IOCs, malware families, or detections that are not in the evidence."
    )


def _user_prompt(
    bundle: EnrichmentBundle,
    base_score: int,
    base_label: str,
    snippets: list[str],
    *,
    site_meta: Any | None = None,
    site_identity: Any | None = None,
    site_categories: list[str] | None = None,
) -> str:
    evidence = "\n".join(snippets[:28]) if snippets else "(no community/context text available)"
    site_block = ""
    if site_meta is not None or site_identity is not None or site_categories:
        site_block = "\nSite context:\n"
        if site_identity is not None:
            site_block += (
                f"  identity_name: {getattr(site_identity, 'name', None) or '(none)'}\n"
                f"  identity_summary: {getattr(site_identity, 'summary', None) or '(none)'}\n"
                f"  identity_entity: {getattr(site_identity, 'entity', None) or '(none)'}\n"
            )
        if site_meta is not None:
            site_block += (
                f"  page_title: {getattr(site_meta, 'title', None) or '(none)'}\n"
                f"  page_description: {getattr(site_meta, 'description', None) or '(none)'}\n"
                f"  final_url: {getattr(site_meta, 'final_url', None) or '(none)'}\n"
            )
        if site_categories:
            site_block += f"  vendor_categories: {', '.join(site_categories[:12])}\n"
    return (
        f"IOC type: {bundle.type}\n"
        f"IOC value: {bundle.value}\n"
        f"Current engine/sandbox score: {base_score}/100 ({base_label})\n"
        f"{site_block}\n"
        f"Evidence:\n{evidence}\n"
    )


def _message_text(message: Any) -> str:
    """Normalize OpenAI-compatible message content (string, list parts, or null)."""
    if message is None:
        return ""
    if isinstance(message, str):
        return message
    if isinstance(message, dict):
        content = message.get("content")
        # Some NIM reasoning models put text in alternate fields when content is null.
        if content in (None, ""):
            for key in ("reasoning_content", "text", "refusal"):
                alt = message.get(key)
                if isinstance(alt, str) and alt.strip():
                    return alt
            return ""
        return _message_text(content)
    if isinstance(message, list):
        parts: list[str] = []
        for part in message:
            if isinstance(part, str):
                parts.append(part)
            elif isinstance(part, dict):
                text = part.get("text") or part.get("content")
                if isinstance(text, str):
                    parts.append(text)
        return "\n".join(parts)
    return str(message)


def _soft_repair_json(text: str) -> str:
    """Fix common LLM JSON mistakes (leading +, trailing commas, Python literals)."""
    text = _LEADING_PLUS_RE.sub(r"\1\2", text)
    text = _TRAILING_COMMA_RE.sub(r"\1", text)
    text = _PY_LITERAL_RE.sub(
        lambda m: {"None": "null", "True": "true", "False": "false"}[m.group(1)],
        text,
    )
    return text


def _candidate_json_texts(text: str) -> list[str]:
    """Yield likely JSON object substrings from model output."""
    cleaned = _THINK_RE.sub("", text).strip()
    candidates: list[str] = []
    if cleaned:
        candidates.append(cleaned)
    for match in _CODE_FENCE_RE.finditer(cleaned):
        fenced = match.group(1).strip()
        if fenced and fenced not in candidates:
            candidates.append(fenced)
    start = cleaned.find("{")
    if start >= 0:
        brace = cleaned[start:]
        if brace not in candidates:
            candidates.append(brace)
    return candidates


def _loads_json_object(text: str) -> dict[str, Any]:
    decoder = json.JSONDecoder()
    for raw in (text, _soft_repair_json(text)):
        snippet = raw.strip()
        if not snippet:
            continue
        start = snippet.find("{")
        if start < 0:
            continue
        try:
            obj, _ = decoder.raw_decode(snippet, start)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            return obj
    raise json.JSONDecodeError("No valid JSON object found", text, 0)


def _parse_model_json(content: Any) -> dict[str, Any]:
    if content is None:
        raise ValueError("model returned empty content")
    text = content if isinstance(content, str) else _message_text(content)
    text = text.strip()
    if not text:
        raise ValueError("model returned empty content")
    errors: list[Exception] = []
    for candidate in _candidate_json_texts(text):
        try:
            return _loads_json_object(candidate)
        except (json.JSONDecodeError, ValueError) as exc:
            errors.append(exc)
    if errors:
        raise errors[-1]
    raise ValueError("model returned empty content")


def summarize_ioc_context(
    bundle: EnrichmentBundle,
    *,
    base_score: int,
    base_label: str,
    site_meta: Any | None = None,
    site_identity: Any | None = None,
    site_categories: list[str] | None = None,
    client: httpx.Client | None = None,
) -> AIContextSummary | None:
    """Return a summary or an error, or None when disabled or lacking evidence."""
    if not settings.nvidia_ai_context_enabled or not settings.nvidia_api_key:
        return None

    snippets = gather_context_snippets(bundle)
    include_site = bundle.type in {"domain", "url"}
    has_site_context = bool(
        include_site
        and (site_meta is not None or site_identity is not None or site_categories)
    )
    if not snippets and not has_site_context:
        return None

    payload = {
        "model": settings.nvidia_model,
        "messages": [
            {"role": "system", "content": _system_prompt(include_site=include_site)},
            {
                "role": "user",
                "content": _user_prompt(
                    bundle,
                    base_score,
                    base_label,
                    snippets,
                    site_meta=site_meta if include_site else None,
                    site_identity=site_identity if include_site else None,
                    site_categories=site_categories if include_site else None,
                ),
            },
        ],
        "temperature": 0.0,
        "top_p": 1.0,
        "max_tokens": settings.nvidia_max_tokens,
        "stream": False,
        # Extra guard for NIM chat-template reasoning control.
        "chat_template_kwargs": {"enable_thinking": False},
    }
    headers = {
        "Authorization": f"Bearer {settings.nvidia_api_key}",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    url = f"{settings.nvidia_base_url.rstrip('/')}/chat/completions"
    timeout = httpx.Timeout(
        connect=10.0,
        read=float(settings.nvidia_timeout_seconds),
        write=30.0,
        pool=10.0,
    )

    try:
        if client is not None:
            response = client.post(url, headers=headers, json=payload, timeout=timeout)
        else:
            with httpx.Client(timeout=timeout) as http_client:
                response = http_client.post(url, headers=headers, json=payload)
    except httpx.TimeoutException:
        LOGGER.warning(
            "NVIDIA AI context timed out for %s %s after %ss",
            bundle.type,
            bundle.value,
            settings.nvidia_timeout_seconds,
        )
        return AIContextSummary(
            summary="",
            error=f"AI request timed out after {int(settings.nvidia_timeout_seconds)}s",
        )
    except httpx.HTTPError as exc:
        LOGGER.warning("NVIDIA AI context request failed: %s", exc)
        return AIContextSummary(
            summary="",
            error="AI request failed",
        )

    if response.status_code >= 400:
        LOGGER.warning("NVIDIA AI context HTTP %s for model %s", response.status_code, settings.nvidia_model)
        reason = {
            401: "AI provider authentication failed",
            403: "AI provider denied access",
            404: "AI model or endpoint not found",
            410: "AI model retired. Update NVIDIA_MODEL",
            429: "AI provider rate limit reached",
        }.get(response.status_code, "AI provider returned an error")
        return AIContextSummary(
            summary="",
            error=f"{reason} (HTTP {response.status_code})",
        )

    content = ""
    try:
        body = response.json()
        message = body["choices"][0]["message"]
        content = _message_text(message)
        parsed = _parse_model_json(content)
    except (KeyError, IndexError, TypeError, ValueError, AttributeError, json.JSONDecodeError) as exc:
        LOGGER.warning(
            "NVIDIA AI context parse failed: %s; content=%r",
            exc,
            content[:240],
        )
        return AIContextSummary(
            summary="",
            error="AI response could not be parsed",
        )

    delta = int(parsed.get("risk_adjustment") or 0)
    delta = max(settings.nvidia_score_delta_min, min(settings.nvidia_score_delta_max, delta))
    confidence = float(parsed.get("confidence") or 0.0)
    confidence = max(0.0, min(1.0, confidence))
    key_points = parsed.get("key_points") or []
    if not isinstance(key_points, list):
        key_points = []
    site_category = parsed.get("site_category") if include_site else None
    site_summary_raw = parsed.get("site_summary") if include_site else None
    site_summary = (
        _clip(str(site_summary_raw), 400) if site_summary_raw not in (None, "") else None
    )
    return AIContextSummary(
        summary=_clip(str(parsed.get("summary") or ""), 800),
        key_points=[_clip(str(point), 200) for point in key_points[:6] if str(point).strip()],
        risk_adjustment=delta,
        suggested_label=parsed.get("suggested_label"),
        confidence=confidence,
        site_category=str(site_category).strip().lower() if site_category else None,
        site_summary=site_summary,
    )
