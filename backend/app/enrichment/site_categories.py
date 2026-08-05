"""Canonical site-category badges for domain/url snapshots."""

from __future__ import annotations

import re

# Stable badge values shown in the UI.
SITE_CATEGORIES = frozenset(
    {
        "blog",
        "portfolio",
        "personal",
        "corporate",
        "commerce",
        "marketing",
        "saas",
        "docs",
        "login",
        "forum",
        "social",
        "news",
        "media",
        "education",
        "government",
        "finance",
        "banking",
        "healthcare",
        "gaming",
        "entertainment",
        "search",
        "email",
        "cdn",
        "infrastructure",
        "hosting",
        "download",
        "parked",
        "blank",
        "malware",
        "phishing",
        "adult",
        "unknown",
    }
)

# Map free-text / vendor / model labels onto the canonical set.
_ALIASES: dict[str, str] = {
    # Blog / personal
    "blog": "blog",
    "weblog": "blog",
    "blogging": "blog",
    "personal_blog": "blog",
    "personal": "personal",
    "personal_site": "personal",
    "personal_website": "personal",
    "homepage": "personal",
    "home_page": "personal",
    "portfolio": "portfolio",
    "resume": "portfolio",
    "cv": "portfolio",
    "project": "portfolio",
    "project_site": "portfolio",
    # Business
    "corporate": "corporate",
    "company": "corporate",
    "business": "corporate",
    "organization": "corporate",
    "organisation": "corporate",
    "brand": "corporate",
    # Commerce / marketing
    "commerce": "commerce",
    "e-commerce": "commerce",
    "ecommerce": "commerce",
    "shop": "commerce",
    "store": "commerce",
    "shopping": "commerce",
    "marketplace": "commerce",
    "retail": "commerce",
    "marketing": "marketing",
    "landing": "marketing",
    "landing_page": "marketing",
    "ads": "marketing",
    "advertising": "marketing",
    "promo": "marketing",
    "promotional": "marketing",
    # Product / docs
    "saas": "saas",
    "software": "saas",
    "product": "saas",
    "tech": "saas",
    "technology": "saas",
    "app": "saas",
    "application": "saas",
    "docs": "docs",
    "documentation": "docs",
    "developer": "docs",
    "api_docs": "docs",
    "wiki": "docs",
    # Auth
    "login": "login",
    "signin": "login",
    "sign_in": "login",
    "auth": "login",
    "authentication": "login",
    "portal": "login",
    "sso": "login",
    "account": "login",
    # Community
    "forum": "forum",
    "community": "forum",
    "discussion": "forum",
    "message_board": "forum",
    "social": "social",
    "social_network": "social",
    "social_media": "social",
    # Media / news
    "news": "news",
    "media": "media",
    "magazine": "news",
    "press": "news",
    "streaming": "media",
    "video": "media",
    "music": "entertainment",
    "entertainment": "entertainment",
    "gaming": "gaming",
    "game": "gaming",
    "games": "gaming",
    # Verticals
    "education": "education",
    "edu": "education",
    "school": "education",
    "university": "education",
    "government": "government",
    "gov": "government",
    "finance": "finance",
    "financial": "finance",
    "fintech": "finance",
    "banking": "banking",
    "bank": "banking",
    "healthcare": "healthcare",
    "health": "healthcare",
    "medical": "healthcare",
    # Infra
    "search": "search",
    "search_engine": "search",
    "email": "email",
    "webmail": "email",
    "mail": "email",
    "cdn": "cdn",
    "content_delivery": "cdn",
    "infrastructure": "infrastructure",
    "network": "infrastructure",
    "isp": "infrastructure",
    "hosting": "hosting",
    "web_hosting": "hosting",
    "cloud": "infrastructure",
    "download": "download",
    "file_hosting": "download",
    "file_share": "download",
    "shareware": "download",
    # Risk / empty
    "parked": "parked",
    "parking": "parked",
    "domain_parking": "parked",
    "for_sale": "parked",
    "blank": "blank",
    "empty": "blank",
    "placeholder": "blank",
    "under_construction": "blank",
    "coming_soon": "blank",
    "malware": "malware",
    "malicious": "malware",
    "c2": "malware",
    "command_and_control": "malware",
    "botnet": "malware",
    "phishing": "phishing",
    "phish": "phishing",
    "credential_harvest": "phishing",
    "scam": "phishing",
    "adult": "adult",
    "porn": "adult",
    "pornography": "adult",
    "unknown": "unknown",
    "other": "unknown",
    "n/a": "unknown",
    "na": "unknown",
    "none": "unknown",
}

_KEYWORD_RULES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\b(phish|credential.?harvest|login.?lure|fake.?bank)\b", re.I), "phishing"),
    (re.compile(r"\b(malware|c2|command.?and.?control|botnet|ransomware)\b", re.I), "malware"),
    (re.compile(r"\b(parked|domain.?parking|for.?sale|buy.?this.?domain)\b", re.I), "parked"),
    (re.compile(r"\b(blank|empty.?page|under.?construction|coming.?soon|no.?content)\b", re.I), "blank"),
    (re.compile(r"\b(blog|weblog|blogging)\b", re.I), "blog"),
    (re.compile(r"\b(portfolio|resume|curriculum.?vitae|\bcv\b)\b", re.I), "portfolio"),
    (re.compile(r"\b(personal|hobby|side.?project|project.?related)\b", re.I), "personal"),
    (re.compile(r"\b(e-?commerce|online.?store|web.?shop|marketplace|shopping)\b", re.I), "commerce"),
    (re.compile(r"\b(marketing|landing.?page|promotional|advertis)\b", re.I), "marketing"),
    (re.compile(r"\b(saas|software.?as.?a.?service|cloud.?product)\b", re.I), "saas"),
    (re.compile(r"\b(documentation|docs\.|developer.?docs|api.?reference)\b", re.I), "docs"),
    (re.compile(r"\b(login|sign.?in|authentication|sso|account.?portal)\b", re.I), "login"),
    (re.compile(r"\b(forum|message.?board|discussion.?board|community.?site)\b", re.I), "forum"),
    (re.compile(r"\b(social.?network|social.?media)\b", re.I), "social"),
    (re.compile(r"\b(news|magazine|press.?site|journalism)\b", re.I), "news"),
    (re.compile(r"\b(stream(ing)?|video.?platform|media.?site)\b", re.I), "media"),
    (re.compile(r"\b(university|school|education|e-?learning|college)\b", re.I), "education"),
    (re.compile(r"\b(government|gov\.|municipal|public.?sector)\b", re.I), "government"),
    (re.compile(r"\b(bank(ing)?|credit.?union)\b", re.I), "banking"),
    (re.compile(r"\b(finance|fintech|invest(ment)?|trading.?platform)\b", re.I), "finance"),
    (re.compile(r"\b(health.?care|medical|hospital|clinic)\b", re.I), "healthcare"),
    (re.compile(r"\b(gaming|video.?game|game.?studio)\b", re.I), "gaming"),
    (re.compile(r"\b(cdn|content.?delivery)\b", re.I), "cdn"),
    (re.compile(r"\b(hosting|web.?host|vps|shared.?host)\b", re.I), "hosting"),
    (re.compile(r"\b(infrastructure|isp|telecom|network.?provider)\b", re.I), "infrastructure"),
    (re.compile(r"\b(download|file.?host|file.?shar)\b", re.I), "download"),
    (re.compile(r"\b(webmail|email.?service|mail.?provider)\b", re.I), "email"),
    (re.compile(r"\b(search.?engine)\b", re.I), "search"),
    (re.compile(r"\b(company|corporate|business|organization|organisation)\b", re.I), "corporate"),
    (re.compile(r"\b(adult|pornograph|xxx)\b", re.I), "adult"),
]


def normalize_site_category(value: object) -> str | None:
    if value is None or value == "":
        return None
    text = str(value).strip().lower().replace("-", "_").replace(" ", "_")
    text = re.sub(r"_+", "_", text).strip("_")
    if text in SITE_CATEGORIES:
        return text
    if text in _ALIASES:
        return _ALIASES[text]
    # Partial alias match: "personal_blog_site" → blog via contained tokens.
    for token in text.split("_"):
        if token in _ALIASES:
            return _ALIASES[token]
    return "unknown"


def infer_site_category(*texts: str | None) -> str | None:
    """Best-effort category from free text when the model returns unknown/empty."""
    blob = " ".join(t for t in texts if t).strip()
    if not blob:
        return None
    for pattern, category in _KEYWORD_RULES:
        if pattern.search(blob):
            return category
    return None


def resolve_site_category(
    raw: object,
    *,
    fallback_texts: list[str | None] | None = None,
) -> str | None:
    """Normalize model/vendor category; infer from text when still unknown."""
    normalized = normalize_site_category(raw)
    if normalized and normalized != "unknown":
        return normalized
    inferred = infer_site_category(*(fallback_texts or []))
    return inferred or normalized or None


def site_category_choices_prompt() -> str:
    return "|".join(sorted(SITE_CATEGORIES - {"unknown"}) + ["unknown"])
