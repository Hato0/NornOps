"""Usage meters for daily quotas (limits live in the cloud catalog)."""

ENRICH = "enrich"
AI = "ai"
PATH = "path"

ALL_METERS: frozenset[str] = frozenset({ENRICH, AI, PATH})
