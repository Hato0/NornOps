import logging

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


NVIDIA_HOSTED_URL = "https://integrate.api.nvidia.com/v1"
DEFAULT_NVIDIA_MODEL = "nvidia/nemotron-3.5-super-vl-120b-a12b"
_RETIRED_HOSTED_MODELS = {
    "nvidia/llama-3.3-nemotron-super-49b-v1.5",
    "nvidia/nemotron-3-super-120b-a12b",
}


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    database_url: str = "postgresql+psycopg://postgres:postgres@localhost:5432/ioc_workbench"
    jwt_secret: str = "change-me"
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 60
    # Comma-separated list of origins allowed to call the API from a browser.
    cors_origins: str = "http://localhost:3000,http://127.0.0.1:3000"

    # VirusTotal enrichment source.
    virustotal_api_key: str | None = None
    virustotal_base_url: str = "https://www.virustotal.com/api/v3"
    virustotal_timeout_seconds: float = 10.0
    reputation_cache_ttl_seconds: int = 86400

    # AbuseIPDB enrichment source (IP reputation only).
    abuseipdb_api_key: str | None = None
    abuseipdb_base_url: str = "https://api.abuseipdb.com/api/v2"
    abuseipdb_timeout_seconds: float = 10.0
    abuseipdb_max_age_days: int = 90

    # ANY.RUN TI Lookup enrichment source (optional sandbox context).
    anyrun_api_key: str | None = None
    anyrun_base_url: str = "https://intelligence.api.any.run/api/v1"
    anyrun_timeout_seconds: float = 10.0

    # GreyNoise Community API enrichment source (IP noise/classification only).
    greynoise_api_key: str | None = None
    greynoise_base_url: str = "https://api.greynoise.io/v3/community"
    greynoise_timeout_seconds: float = 10.0

    # AlienVault OTX (community pulses / indicator context).
    otx_api_key: str | None = None
    otx_base_url: str = "https://otx.alienvault.com/api/v1"
    otx_timeout_seconds: float = 10.0

    # abuse.ch ThreatFox (malware IOC search).
    threatfox_api_key: str | None = None
    threatfox_base_url: str = "https://threatfox-api.abuse.ch/api/v1/"
    threatfox_timeout_seconds: float = 10.0

    # abuse.ch URLhaus (malicious URL / host listings). Auth-Key optional but often required.
    urlhaus_api_key: str | None = None
    urlhaus_base_url: str = "https://urlhaus-api.abuse.ch/v1"
    urlhaus_timeout_seconds: float = 10.0
    # When true, register URLhaus even without an Auth-Key (community endpoints).
    # Default false: abuse.ch often requires Auth-Key now; avoid noisy 401s.
    urlhaus_enabled: bool = False

    # Overall wall-clock budget for one IOC across all enrichment sources.
    enrichment_timeout_seconds: float = 15.0

    # NVIDIA Build (NIM) — community-comment / context summarization for IOC scoring.
    nvidia_api_key: str | None = None
    nvidia_base_url: str = NVIDIA_HOSTED_URL
    nvidia_model: str = DEFAULT_NVIDIA_MODEL
    nvidia_timeout_seconds: float = 90.0
    nvidia_max_tokens: int = 512
    nvidia_ai_context_enabled: bool = True
    # Bounded influence of the AI summary on the numeric risk score.
    nvidia_score_delta_min: int = -15
    nvidia_score_delta_max: int = 25

    # Redis cache for enrichment results (optional; disabled when redis_url unset).
    redis_url: str | None = None
    cache_enabled: bool = True
    cache_ttl_seconds: int = 3600  # found results
    cache_ttl_not_found_seconds: int = 300  # not-found results, re-checked sooner
    # Full verdict blob (sources + AI + site_meta). Default 1 day; refresh bypasses.
    verdict_cache_ttl_seconds: int = 86400
    redis_socket_timeout_seconds: float = 1.0
    # Lightweight HTML title/description fetch for domain/url site snapshots.
    site_meta_timeout_seconds: float = 8.0
    site_meta_enabled: bool = True
    # DuckDuckGo Instant Answer for "what is this website?" (no API key).
    site_identity_enabled: bool = True
    site_identity_timeout_seconds: float = 6.0

    # Default xCyclopedia snapshot used by scripts/update_kb.py.
    xcyclopedia_kb_url: str = (
        "https://raw.githubusercontent.com/strontic/xcyclopedia/master/"
        "output/strontic-xcyclopedia.json.zip"
    )
    lolbas_kb_url: str = "https://lolbas-project.github.io/api/lolbas.json"
    gtfobins_kb_url: str = "https://gtfobins.github.io/api.json"
    # Optional local NSRL export (CSV/TXT/SQLite/ZIP). Not downloaded automatically.
    nsrl_kb_path: str | None = None
    nsrl_kb_limit: int = 50000
    # Local microsoft/winget-pkgs checkout (or subset). Empty disables winget import.
    winget_pkgs_path: str | None = None
    # Comma-separated PackageIdentifier allowlist (empty = all manifests under path).
    winget_package_allowlist: str = (
        "AnyDeskSoftwareGmbH.AnyDesk,TeamViewer.TeamViewer,Microsoft.Teams,"
        "Microsoft.VisualStudioCode,Anysphere.Cursor,SlackTechnologies.Slack,"
        "Zoom.Zoom,Discord.Discord,Google.Chrome,Mozilla.Firefox,Microsoft.Edge"
    )
    # How often the kb-updater sidecar sleeps between refreshes (seconds).
    kb_update_interval_seconds: int = 86400

    # Edition: self_hosted (default, unlimited) | cloud (requires private entitlements entrypoint).
    nornops_edition: str = "self_hosted"
    # Cloud only: ``package.module:factory`` returning an EntitlementsProvider.
    entitlements_entrypoint: str | None = None
    # Cloud only: ``module.path:factory`` returning BillingService (Stripe checkout/portal).
    billing_entrypoint: str | None = None
    # Cloud only: ``module.path:factory`` returning list[APIRouter] (webhooks, etc.).
    extra_routers_entrypoint: str | None = None

    @model_validator(mode="after")
    def _migrate_retired_nvidia_model(self) -> "Settings":
        # Existing Compose deployments can still pin a retired hosted model in .env.
        # Private NIM servers may continue to serve those exact IDs.
        if (
            self.nvidia_base_url.rstrip("/") == NVIDIA_HOSTED_URL
            and self.nvidia_model in _RETIRED_HOSTED_MODELS
        ):
            logging.getLogger(__name__).warning(
                "NVIDIA retired %s. Using %s. Update NVIDIA_MODEL.",
                self.nvidia_model,
                DEFAULT_NVIDIA_MODEL,
            )
            self.nvidia_model = DEFAULT_NVIDIA_MODEL
        return self

    @property
    def cors_origins_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def winget_package_allowlist_set(self) -> set[str]:
        return {item.strip() for item in self.winget_package_allowlist.split(",") if item.strip()}


settings = Settings()
