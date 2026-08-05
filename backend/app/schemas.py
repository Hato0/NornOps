from datetime import datetime
import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from app.enrichment import Verdict


class UserRegister(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)
    organization_name: str = Field(min_length=1, max_length=255)


class UserLogin(BaseModel):
    email: EmailStr
    password: str


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    email: EmailStr
    created_at: datetime


class MembershipOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    organization_id: int
    role: str


class OrganizationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str


class MeterUsageOut(BaseModel):
    used: int = 0
    limit: int | None = None


class EntitlementsOut(BaseModel):
    edition: str
    plan: str
    features: dict[str, bool]
    meters: dict[str, MeterUsageOut]
    upgrade_available: bool = False


class MeOut(UserOut):
    memberships: list[MembershipOut] = []


class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"


class IOCEnrichRequest(BaseModel):
    values: list[str] = Field(min_length=1, max_length=1000)
    # Per-request AI toggle; forced off when org lacks the AI entitlement.
    enable_ai: bool = True
    # When true, bypass Redis verdict cache and re-run sources + AI.
    refresh: bool = False
    # Optional workspace context. Cloud quotas / plans are per user.
    organization_id: int | None = None


class NormalizedIOCOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    type: str
    value: str
    valid: bool


class IOCCreate(BaseModel):
    type: str = Field(min_length=1, max_length=32)
    value: str = Field(min_length=1, max_length=2048)


class IOCOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    organization_id: int
    created_by: int | None
    type: str
    value: str
    description: str | None
    created_at: datetime
    updated_at: datetime


class IOCEnrichItem(BaseModel):
    type: str
    value: str
    valid: bool
    # Present for valid IOCs; null when the value could not be parsed.
    verdict: Verdict | None = None
    cached: bool = False
    cached_at: datetime | None = None


class IOCEnrichResponse(BaseModel):
    results: list[IOCEnrichItem]


class ExecutableKBSearchResult(BaseModel):
    filename: str
    os: str
    canonical_paths: list[str]
    product: str | None
    vendor: str | None
    description: str | None
    tags: list[str]


class PathKBUsageStats(BaseModel):
    total_queries: int
    kb_hits: int
    kb_misses: int
    expected_path_hits: int
    hit_rate: float


class KBImportManifestOut(BaseModel):
    finished_at: str
    source: str
    dry_run: bool
    source_records: int
    accepted_records: int
    rejected_records: int
    merged_records: int
    inserted: int
    updated: int
    batches_committed: int


class KBStatsOut(BaseModel):
    entry_count: int
    path_usage: PathKBUsageStats
    last_import: KBImportManifestOut | None = None


PathOS = Literal["windows", "linux", "macos"]


class PathEncyclopediaRequest(BaseModel):
    path: str = Field(min_length=1, max_length=4096)
    os: PathOS | None = None
    filename: str | None = Field(default=None, min_length=1, max_length=255)
    file_hash: str | None = Field(default=None, min_length=40, max_length=64)
    # Optional workspace context. Cloud quotas / plans are per user.
    organization_id: int | None = None

    @field_validator("path")
    @classmethod
    def _clean_path(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("path must not be blank")
        return value

    @field_validator("file_hash")
    @classmethod
    def _validate_file_hash(cls, value: str | None) -> str | None:
        if value is not None and not re.fullmatch(r"[a-fA-F0-9]{40}|[a-fA-F0-9]{64}", value.strip()):
            raise ValueError("file_hash must be a SHA-1 or SHA-256 hexadecimal digest")
        return value.strip().lower() if value is not None else None


class PathSummary(BaseModel):
    score: int
    verdict: str
    explanation: str
    category: str


class ExecutableMetadata(BaseModel):
    filename: str
    product: str | None
    vendor: str | None
    description: str | None
    canonical_paths: list[str]
    known_misuse_notes: str | None


class ParsedPathDetails(BaseModel):
    normalized_path: str
    drive_or_root: str | None
    directories: list[str]
    basename: str


class PathSignals(BaseModel):
    kb_match: bool
    expected_path_match: bool
    high_risk_location: bool


class FileReputationOut(BaseModel):
    detection_count: int
    total_engines: int
    tags: list[str]
    categories: list[str]
    verdict: Literal["clean", "suspicious", "malicious", "unknown"]
    error: str | None = None


class PathEncyclopediaResponse(BaseModel):
    summary: PathSummary
    executable_metadata: ExecutableMetadata | None
    path_details: ParsedPathDetails
    signals: PathSignals
    reputation: FileReputationOut


CaseStatus = Literal["open", "closed"]


def _clean_tags(tags: list[str]) -> list[str]:
    cleaned: list[str] = []
    for tag in tags:
        tag = tag.strip()
        if tag and tag not in cleaned:
            cleaned.append(tag)
    return cleaned


class CaseCreate(BaseModel):
    title: str = Field(min_length=1, max_length=255)
    description: str | None = None
    status: CaseStatus = "open"
    tags: list[str] = Field(default_factory=list)

    @field_validator("tags")
    @classmethod
    def _normalize_tags(cls, value: list[str]) -> list[str]:
        return _clean_tags(value)


class CaseUpdate(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=255)
    description: str | None = None
    status: CaseStatus | None = None
    tags: list[str] | None = None

    @field_validator("tags")
    @classmethod
    def _normalize_tags(cls, value: list[str] | None) -> list[str] | None:
        return None if value is None else _clean_tags(value)


class CaseOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    organization_id: int
    created_by: int | None
    title: str
    description: str | None
    status: str
    tags: list[str]
    created_at: datetime
    updated_at: datetime


VerdictLabel = Literal["clean", "suspicious", "malicious"]
CaseIOCSkipReason = Literal["already_linked", "not_found", "wrong_organization"]


class CaseIOCAddItem(BaseModel):
    ioc_id: int
    snapshot_score: int | None = Field(default=None, ge=0, le=100)
    snapshot_verdict: VerdictLabel | None = None
    snapshot_explanation: str | None = Field(default=None, max_length=2000)


class CaseIOCAddRequest(BaseModel):
    iocs: list[CaseIOCAddItem] = Field(min_length=1, max_length=100)


class CaseIOCOut(BaseModel):
    id: int
    case_id: int
    ioc_id: int
    ioc_type: str
    ioc_value: str
    snapshot_score: int | None
    snapshot_verdict: VerdictLabel | None
    snapshot_explanation: str | None
    added_by: int | None
    added_at: datetime


class CaseIOCSkipped(BaseModel):
    ioc_id: int
    reason: CaseIOCSkipReason


class CaseIOCAddResponse(BaseModel):
    added: list[CaseIOCOut]
    skipped: list[CaseIOCSkipped]


class CaseNoteCreate(BaseModel):
    content: str = Field(min_length=1, max_length=10000)
    case_ioc_id: int | None = None

    @field_validator("content")
    @classmethod
    def _normalize_content(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Note content must not be blank")
        return value


class CaseNoteOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    case_id: int
    content: str
    author_id: int | None
    created_at: datetime
    case_ioc_id: int | None


class DashboardCountByLabel(BaseModel):
    label: str
    count: int


class DashboardRecentCase(BaseModel):
    id: int
    title: str
    status: str
    tags: list[str]
    ioc_count: int
    updated_at: datetime


class DashboardRecentCaseIOC(BaseModel):
    case_id: int
    case_title: str
    ioc_type: str
    ioc_value: str
    snapshot_score: int | None
    snapshot_verdict: str | None
    added_at: datetime


class DashboardRecentNote(BaseModel):
    id: int
    case_id: int
    case_title: str
    content_preview: str
    created_at: datetime


class DashboardCaseStats(BaseModel):
    total: int
    open: int
    closed: int
    recent: list[DashboardRecentCase]


class DashboardIOCStats(BaseModel):
    total: int
    linked_to_cases: int
    by_type: list[DashboardCountByLabel]


class DashboardVerdictStats(BaseModel):
    clean: int
    suspicious: int
    malicious: int
    unknown: int


class DashboardKnowledgeStats(BaseModel):
    entry_count: int
    path_queries: int
    hit_rate: float


class DashboardOut(BaseModel):
    organization_id: int
    organization_name: str
    member_count: int
    cases: DashboardCaseStats
    iocs: DashboardIOCStats
    verdicts: DashboardVerdictStats
    knowledge_base: DashboardKnowledgeStats
    recent_case_iocs: list[DashboardRecentCaseIOC]
    recent_notes: list[DashboardRecentNote]
    notes_count: int


class CommunityIOCPublish(BaseModel):
    organization_id: int
    type: str | None = Field(default=None, max_length=32)
    value: str = Field(min_length=1, max_length=2048)
    description: str | None = Field(default=None, max_length=4000)
    tags: list[str] = Field(default_factory=list)
    snapshot_score: int | None = Field(default=None, ge=0, le=100)
    snapshot_verdict: Literal['clean', 'suspicious', 'malicious'] | None = None
    source: str | None = Field(default='nornops', max_length=128)

    @field_validator('tags', mode='before')
    @classmethod
    def _normalize_community_tags(cls, value: list[str] | None) -> list[str]:
        if not value:
            return []
        cleaned: list[str] = []
        seen: set[str] = set()
        for item in value:
            text = str(item).strip().lower()
            if not text or text in seen:
                continue
            seen.add(text)
            cleaned.append(text[:64])
            if len(cleaned) >= 12:
                break
        return cleaned

    @field_validator('description', mode='before')
    @classmethod
    def _strip_description(cls, value: str | None) -> str | None:
        if value is None:
            return None
        text = str(value).strip()
        return text or None


class CommunityIOCOut(BaseModel):
    id: int
    type: str
    value: str
    source: str | None
    description: str | None
    tags: list[str]
    snapshot_score: int | None
    snapshot_verdict: str | None
    published_by_user_id: int | None
    published_by_org_id: int | None
    publisher_email: str | None = None
    publisher_org_name: str | None = None
    created_at: datetime
    updated_at: datetime
    can_unpublish: bool = False


class CommunityIOCListOut(BaseModel):
    items: list[CommunityIOCOut]
    total: int
    limit: int
    offset: int


class CommunityIOCImportRequest(BaseModel):
    organization_id: int


class CommunityIOCImportOut(BaseModel):
    ioc_id: int
    organization_id: int
    type: str
    value: str
    created: bool


class BillingMeterOut(BaseModel):
    id: str
    label: str
    daily_limit: int | None = None


class BillingPlanOut(BaseModel):
    id: str
    name: str
    price_label: str
    blurb: str
    highlighted: bool = False
    features: list[str]
    meters: list[BillingMeterOut]
    feature_flags: dict[str, bool]


class BillingPlansOut(BaseModel):
    edition: str
    checkout_enabled: bool
    current_plan: str | None = None
    plans: list[BillingPlanOut]


class BillingCheckoutRequest(BaseModel):
    plan: Literal["starter", "pro"]
    success_url: str = Field(min_length=1, max_length=2048)
    cancel_url: str = Field(min_length=1, max_length=2048)
    # Kept optional for older clients; plans are per user and this is ignored.
    organization_id: int | None = None


class BillingCheckoutOut(BaseModel):
    url: str


class BillingPortalRequest(BaseModel):
    return_url: str = Field(min_length=1, max_length=2048)
    # Kept optional for older clients; billing is per user and this is ignored.
    organization_id: int | None = None


class BillingPortalOut(BaseModel):
    url: str
