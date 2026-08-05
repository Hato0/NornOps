const API_URL = (process.env.NEXT_PUBLIC_API_URL ?? "").replace(/\/$/, "");

export type Membership = { organization_id: number; role: string };
export type User = { id: number; email: string; created_at: string; memberships: Membership[] };
export type TokenResponse = { access_token: string; token_type: string };

async function apiFetch<T>(
  path: string,
  options: RequestInit = {},
  token?: string | null,
): Promise<T> {
  const headers = new Headers(options.headers);
  if (token) headers.set("Authorization", `Bearer ${token}`);
  if (options.body && !(options.body instanceof URLSearchParams)) {
    headers.set("Content-Type", "application/json");
  }

  const res = await fetch(`${API_URL}${path}`, { ...options, headers });
  if (!res.ok) {
    const detail = await res.json().catch(() => null);
    const raw = detail?.detail;
    let message: string;
    if (typeof raw === "string") {
      message = raw;
    } else if (raw && typeof raw === "object" && typeof raw.message === "string") {
      message = raw.message;
    } else {
      message = `Request failed (${res.status})`;
    }
    throw new Error(message);
  }
  return (res.status === 204 ? undefined : await res.json()) as T;
}

export function login(email: string, password: string) {
  const body = new URLSearchParams({ username: email, password });
  return apiFetch<TokenResponse>("/auth/login", { method: "POST", body });
}

export function register(email: string, password: string, organizationName: string) {
  return apiFetch<User>("/auth/register", {
    method: "POST",
    body: JSON.stringify({ email, password, organization_name: organizationName }),
  });
}

export function getMe(token: string) {
  return apiFetch<User>("/auth/me", {}, token);
}

export type MeterUsage = { used: number; limit: number | null };

export type Entitlements = {
  edition: string;
  plan: string;
  features: Record<string, boolean>;
  meters: Record<string, MeterUsage>;
  upgrade_available: boolean;
};

export function getOrgEntitlements(organizationId: number, token: string) {
  return apiFetch<Entitlements>(`/orgs/${organizationId}/entitlements`, {}, token);
}

export type BillingMeter = {
  id: string;
  label: string;
  daily_limit: number | null;
};

export type BillingPlan = {
  id: string;
  name: string;
  price_label: string;
  blurb: string;
  highlighted: boolean;
  features: string[];
  meters: BillingMeter[];
  feature_flags: Record<string, boolean>;
};

export type BillingPlans = {
  edition: string;
  checkout_enabled: boolean;
  current_plan: string | null;
  plans: BillingPlan[];
};

export function listBillingPlans(token: string) {
  return apiFetch<BillingPlans>("/v1/billing/plans", {}, token);
}

export function createBillingCheckout(
  payload: {
    plan: "starter" | "pro";
    success_url: string;
    cancel_url: string;
  },
  token: string,
) {
  return apiFetch<{ url: string }>(
    "/v1/billing/checkout",
    { method: "POST", body: JSON.stringify(payload) },
    token,
  );
}

export function createBillingPortal(
  payload: { return_url: string },
  token: string,
) {
  return apiFetch<{ url: string }>(
    "/v1/billing/portal",
    { method: "POST", body: JSON.stringify(payload) },
    token,
  );
}

export type SourceVerdict = {
  source: string;
  status: string;
  found: boolean;
  verdict: string | null;
  stats: Record<string, number>;
  tags: string[];
  details: Record<string, unknown>;
  permalink: string | null;
  error: string | null;
};

export type Verdict = {
  type: string;
  value: string;
  score: number;
  label: string;
  explanation: string;
  score_reasons?: string[];
  confidence: number | null;
  confidence_label: string | null;
  sources: SourceVerdict[];
  ai_context: {
    summary: string;
    key_points: string[];
    risk_adjustment: number;
    suggested_label: string | null;
    confidence: number;
    model: string | null;
    error: string | null;
    site_category?: string | null;
    site_summary?: string | null;
  } | null;
  site_meta?: {
    title: string | null;
    description: string | null;
    final_url: string | null;
    identity_name?: string | null;
    identity_summary?: string | null;
    identity_url?: string | null;
    identity_source?: string | null;
    identity_entity?: string | null;
    categories?: string[];
    site_category?: string | null;
  } | null;
  timestamp: string;
};

export type IocEnrichItem = {
  type: string;
  value: string;
  valid: boolean;
  verdict: Verdict | null;
  cached?: boolean;
  cached_at?: string | null;
};

export type IocEnrichResponse = { results: IocEnrichItem[] };

export type PathOS = "windows" | "linux" | "macos";

export type FileReputation = {
  detection_count: number;
  total_engines: number;
  tags: string[];
  categories: string[];
  verdict: "clean" | "suspicious" | "malicious" | "unknown";
  error: string | null;
};

export type PathEncyclopediaResponse = {
  summary: {
    score: number;
    verdict: string;
    explanation: string;
    category: string;
  };
  executable_metadata: {
    filename: string;
    product: string | null;
    vendor: string | null;
    description: string | null;
    canonical_paths: string[];
    known_misuse_notes: string | null;
  } | null;
  path_details: {
    normalized_path: string;
    drive_or_root: string | null;
    directories: string[];
    basename: string;
  };
  signals: {
    kb_match: boolean;
    expected_path_match: boolean;
    high_risk_location: boolean;
  };
  reputation: FileReputation;
};

export type ExecutableKBSearchResult = {
  filename: string;
  os: string;
  canonical_paths: string[];
  product: string | null;
  vendor: string | null;
  description: string | null;
  tags: string[];
};

export function isFilePathIOC(type: string, value: string): boolean {
  const normalizedType = type.toLowerCase().replace(/[-\s]/g, "_");
  return (
    ["file_path", "filepath", "path", "executable_path"].includes(normalizedType) ||
    /^[a-zA-Z]:[\\/]/.test(value) ||
    value.startsWith("\\\\") ||
    value.startsWith("/")
  );
}

export function enrichIocs(
  values: string[],
  token?: string | null,
  options?: { enableAi?: boolean; refresh?: boolean; organizationId?: number | null },
) {
  return apiFetch<IocEnrichResponse>(
    "/v1/ioc/enrich",
    {
      method: "POST",
      body: JSON.stringify({
        values,
        enable_ai: options?.enableAi ?? true,
        refresh: options?.refresh ?? false,
        ...(options?.organizationId != null
          ? { organization_id: options.organizationId }
          : {}),
      }),
    },
    token,
  );
}

export function analyzePathEncyclopedia(
  path: string,
  os?: PathOS,
  token?: string | null,
  fileHash?: string,
  organizationId?: number | null,
) {
  const hash = fileHash?.trim();
  return apiFetch<PathEncyclopediaResponse>(
    "/v1/path/encyclopedia",
    {
      method: "POST",
      body: JSON.stringify({
        path,
        ...(os ? { os } : {}),
        ...(hash ? { file_hash: hash } : {}),
        ...(organizationId != null ? { organization_id: organizationId } : {}),
      }),
    },
    token,
  );
}

export function searchExecutableKB(query: string, token?: string | null) {
  return apiFetch<ExecutableKBSearchResult[]>(
    `/v1/kb/executables/search?q=${encodeURIComponent(query)}`,
    {},
    token,
  );
}

export type KBStats = {
  entry_count: number;
  path_usage: {
    total_queries: number;
    kb_hits: number;
    kb_misses: number;
    expected_path_hits: number;
    hit_rate: number;
  };
  last_import: {
    finished_at: string;
    source: string;
    dry_run: boolean;
    source_records: number;
    accepted_records: number;
    rejected_records: number;
    merged_records: number;
    inserted: number;
    updated: number;
    batches_committed: number;
  } | null;
};

export function fetchKBStats(token?: string | null) {
  return apiFetch<KBStats>("/v1/kb/stats", {}, token);
}

export type CaseStatus = "open" | "closed";

export type Case = {
  id: number;
  organization_id: number;
  created_by: number | null;
  title: string;
  description: string | null;
  status: CaseStatus;
  tags: string[];
  created_at: string;
  updated_at: string;
};

export type CaseCreate = {
  title: string;
  description?: string | null;
  status?: CaseStatus;
  tags?: string[];
};

export type CaseUpdate = {
  title?: string;
  description?: string | null;
  status?: CaseStatus;
  tags?: string[];
};

export type CaseIOC = {
  id: number;
  case_id: number;
  ioc_id: number;
  ioc_type: string;
  ioc_value: string;
  snapshot_score: number | null;
  snapshot_verdict: "clean" | "suspicious" | "malicious" | null;
  snapshot_explanation: string | null;
  added_by: number | null;
  added_at: string;
};

export type CaseNote = {
  id: number;
  case_id: number;
  content: string;
  author_id: number | null;
  created_at: string;
  case_ioc_id: number | null;
};

export type CaseExportFormat = "json" | "csv" | "html";

export type DashboardCountByLabel = { label: string; count: number };

export type DashboardRecentCase = {
  id: number;
  title: string;
  status: string;
  tags: string[];
  ioc_count: number;
  updated_at: string;
};

export type DashboardRecentCaseIOC = {
  case_id: number;
  case_title: string;
  ioc_type: string;
  ioc_value: string;
  snapshot_score: number | null;
  snapshot_verdict: string | null;
  added_at: string;
};

export type DashboardRecentNote = {
  id: number;
  case_id: number;
  case_title: string;
  content_preview: string;
  created_at: string;
};

export type Dashboard = {
  organization_id: number;
  organization_name: string;
  member_count: number;
  cases: {
    total: number;
    open: number;
    closed: number;
    recent: DashboardRecentCase[];
  };
  iocs: {
    total: number;
    linked_to_cases: number;
    by_type: DashboardCountByLabel[];
  };
  verdicts: {
    clean: number;
    suspicious: number;
    malicious: number;
    unknown: number;
  };
  knowledge_base: {
    entry_count: number;
    path_queries: number;
    hit_rate: number;
  };
  recent_case_iocs: DashboardRecentCaseIOC[];
  recent_notes: DashboardRecentNote[];
  notes_count: number;
};

export function fetchDashboard(orgId: number, token?: string | null) {
  return apiFetch<Dashboard>(`/orgs/${orgId}/dashboard`, {}, token);
}

export type CaseIOCAddItem = {
  ioc_id: number;
  snapshot_score?: number | null;
  snapshot_verdict?: "clean" | "suspicious" | "malicious" | null;
  snapshot_explanation?: string | null;
};

export type CaseIOCAddResponse = {
  added: CaseIOC[];
  skipped: { ioc_id: number; reason: string }[];
};

export function getCase(orgId: number, caseId: number, token?: string | null) {
  return apiFetch<Case>(`/orgs/${orgId}/cases/${caseId}`, {}, token);
}

export function createCase(orgId: number, payload: CaseCreate, token?: string | null) {
  return apiFetch<Case>(
    `/orgs/${orgId}/cases`,
    { method: "POST", body: JSON.stringify(payload) },
    token,
  );
}

export function listCases(orgId: number, token?: string | null) {
  return apiFetch<Case[]>(`/orgs/${orgId}/cases`, {}, token);
}

export function createIOC(
  orgId: number,
  payload: { type: string; value: string },
  token?: string | null,
) {
  return apiFetch<{ id: number; type: string; value: string }>(
    `/orgs/${orgId}/iocs`,
    { method: "POST", body: JSON.stringify(payload) },
    token,
  );
}

export function addCaseIOCs(
  orgId: number,
  caseId: number,
  iocs: CaseIOCAddItem[],
  token?: string | null,
) {
  return apiFetch<CaseIOCAddResponse>(
    `/orgs/${orgId}/cases/${caseId}/iocs`,
    { method: "POST", body: JSON.stringify({ iocs }) },
    token,
  );
}

export function updateCase(
  orgId: number,
  caseId: number,
  payload: CaseUpdate,
  token?: string | null,
) {
  return apiFetch<Case>(
    `/orgs/${orgId}/cases/${caseId}`,
    { method: "PATCH", body: JSON.stringify(payload) },
    token,
  );
}

export function deleteCase(orgId: number, caseId: number, token?: string | null) {
  return apiFetch<void>(`/orgs/${orgId}/cases/${caseId}`, { method: "DELETE" }, token);
}

export function listCaseIOCs(orgId: number, caseId: number, token?: string | null) {
  return apiFetch<CaseIOC[]>(`/orgs/${orgId}/cases/${caseId}/iocs`, {}, token);
}

export function removeCaseIOC(
  orgId: number,
  caseId: number,
  iocId: number,
  token?: string | null,
) {
  return apiFetch<void>(
    `/orgs/${orgId}/cases/${caseId}/iocs/${iocId}`,
    { method: "DELETE" },
    token,
  );
}

export function listCaseNotes(orgId: number, caseId: number, token?: string | null) {
  return apiFetch<CaseNote[]>(`/orgs/${orgId}/cases/${caseId}/notes`, {}, token);
}

export function createCaseNote(
  orgId: number,
  caseId: number,
  payload: { content: string; case_ioc_id?: number | null },
  token?: string | null,
) {
  return apiFetch<CaseNote>(
    `/orgs/${orgId}/cases/${caseId}/notes`,
    { method: "POST", body: JSON.stringify(payload) },
    token,
  );
}

export function deleteCaseNote(
  orgId: number,
  caseId: number,
  noteId: number,
  token?: string | null,
) {
  return apiFetch<void>(
    `/orgs/${orgId}/cases/${caseId}/notes/${noteId}`,
    { method: "DELETE" },
    token,
  );
}

export async function exportCaseFile(
  orgId: number,
  caseId: number,
  format: CaseExportFormat,
  token?: string | null,
) {
  const headers = new Headers();
  if (token) headers.set("Authorization", `Bearer ${token}`);

  const response = await fetch(
    `${API_URL}/orgs/${orgId}/cases/${caseId}/export?format=${format}`,
    { headers },
  );
  if (!response.ok) {
    const detail = await response.json().catch(() => null);
    const message = typeof detail?.detail === "string" ? detail.detail : `Export failed (${response.status})`;
    throw new Error(message);
  }
  return response.blob();
}

export type CommunityIOC = {
  id: number;
  type: string;
  value: string;
  source: string | null;
  description: string | null;
  tags: string[];
  snapshot_score: number | null;
  snapshot_verdict: string | null;
  published_by_user_id: number | null;
  published_by_org_id: number | null;
  publisher_email: string | null;
  publisher_org_name: string | null;
  created_at: string;
  updated_at: string;
  can_unpublish: boolean;
};

export type CommunityIOCList = {
  items: CommunityIOC[];
  total: number;
  limit: number;
  offset: number;
};

export type CommunityIOCPublish = {
  organization_id: number;
  type?: string | null;
  value: string;
  description?: string | null;
  tags?: string[];
  snapshot_score?: number | null;
  snapshot_verdict?: "clean" | "suspicious" | "malicious" | null;
  source?: string | null;
};

export type CommunityIOCImport = {
  ioc_id: number;
  organization_id: number;
  type: string;
  value: string;
  created: boolean;
};

export function listCommunityIOCs(
  params: { q?: string; type?: string; limit?: number; offset?: number } = {},
  token?: string | null,
) {
  const search = new URLSearchParams();
  if (params.q) search.set("q", params.q);
  if (params.type) search.set("type", params.type);
  if (params.limit != null) search.set("limit", String(params.limit));
  if (params.offset != null) search.set("offset", String(params.offset));
  const qs = search.toString();
  return apiFetch<CommunityIOCList>(`/v1/community/iocs${qs ? `?${qs}` : ""}`, {}, token);
}

export function publishCommunityIOC(payload: CommunityIOCPublish, token?: string | null) {
  return apiFetch<CommunityIOC>(
    "/v1/community/iocs",
    { method: "POST", body: JSON.stringify(payload) },
    token,
  );
}

export function unpublishCommunityIOC(id: number, token?: string | null) {
  return apiFetch<void>(`/v1/community/iocs/${id}`, { method: "DELETE" }, token);
}

export function importCommunityIOC(
  id: number,
  organizationId: number,
  token?: string | null,
) {
  return apiFetch<CommunityIOCImport>(
    `/v1/community/iocs/${id}/import`,
    { method: "POST", body: JSON.stringify({ organization_id: organizationId }) },
    token,
  );
}
