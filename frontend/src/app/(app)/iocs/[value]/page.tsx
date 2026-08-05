"use client";

import { useEffect, useMemo, useState, type ReactNode } from "react";
import Link from "next/link";
import { useParams, useSearchParams } from "next/navigation";

import { Button } from "@/components/Button";
import { PageContainer } from "@/components/PageContainer";
import { CaseForm } from "@/components/CaseForm";
import { LoadingPanel } from "@/components/LoadingPanel";
import { Modal } from "@/components/Modal";
import { VerdictBadge } from "@/components/VerdictBadge";
import { useAuth } from "@/lib/auth";
import { useEntitlements } from "@/lib/entitlements";
import { findCachedIoc, useIocSearchState } from "@/lib/ioc-search-state";
import {
  addCaseIOCs,
  createCase,
  createIOC,
  enrichIocs,
  listCases,
  isFilePathIOC,
  publishCommunityIOC,
  type Case,
  type IocEnrichItem,
  type SourceVerdict,
} from "@/lib/api";

function toStringList(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.map((entry) => String(entry)).filter(Boolean);
}

function asString(value: unknown): string | null {
  if (value === null || value === undefined || value === "") return null;
  return String(value);
}

function attackTechniques(source: SourceVerdict): string[] {
  const d = source.details;
  return [
    ...toStringList(d["attack_techniques"]),
    ...toStringList(d["mitre_attack"]),
    ...toStringList(d["attack"]),
  ];
}

function formatCategoryLabel(value: string): string {
  return value
    .split(/[_-]+/)
    .filter(Boolean)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(" ");
}

function formatCachedAge(cachedAt: string | null | undefined): string | null {
  if (!cachedAt) return null;
  const then = new Date(cachedAt).getTime();
  if (Number.isNaN(then)) return null;
  const seconds = Math.max(0, Math.round((Date.now() - then) / 1000));
  if (seconds < 60) return "just now";
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  return `${Math.floor(seconds / 86400)}d ago`;
}

function StatRow({ label, value }: { label: string; value: string | number }) {
  return (
    <div className="flex items-baseline justify-between gap-4 py-1">
      <span className="text-xs uppercase tracking-wide text-faint">{label}</span>
      <span className="break-all text-right text-sm text-fg">{value}</span>
    </div>
  );
}

function Chips({ items, tone = "slate" }: { items: string[]; tone?: "slate" | "indigo" | "amber" }) {
  const style =
    tone === "indigo"
      ? "bg-accent/15 text-accent ring-accent/30"
      : tone === "amber"
        ? "bg-amber-500/15 text-amber-200 ring-amber-500/30"
        : "bg-elevated text-fg-secondary ring-edge";
  return (
    <div className="flex flex-wrap gap-1.5">
      {items.map((item) => (
        <span
          key={item}
          className={`inline-flex items-center rounded-md px-2 py-0.5 text-xs ring-1 ring-inset ${style}`}
        >
          {item}
        </span>
      ))}
    </div>
  );
}

type VtComment = {
  text: string;
  date?: string;
  votes_positive?: number;
  votes_negative?: number;
};

function collectComments(sources: SourceVerdict[]): VtComment[] {
  const comments: VtComment[] = [];
  for (const source of sources) {
    const raw = source.details["comments"];
    if (!Array.isArray(raw)) continue;
    for (const entry of raw) {
      if (typeof entry === "string" && entry.trim()) {
        comments.push({ text: entry.trim() });
      } else if (entry && typeof entry === "object") {
        const obj = entry as Record<string, unknown>;
        const text = String(obj.text ?? "").trim();
        if (!text) continue;
        comments.push({
          text,
          date: asString(obj.date) ?? undefined,
          votes_positive: Number(obj.votes_positive ?? 0) || 0,
          votes_negative: Number(obj.votes_negative ?? 0) || 0,
        });
      }
    }
  }
  return comments.sort((a, b) => (b.votes_positive ?? 0) - (a.votes_positive ?? 0));
}

function SourceCard({ source }: { source: SourceVerdict }) {
  const stats = Object.entries(source.stats);
  const families = toStringList(source.details["malware_families"]);
  const threatLevel = source.details["threat_level"];

  return (
    <li className="rounded-lg border border-edge bg-panel p-4">
      <div className="flex items-center justify-between gap-3">
        <span className="text-sm font-semibold capitalize text-fg">{source.source}</span>
        <div className="flex items-center gap-2">
          {source.verdict && <VerdictBadge label={source.verdict} />}
          <span
            className={`text-xs ${source.status === "ok" ? "text-faint" : "text-amber-400"}`}
          >
            {source.status}
          </span>
        </div>
      </div>

      {source.error && <p className="mt-2 text-xs text-rose-400">{source.error}</p>}

      {source.status === "ok" && !source.found && (
        <p className="mt-2 text-xs text-faint">No records for this indicator.</p>
      )}

      {stats.length > 0 && (
        <div className="mt-3 divide-y divide-edge">
          {stats.map(([key, value]) => (
            <StatRow key={key} label={key.replace(/_/g, " ")} value={value} />
          ))}
        </div>
      )}

      {threatLevel !== undefined && threatLevel !== null && (
        <div className="mt-3">
          <StatRow label="threat level" value={String(threatLevel)} />
        </div>
      )}

      {families.length > 0 && (
        <div className="mt-3 space-y-1.5">
          <p className="text-xs uppercase tracking-wide text-faint">Malware families</p>
          <Chips items={families} tone="indigo" />
        </div>
      )}

      {source.tags.length > 0 && (
        <div className="mt-3 space-y-1.5">
          <p className="text-xs uppercase tracking-wide text-faint">Tags</p>
          <Chips items={source.tags} />
        </div>
      )}

      {source.permalink && (
        <a
          href={source.permalink}
          target="_blank"
          rel="noreferrer"
          className="mt-3 inline-block text-xs text-accent hover:text-accent"
        >
          View report ↗
        </a>
      )}
    </li>
  );
}

function Section({
  title,
  children,
}: {
  title: string;
  children: ReactNode;
}) {
  return (
    <section className="rounded-xl border border-edge bg-panel p-5">
      <h2 className="text-xs font-semibold uppercase tracking-wide text-faint">{title}</h2>
      <div className="mt-3">{children}</div>
    </section>
  );
}

export default function IocDetailPage() {
  const params = useParams<{ value: string }>();
  const searchParams = useSearchParams();
  const value = decodeURIComponent(params.value);
  const typeHint = searchParams.get("type");
  const { token, user } = useAuth();
  const { hasFeature } = useEntitlements();
  const { items, enableAi: enableAiFromSearch, upsertItem } = useIocSearchState();
  const orgId = user?.memberships[0]?.organization_id ?? null;
  const aiAllowed = hasFeature("ai");
  const canPublish = hasFeature("community_publish");
  const pathAllowed = hasFeature("path_encyclopedia");
  const aiParam = searchParams.get("ai");
  const enableAi =
    !aiAllowed
      ? false
      : aiParam === "0" || aiParam === "false"
        ? false
        : aiParam === "1" || aiParam === "true"
          ? true
          : enableAiFromSearch;

  const [item, setItem] = useState<IocEnrichItem | null>(null);
  const [fromSearchCache, setFromSearchCache] = useState(false);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [cases, setCases] = useState<Case[] | null>(null);
  const [caseDialogOpen, setCaseDialogOpen] = useState(false);
  const [selectedCaseId, setSelectedCaseId] = useState("");
  const [caseLoading, setCaseLoading] = useState(false);
  const [caseError, setCaseError] = useState<string | null>(null);
  const [caseNotice, setCaseNotice] = useState<string | null>(null);
  const [showAllComments, setShowAllComments] = useState(false);
  const [sharing, setSharing] = useState(false);

  useEffect(() => {
    let active = true;
    const cached = findCachedIoc(items, value, typeHint);
    if (cached) {
      setItem(cached);
      setFromSearchCache(true);
      setLoading(false);
      setError(null);
      return () => {
        active = false;
      };
    }

    setFromSearchCache(false);
    setLoading(true);
    setError(null);
    enrichIocs([value], token, { enableAi, organizationId: orgId })
      .then((res) => {
        if (!active) return;
        const next = res.results[0] ?? null;
        setItem(next);
        if (next) upsertItem(next);
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : "Failed to load indicator.");
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
    // Intentionally omit `items`/`upsertItem` to avoid re-fetch loops when upserting.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [value, token, enableAi, typeHint]);

  async function refreshEnrichment() {
    setRefreshing(true);
    setError(null);
    try {
      const res = await enrichIocs([value], token, {
        enableAi,
        refresh: true,
        organizationId: orgId,
      });
      const next = res.results[0] ?? null;
      setItem(next);
      setFromSearchCache(false);
      if (next) upsertItem(next);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Refresh failed.");
    } finally {
      setRefreshing(false);
    }
  }

  const verdict = item?.verdict ?? null;
  const type = item?.type ?? typeHint ?? "unknown";
  const pathValue = item && isFilePathIOC(type, item.value) ? item.value : null;
  const isWebsite = type === "domain" || type === "url";
  const cachedAge = formatCachedAge(item?.cached_at ?? verdict?.timestamp ?? null);

  const comments = useMemo(
    () => (verdict ? collectComments(verdict.sources) : []),
    [verdict],
  );
  const visibleComments = showAllComments ? comments : comments.slice(0, 5);

  const hostingRows = useMemo(() => {
    if (!verdict) return [];
    const rows: { label: string; value: string }[] = [];
    for (const source of verdict.sources) {
      const d = source.details;
      const pairs: [string, unknown][] = [
        ["ISP", d["isp"]],
        ["Usage", d["usage_type"]],
        ["Country", d["country_code"]],
        ["Domain", d["domain"]],
        ["Hostnames", Array.isArray(d["hostnames"]) ? (d["hostnames"] as string[]).join(", ") : null],
        ["GreyNoise", d["name"]],
        ["Classification", d["classification"]],
        ["Last seen", d["last_seen"]],
      ];
      for (const [label, value] of pairs) {
        const text = asString(value);
        if (text) rows.push({ label: `${source.source} · ${label}`, value: text });
      }
    }
    return rows;
  }, [verdict]);

  const threatRows = useMemo(() => {
    if (!verdict) return { families: [] as string[], types: [] as string[], pulses: [] as string[], engines: [] as string[], extra: [] as string[] };
    const families = Array.from(
      new Set(verdict.sources.flatMap((s) => toStringList(s.details["malware_families"]))),
    );
    const types = Array.from(
      new Set(verdict.sources.flatMap((s) => toStringList(s.details["threat_types"]))),
    );
    const pulses = Array.from(
      new Set(verdict.sources.flatMap((s) => toStringList(s.details["pulse_names"]))),
    );
    const engines = Array.from(
      new Set(verdict.sources.flatMap((s) => toStringList(s.details["flagged_engines"]))),
    );
    const extra: string[] = [];
    for (const source of verdict.sources) {
      const threat = asString(source.details["threat"]);
      const status = asString(source.details["url_status"]);
      if (threat) extra.push(`${source.source}: ${threat}`);
      if (status) extra.push(`${source.source} status: ${status}`);
      const classification = source.details["popular_threat_classification"];
      if (classification && typeof classification === "object") {
        const label = asString((classification as Record<string, unknown>).suggested_threat_label);
        if (label) extra.push(`VT class: ${label}`);
      }
    }
    return { families, types, pulses, engines, extra };
  }, [verdict]);

  async function shareToCommunity() {
    if (orgId == null || !item?.valid) return;
    setSharing(true);
    setCaseError(null);
    setCaseNotice(null);
    try {
      const verdictLabel = item.verdict?.label;
      await publishCommunityIOC(
        {
          organization_id: orgId,
          type: item.type,
          value: item.value,
          description: item.verdict?.explanation?.slice(0, 500) || null,
          snapshot_score: item.verdict?.score ?? null,
          snapshot_verdict:
            verdictLabel === "clean" ||
            verdictLabel === "suspicious" ||
            verdictLabel === "malicious"
              ? verdictLabel
              : null,
        },
        token,
      );
      setCaseNotice(`Shared ${item.value} to Community.`);
    } catch (err) {
      setCaseError(err instanceof Error ? err.message : "Failed to share to Community.");
    } finally {
      setSharing(false);
    }
  }

  async function openCaseDialog() {
    if (orgId == null || !item) return;
    setCaseError(null);
    setCaseNotice(null);
    setCaseDialogOpen(true);
    if (cases !== null) return;
    setCaseLoading(true);
    try {
      const available = await listCases(orgId, token);
      setCases(available.filter((caseItem) => caseItem.status === "open"));
    } catch (err) {
      setCaseError(err instanceof Error ? err.message : "Failed to load open cases.");
    } finally {
      setCaseLoading(false);
    }
  }

  async function addCurrentIOCToCase(caseId: number, caseTitle?: string) {
    if (orgId == null || !item) return;
    setCaseLoading(true);
    setCaseError(null);
    try {
      const persisted = await createIOC(orgId, { type: item.type, value: item.value }, token);
      const verdictLabel = item.verdict?.label;
      const response = await addCaseIOCs(
        orgId,
        caseId,
        [
          {
            ioc_id: persisted.id,
            snapshot_score: item.verdict?.score ?? null,
            snapshot_verdict:
              verdictLabel === "clean" ||
              verdictLabel === "suspicious" ||
              verdictLabel === "malicious"
                ? verdictLabel
                : null,
            snapshot_explanation: item.verdict?.explanation ?? null,
          },
        ],
        token,
      );
      if (response.added.length > 0) {
        setCaseNotice(`Added ${item.value} to ${caseTitle ?? "the case"}.`);
        setCaseDialogOpen(false);
      } else {
        setCaseError("This IOC was already linked to the case.");
      }
    } catch (err) {
      setCaseError(err instanceof Error ? err.message : "Failed to add IOC to the case.");
    } finally {
      setCaseLoading(false);
    }
  }

  const aggregatedAttack = verdict
    ? Array.from(new Set(verdict.sources.flatMap((s) => attackTechniques(s))))
    : [];

  const siteCategory =
    verdict?.ai_context?.site_category ||
    verdict?.site_meta?.site_category ||
    null;
  const siteCategoryLabel = siteCategory ? formatCategoryLabel(siteCategory) : null;
  const siteSummary = verdict?.ai_context?.site_summary ?? null;

  return (
    <PageContainer
      title="Indicator detail"
      description="Score, site context, community signal, and per-source evidence."
    >
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <Link href="/iocs" className="text-sm text-accent transition hover:text-accent">
          ← Back to search
        </Link>
        {!loading && item && (
          <div className="flex items-center gap-3 text-xs text-faint">
            {item.cached && cachedAge && <span>Server cache · {cachedAge}</span>}
            {fromSearchCache && !item.cached && <span>From search results</span>}
            {!item.cached && !fromSearchCache && verdict && (
              <span>Checked {new Date(verdict.timestamp).toLocaleString()}</span>
            )}
            <button
              type="button"
              onClick={refreshEnrichment}
              disabled={refreshing}
              className="rounded-md border border-edge-strong px-3 py-1.5 text-sm text-fg-secondary transition hover:border-edge-strong hover:text-fg disabled:opacity-50"
            >
              {refreshing ? "Refreshing…" : "Refresh"}
            </button>
          </div>
        )}
      </div>

      {loading && (
        <LoadingPanel
          title="Loading indicator"
          messages={
            enableAi
              ? [
                  "Querying threat intel sources…",
                  "Collecting community comments…",
                  "Building NVIDIA AI context summary…",
                  "Almost done — large models can take up to a minute…",
                ]
              : [
                  "Querying threat intel sources…",
                  "Collecting community comments…",
                  "Scoring from engine and sandbox signals…",
                ]
          }
        />
      )}

      {!loading && error && (
        <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-sm text-rose-300">
          {error}
        </div>
      )}

      {!loading && !error && item && (
        <div className="space-y-5">
          <section className="rounded-xl border border-edge bg-panel p-5">
            <div className="flex flex-wrap items-start justify-between gap-4">
              <div className="min-w-0">
                <p className="break-all font-mono text-lg text-fg">{item.value}</p>
                <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-faint">
                  <span className="uppercase tracking-wide">{type}</span>
                  <span aria-hidden>·</span>
                  <span>{item.valid ? "valid indicator" : "invalid indicator"}</span>
                </div>
              </div>
              <div className="flex flex-wrap items-center justify-end gap-3">
                <VerdictBadge label={verdict ? verdict.label : "invalid"} />
                {pathValue && pathAllowed && (
                  <Link
                    href={`/path-encyclopedia?path=${encodeURIComponent(pathValue)}&auto=1`}
                    className="rounded-md border border-edge-strong px-3 py-2 text-sm text-fg-secondary transition hover:border-edge-strong hover:text-fg"
                  >
                    Path Encyclopedia
                  </Link>
                )}
                <button
                  type="button"
                  onClick={() => void shareToCommunity()}
                  disabled={orgId == null || sharing || !item.valid || !canPublish}
                  title={
                    canPublish ? undefined : "Community publish requires the Pro plan"
                  }
                  className="rounded-md border border-edge-strong px-3 py-2 text-sm text-fg-secondary transition hover:border-edge-strong hover:text-fg disabled:cursor-not-allowed disabled:opacity-50"
                >
                  {sharing ? "Sharing…" : "Share to Community"}
                </button>
                <button
                  type="button"
                  onClick={openCaseDialog}
                  disabled={orgId == null || caseLoading}
                  className="rounded-md border border-accent/40 px-3 py-2 text-sm font-medium text-accent transition hover:border-accent hover:text-accent disabled:cursor-not-allowed disabled:opacity-50"
                >
                  {caseLoading ? "Adding…" : "Add to case"}
                </button>
              </div>
            </div>

            {caseError && (
              <p className="mt-4 rounded-md border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-sm text-rose-300">
                {caseError}
              </p>
            )}

            {caseNotice && (
              <p className="mt-4 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-sm text-emerald-300">
                {caseNotice}
              </p>
            )}

            {verdict ? (
              <>
                <div className="mt-5 flex flex-wrap items-end gap-6">
                  <div>
                    <p className="text-xs uppercase tracking-wide text-faint">Unified score</p>
                    <p className="mt-0.5 text-3xl font-semibold text-fg">
                      {verdict.score}
                      <span className="text-base font-normal text-faint">/100</span>
                    </p>
                  </div>
                  {verdict.confidence !== null && (
                    <div>
                      <p className="text-xs uppercase tracking-wide text-faint">Confidence</p>
                      <p className="mt-0.5 text-sm text-fg-secondary">
                        {verdict.confidence}%{" "}
                        {verdict.confidence_label && (
                          <span className="text-faint">({verdict.confidence_label})</span>
                        )}
                      </p>
                    </div>
                  )}
                </div>
                {(verdict.score_reasons?.length ?? 0) > 0 ? (
                  <ul className="mt-4 space-y-1.5 border-t border-edge pt-4">
                    {verdict.score_reasons!.map((reason) => (
                      <li
                        key={reason}
                        className="flex gap-2 text-sm leading-snug text-fg-secondary"
                      >
                        <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-faint" aria-hidden />
                        <span>{reason}</span>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="mt-4 text-sm text-faint">No risk signals found.</p>
                )}
              </>
            ) : (
              <p className="mt-4 text-sm text-muted">
                This value could not be parsed as a valid indicator, so it was not enriched.
              </p>
            )}
          </section>

          {verdict && isWebsite && (
            siteCategory ||
            siteSummary ||
            verdict.site_meta?.identity_summary ||
            verdict.site_meta?.title ||
            (verdict.site_meta?.categories?.length ?? 0) > 0
          ) && (
            <Section title="Site snapshot">
              <div className="flex flex-wrap items-center gap-2">
                {siteCategoryLabel && <Chips items={[siteCategoryLabel]} tone="amber" />}
                {verdict.site_meta?.identity_entity && (
                  <Chips items={[formatCategoryLabel(verdict.site_meta.identity_entity)]} />
                )}
                {(verdict.site_meta?.categories?.length ?? 0) > 0 && (
                  <Chips items={verdict.site_meta!.categories!} tone="indigo" />
                )}
              </div>
              {(verdict.site_meta?.identity_name || siteSummary || verdict.site_meta?.identity_summary) && (
                <div className="mt-3 space-y-2">
                  {verdict.site_meta?.identity_name && (
                    <p className="text-base font-medium text-fg">
                      {verdict.site_meta.identity_name}
                    </p>
                  )}
                  {(verdict.site_meta?.identity_summary || siteSummary) && (
                    <p className="text-sm leading-relaxed text-fg">
                      {verdict.site_meta?.identity_summary || siteSummary}
                    </p>
                  )}
                  {siteSummary &&
                    verdict.site_meta?.identity_summary &&
                    siteSummary !== verdict.site_meta.identity_summary && (
                      <p className="text-sm leading-relaxed text-muted">
                        <span className="text-faint">AI · </span>
                        {siteSummary}
                      </p>
                    )}
                  <p className="text-xs text-faint">
                    {verdict.site_meta?.identity_source
                      ? `Identity via ${verdict.site_meta.identity_source}`
                      : null}
                    {verdict.site_meta?.identity_url && (
                      <>
                        {verdict.site_meta.identity_source ? " · " : ""}
                        <a
                          href={verdict.site_meta.identity_url}
                          target="_blank"
                          rel="noreferrer"
                          className="text-accent hover:text-accent"
                        >
                          Source
                        </a>
                      </>
                    )}
                  </p>
                </div>
              )}
              {(verdict.site_meta?.title ||
                verdict.site_meta?.description ||
                verdict.site_meta?.final_url) && (
                <div className="mt-3 space-y-1 border-t border-edge pt-3 text-sm text-muted">
                  {verdict.site_meta.title && (
                    <p>
                      <span className="text-faint">Page title · </span>
                      {verdict.site_meta.title}
                    </p>
                  )}
                  {verdict.site_meta.description && (
                    <p>
                      <span className="text-faint">Meta · </span>
                      {verdict.site_meta.description}
                    </p>
                  )}
                  {verdict.site_meta.final_url && (
                    <a
                      href={verdict.site_meta.final_url}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-block text-xs text-accent hover:text-accent"
                    >
                      {verdict.site_meta.final_url}
                    </a>
                  )}
                </div>
              )}
            </Section>
          )}

          {verdict?.ai_context?.summary && !verdict.ai_context.error && (
            <Section title="Analyst AI">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <p className="text-xs text-faint">
                  {verdict.ai_context.model ?? "NVIDIA NIM"}
                  {verdict.ai_context.risk_adjustment
                    ? ` · score ${verdict.ai_context.risk_adjustment >= 0 ? "+" : ""}${verdict.ai_context.risk_adjustment}`
                    : ""}
                </p>
              </div>
              <p className="mt-2 text-sm leading-relaxed text-fg">
                {verdict.ai_context.summary}
              </p>
              {verdict.ai_context.key_points.length > 0 && (
                <ul className="mt-3 list-disc space-y-1 pl-5 text-sm text-muted">
                  {verdict.ai_context.key_points.map((point) => (
                    <li key={point}>{point}</li>
                  ))}
                </ul>
              )}
            </Section>
          )}

          {verdict?.ai_context?.error && (
            <p className="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-sm text-amber-200/90">
              AI context unavailable: {verdict.ai_context.error}. Engine/sandbox scoring is still
              shown above.
            </p>
          )}

          {verdict && hostingRows.length > 0 && (
            <Section title="Network / hosting">
              <div className="divide-y divide-edge">
                {hostingRows.map((row) => (
                  <StatRow key={`${row.label}-${row.value}`} label={row.label} value={row.value} />
                ))}
              </div>
            </Section>
          )}

          {verdict &&
            (threatRows.families.length > 0 ||
              threatRows.types.length > 0 ||
              threatRows.pulses.length > 0 ||
              threatRows.engines.length > 0 ||
              threatRows.extra.length > 0 ||
              aggregatedAttack.length > 0) && (
              <Section title="Threat intel">
                <div className="space-y-4">
                  {threatRows.families.length > 0 && (
                    <div className="space-y-1.5">
                      <p className="text-xs text-faint">Malware families</p>
                      <Chips items={threatRows.families} tone="indigo" />
                    </div>
                  )}
                  {threatRows.types.length > 0 && (
                    <div className="space-y-1.5">
                      <p className="text-xs text-faint">Threat types</p>
                      <Chips items={threatRows.types} tone="indigo" />
                    </div>
                  )}
                  {threatRows.pulses.length > 0 && (
                    <div className="space-y-1.5">
                      <p className="text-xs text-faint">OTX pulses</p>
                      <Chips items={threatRows.pulses} />
                    </div>
                  )}
                  {threatRows.engines.length > 0 && (
                    <div className="space-y-1.5">
                      <p className="text-xs text-faint">Flagged engines</p>
                      <Chips items={threatRows.engines} />
                    </div>
                  )}
                  {aggregatedAttack.length > 0 && (
                    <div className="space-y-1.5">
                      <p className="text-xs text-faint">ATT&amp;CK</p>
                      <Chips items={aggregatedAttack} tone="indigo" />
                    </div>
                  )}
                  {threatRows.extra.length > 0 && (
                    <ul className="space-y-1 text-sm text-muted">
                      {threatRows.extra.map((line) => (
                        <li key={line}>{line}</li>
                      ))}
                    </ul>
                  )}
                </div>
              </Section>
            )}

          {verdict && comments.length > 0 && (
            <Section title="Community">
              <ul className="space-y-3">
                {visibleComments.map((comment, index) => (
                  <li
                    key={`${comment.text.slice(0, 40)}-${index}`}
                    className="border-b border-edge pb-3 last:border-0 last:pb-0"
                  >
                    <p className="text-sm leading-relaxed text-fg">{comment.text}</p>
                    <p className="mt-1 text-xs text-faint">
                      {typeof comment.votes_positive === "number" && (
                        <span>+{comment.votes_positive}</span>
                      )}
                      {comment.date && (
                        <span>
                          {typeof comment.votes_positive === "number" ? " · " : ""}
                          {comment.date}
                        </span>
                      )}
                    </p>
                  </li>
                ))}
              </ul>
              {comments.length > 5 && (
                <button
                  type="button"
                  onClick={() => setShowAllComments((open) => !open)}
                  className="mt-3 text-xs font-medium text-accent hover:text-accent"
                >
                  {showAllComments ? "Show fewer" : `Show all (${comments.length})`}
                </button>
              )}
            </Section>
          )}

          {verdict && (
            <section>
              <h2 className="mb-3 text-xs font-semibold uppercase tracking-wide text-faint">
                Source breakdown
              </h2>
              {verdict.sources.length === 0 ? (
                <p className="rounded-lg border border-edge bg-panel px-4 py-3 text-sm text-faint">
                  No enrichment sources are configured. Add provider API keys to see per-source
                  detections.
                </p>
              ) : (
                <ul className="grid gap-3 sm:grid-cols-2">
                  {verdict.sources.map((source) => (
                    <SourceCard key={source.source} source={source} />
                  ))}
                </ul>
              )}
            </section>
          )}
        </div>
      )}

      {caseDialogOpen && (
        <Modal
          title="Add indicator to a case"
          onClose={() => !caseLoading && setCaseDialogOpen(false)}
        >
          <div className="space-y-4">
            <p className="break-all font-mono text-sm text-fg-secondary">{item?.value}</p>
            {caseError && <p className="text-sm text-rose-300">{caseError}</p>}
            {caseLoading && cases === null ? (
              <p className="text-sm text-faint">Loading open cases…</p>
            ) : (
              <>
                <label className="block space-y-1">
                  <span className="text-sm text-fg-secondary">Open case</span>
                  <select
                    value={selectedCaseId}
                    onChange={(event) => setSelectedCaseId(event.target.value)}
                    className="w-full rounded-md border border-edge-strong bg-panel-strong px-3 py-2 text-sm text-fg focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent"
                  >
                    <option value="">Select a case</option>
                    {cases?.map((caseItem) => (
                      <option key={caseItem.id} value={caseItem.id}>
                        {caseItem.title}
                      </option>
                    ))}
                  </select>
                </label>
                <Button
                  type="button"
                  onClick={() => {
                    const selectedCase = cases?.find(
                      (caseItem) => caseItem.id === Number(selectedCaseId),
                    );
                    if (selectedCase) addCurrentIOCToCase(selectedCase.id, selectedCase.title);
                  }}
                  disabled={!selectedCaseId || caseLoading}
                >
                  {caseLoading ? "Adding…" : "Add to case"}
                </Button>
                <div className="border-t border-edge pt-4">
                  <p className="mb-3 text-sm text-muted">Or create a new case</p>
                  <CaseForm
                    submitLabel="Create and add"
                    onCancel={() => setCaseDialogOpen(false)}
                    onSubmit={async (values) => {
                      if (orgId == null) return;
                      setCaseLoading(true);
                      try {
                        const created = await createCase(
                          orgId,
                          {
                            title: values.title,
                            description: values.description || null,
                            status: "open",
                            tags: values.tags,
                          },
                          token,
                        );
                        setCases((current) => (current ? [created, ...current] : [created]));
                        await addCurrentIOCToCase(created.id, created.title);
                      } finally {
                        setCaseLoading(false);
                      }
                    }}
                  />
                </div>
              </>
            )}
          </div>
        </Modal>
      )}
    </PageContainer>
  );
}
