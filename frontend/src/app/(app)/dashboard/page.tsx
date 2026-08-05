"use client";

import Link from "next/link";
import { useEffect, useState, type ReactNode } from "react";

import { BrandMark } from "@/components/Brand";
import { Button } from "@/components/Button";
import { LoadingPanel } from "@/components/LoadingPanel";
import { PageContainer } from "@/components/PageContainer";
import { QuotaUsageBar } from "@/components/QuotaUsageBar";
import { StatusBadge } from "@/components/StatusBadge";
import { VerdictBadge } from "@/components/VerdictBadge";
import { useAuth } from "@/lib/auth";
import {
  fetchDashboard,
  type CaseStatus,
  type Dashboard,
  type DashboardCountByLabel,
} from "@/lib/api";
import { formatDateTime } from "@/lib/format";

export default function DashboardPage() {
  const { token, user } = useAuth();
  const orgId = user?.memberships[0]?.organization_id ?? null;
  const [data, setData] = useState<Dashboard | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    if (orgId == null || !token) return;
    let cancelled = false;
    setLoading(true);
    setError(null);
    fetchDashboard(orgId, token)
      .then((dashboard) => {
        if (!cancelled) setData(dashboard);
      })
      .catch((err) => {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : "Failed to load dashboard.");
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [orgId, token]);

  if (loading) {
    return (
      <PageContainer title="Dashboard" description="Loading your workbench overview…">
        <LoadingPanel
          title="Gathering workbench stats"
          messages={[
            "Counting open cases and tracked indicators…",
            "Summarizing verdict snapshots…",
            "Checking Path Encyclopedia coverage…",
          ]}
        />
      </PageContainer>
    );
  }

  if (error || !data) {
    return (
      <PageContainer title="Dashboard" description="Overview of your threat intelligence activity.">
        <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-sm text-rose-300">
          {error ?? "Dashboard unavailable."}
        </div>
      </PageContainer>
    );
  }

  const verdictTotal =
    data.verdicts.clean +
    data.verdicts.suspicious +
    data.verdicts.malicious +
    data.verdicts.unknown;
  const hour = new Date().getHours();
  const greeting = hour < 12 ? "Good morning" : hour < 18 ? "Good afternoon" : "Good evening";
  const firstName = user?.email?.split("@")[0] ?? "analyst";

  return (
    <PageContainer
      title="Dashboard"
      description={`${greeting}, ${firstName}. Live overview for ${data.organization_name}.`}
      actions={
        <div className="flex flex-wrap gap-2">
          <Link href="/iocs">
            <Button type="button">Enrich IOCs</Button>
          </Link>
          <Link
            href="/cases"
            className="inline-flex items-center justify-center rounded-md border border-edge-strong bg-panel px-4 py-2 text-sm font-medium text-fg transition hover:border-edge-strong hover:text-fg"
          >
            Open cases
          </Link>
        </div>
      }
    >
      <QuotaUsageBar />
      <section className="relative overflow-hidden rounded-2xl border border-edge bg-panel px-6 py-6">
        <div className="pointer-events-none absolute -right-8 -top-10 h-40 w-40 rounded-full bg-accent/10 blur-3xl" />
        <div className="pointer-events-none absolute -bottom-12 left-20 h-36 w-36 rounded-full bg-accent/10 blur-3xl" />
        <div className="relative flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-start gap-4">
            <BrandMark className="h-12 w-12 shrink-0" />
            <div>
              <p className="font-display text-xl font-semibold tracking-tight text-fg">
                Norn<span className="text-accent">Ops</span> workbench
              </p>
              <p className="mt-1 max-w-xl text-sm text-muted">
                Weave intel from VirusTotal, AbuseIPDB, GreyNoise, and Path Encyclopedia into cases
                your team can act on.
              </p>
            </div>
          </div>
          <dl className="grid grid-cols-2 gap-x-6 gap-y-1 text-sm sm:text-right">
            <div>
              <dt className="text-faint">Members</dt>
              <dd className="font-medium text-fg">{data.member_count}</dd>
            </div>
            <div>
              <dt className="text-faint">Case notes</dt>
              <dd className="font-medium text-fg">{data.notes_count}</dd>
            </div>
          </dl>
        </div>
      </section>

      <section className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard
          label="Open cases"
          value={data.cases.open}
          hint={`${data.cases.closed} closed · ${data.cases.total} total`}
          tone="sky"
        />
        <StatCard
          label="Tracked IOCs"
          value={data.iocs.total}
          hint={`${data.iocs.linked_to_cases} linked to cases`}
          tone="indigo"
        />
        <StatCard
          label="High-risk snapshots"
          value={data.verdicts.malicious}
          hint={`${data.verdicts.suspicious} suspicious in cases`}
          tone="rose"
        />
        <StatCard
          label="Executable KB"
          value={data.knowledge_base.entry_count}
          hint={
            data.knowledge_base.path_queries > 0
              ? `${Math.round(data.knowledge_base.hit_rate * 100)}% path hit rate`
              : "Path Encyclopedia catalog"
          }
          tone="cyan"
        />
      </section>

      <section className="grid gap-4 lg:grid-cols-2">
        <Panel
          title="Case IOC verdict mix"
          subtitle="Snapshot labels from indicators attached to cases"
        >
          {verdictTotal === 0 ? (
            <EmptyHint
              text="No scored case IOCs yet."
              actionHref="/iocs"
              actionLabel="Enrich and add to a case"
            />
          ) : (
            <div className="space-y-4">
              <VerdictBar counts={data.verdicts} total={verdictTotal} />
              <ul className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                {(
                  [
                    ["malicious", data.verdicts.malicious],
                    ["suspicious", data.verdicts.suspicious],
                    ["clean", data.verdicts.clean],
                    ["unknown", data.verdicts.unknown],
                  ] as const
                ).map(([label, count]) => (
                  <li key={label} className="rounded-lg bg-canvas/50 px-3 py-2">
                    <div className="mb-1">
                      <VerdictBadge label={label} />
                    </div>
                    <p className="font-display text-xl font-semibold text-fg">{count}</p>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </Panel>

        <Panel title="IOC types" subtitle="Distribution of indicators saved to this organization">
          {data.iocs.by_type.length === 0 ? (
            <EmptyHint text="No tracked IOCs yet." actionHref="/iocs" actionLabel="Search indicators" />
          ) : (
            <TypeBars items={data.iocs.by_type} />
          )}
        </Panel>
      </section>

      <section className="grid gap-4 lg:grid-cols-2">
        <Panel
          title="Recent cases"
          subtitle="Newest investigation activity"
          action={
            <Link href="/cases" className="text-xs font-medium text-accent hover:text-accent">
              View all
            </Link>
          }
        >
          {data.cases.recent.length === 0 ? (
            <EmptyHint text="Create a case to start an investigation." actionHref="/cases" actionLabel="Go to cases" />
          ) : (
            <ul className="divide-y divide-edge/80">
              {data.cases.recent.map((item) => (
                <li key={item.id} className="flex items-start justify-between gap-3 py-3 first:pt-0 last:pb-0">
                  <div className="min-w-0">
                    <Link
                      href={`/cases/${item.id}`}
                      className="truncate font-medium text-fg hover:text-accent"
                    >
                      {item.title}
                    </Link>
                    <p className="mt-0.5 text-xs text-faint">
                      {item.ioc_count} IOC{item.ioc_count === 1 ? "" : "s"} ·{" "}
                      {formatDateTime(item.updated_at)}
                    </p>
                    {item.tags.length > 0 && (
                      <div className="mt-1.5 flex flex-wrap gap-1">
                        {item.tags.slice(0, 3).map((tag) => (
                          <span
                            key={tag}
                            className="rounded bg-elevated/80 px-1.5 py-0.5 text-[11px] text-muted"
                          >
                            {tag}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                  <StatusBadge status={item.status as CaseStatus} />
                </li>
              ))}
            </ul>
          )}
        </Panel>

        <Panel title="Recent case IOCs" subtitle="Latest indicators attached with score snapshots">
          {data.recent_case_iocs.length === 0 ? (
            <EmptyHint
              text="Attach enriched IOCs to cases to build history here."
              actionHref="/iocs"
              actionLabel="Enrich IOCs"
            />
          ) : (
            <ul className="divide-y divide-edge/80">
              {data.recent_case_iocs.map((item) => (
                <li key={`${item.case_id}-${item.ioc_value}-${item.added_at}`} className="py-3 first:pt-0 last:pb-0">
                  <div className="flex items-start justify-between gap-3">
                    <div className="min-w-0">
                      <p className="truncate font-mono text-sm text-fg" title={item.ioc_value}>
                        {item.ioc_value}
                      </p>
                      <p className="mt-0.5 text-xs text-faint">
                        <span className="uppercase tracking-wide">{item.ioc_type}</span>
                        {" · "}
                        <Link href={`/cases/${item.case_id}`} className="hover:text-accent">
                          {item.case_title}
                        </Link>
                      </p>
                    </div>
                    <div className="shrink-0 text-right">
                      {item.snapshot_verdict ? (
                        <VerdictBadge label={item.snapshot_verdict} />
                      ) : (
                        <span className="text-xs text-faint">No score</span>
                      )}
                      {item.snapshot_score != null && (
                        <p className="mt-1 text-xs text-faint">{item.snapshot_score}/100</p>
                      )}
                    </div>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </section>

      {(data.recent_notes.length > 0 || data.knowledge_base.entry_count > 0) && (
        <section className="grid gap-4 lg:grid-cols-3">
          <Panel title="Analyst notes" subtitle="Latest case commentary" className="lg:col-span-2">
            {data.recent_notes.length === 0 ? (
              <EmptyHint text="Notes appear here as analysts document findings." />
            ) : (
              <ul className="space-y-3">
                {data.recent_notes.map((note) => (
                  <li
                    key={note.id}
                    className="rounded-lg border border-edge bg-canvas/40 px-3 py-2.5"
                  >
                    <p className="text-sm text-fg-secondary">{note.content_preview}</p>
                    <p className="mt-1.5 text-xs text-faint">
                      <Link href={`/cases/${note.case_id}`} className="hover:text-accent">
                        {note.case_title}
                      </Link>
                      {" · "}
                      {formatDateTime(note.created_at)}
                    </p>
                  </li>
                ))}
              </ul>
            )}
          </Panel>

          <Panel title="Path Encyclopedia" subtitle="Executable knowledge base">
            <dl className="space-y-3 text-sm">
              <div className="flex justify-between gap-3">
                <dt className="text-faint">Catalog entries</dt>
                <dd className="font-medium text-fg">{data.knowledge_base.entry_count}</dd>
              </div>
              <div className="flex justify-between gap-3">
                <dt className="text-faint">Analyses this session</dt>
                <dd className="font-medium text-fg">{data.knowledge_base.path_queries}</dd>
              </div>
              <div className="flex justify-between gap-3">
                <dt className="text-faint">KB hit rate</dt>
                <dd className="font-medium text-fg">
                  {data.knowledge_base.path_queries > 0
                    ? `${Math.round(data.knowledge_base.hit_rate * 100)}%`
                    : "—"}
                </dd>
              </div>
            </dl>
            <Link
              href="/path-encyclopedia"
              className="mt-4 inline-flex text-sm font-medium text-accent hover:text-accent"
            >
              Open Path Encyclopedia →
            </Link>
          </Panel>
        </section>
      )}
    </PageContainer>
  );
}

function StatCard({
  label,
  value,
  hint,
  tone,
}: {
  label: string;
  value: number;
  hint: string;
  tone: "sky" | "indigo" | "rose" | "cyan";
}) {
  const accents = {
    sky: "from-accent/15 to-transparent",
    indigo: "from-accent/10 to-transparent",
    rose: "from-rose-500/15 to-transparent",
    cyan: "from-cyan-500/15 to-transparent",
  };
  return (
    <div className={`rounded-xl border border-edge bg-gradient-to-br ${accents[tone]} p-5`}>
      <p className="text-sm text-muted">{label}</p>
      <p className="mt-2 font-display text-3xl font-semibold tracking-tight text-fg">{value}</p>
      <p className="mt-1 text-xs text-faint">{hint}</p>
    </div>
  );
}

function Panel({
  title,
  subtitle,
  action,
  children,
  className = "",
}: {
  title: string;
  subtitle?: string;
  action?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={`rounded-xl border border-edge bg-panel p-5 ${className}`}>
      <div className="mb-4 flex items-start justify-between gap-3">
        <div>
          <h2 className="font-display text-base font-semibold text-fg">{title}</h2>
          {subtitle && <p className="mt-0.5 text-xs text-faint">{subtitle}</p>}
        </div>
        {action}
      </div>
      {children}
    </section>
  );
}

function EmptyHint({
  text,
  actionHref,
  actionLabel,
}: {
  text: string;
  actionHref?: string;
  actionLabel?: string;
}) {
  return (
    <div className="rounded-lg border border-dashed border-edge-strong/80 bg-canvas/30 px-4 py-6 text-center">
      <p className="text-sm text-faint">{text}</p>
      {actionHref && actionLabel && (
        <Link href={actionHref} className="mt-2 inline-block text-sm font-medium text-accent hover:text-accent">
          {actionLabel}
        </Link>
      )}
    </div>
  );
}

function VerdictBar({
  counts,
  total,
}: {
  counts: Dashboard["verdicts"];
  total: number;
}) {
  const segments = [
    { key: "malicious", count: counts.malicious, className: "bg-rose-500" },
    { key: "suspicious", count: counts.suspicious, className: "bg-amber-400" },
    { key: "clean", count: counts.clean, className: "bg-emerald-500" },
    { key: "unknown", count: counts.unknown, className: "bg-faint" },
  ];
  return (
    <div className="flex h-3 overflow-hidden rounded-full bg-elevated">
      {segments.map((segment) =>
        segment.count > 0 ? (
          <div
            key={segment.key}
            className={segment.className}
            style={{ width: `${(segment.count / total) * 100}%` }}
            title={`${segment.key}: ${segment.count}`}
          />
        ) : null,
      )}
    </div>
  );
}

function TypeBars({ items }: { items: DashboardCountByLabel[] }) {
  const max = Math.max(...items.map((item) => item.count), 1);
  return (
    <ul className="space-y-3">
      {items.slice(0, 8).map((item) => (
        <li key={item.label}>
          <div className="mb-1 flex items-center justify-between text-sm">
            <span className="uppercase tracking-wide text-fg-secondary">{item.label}</span>
            <span className="text-faint">{item.count}</span>
          </div>
          <div className="h-1.5 overflow-hidden rounded-full bg-elevated">
            <div
              className="h-full rounded-full bg-gradient-to-r from-accent to-cyan-500"
              style={{ width: `${(item.count / max) * 100}%` }}
            />
          </div>
        </li>
      ))}
    </ul>
  );
}
