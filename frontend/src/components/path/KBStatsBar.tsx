"use client";

import { useCallback, useEffect, useState } from "react";

import { fetchKBStats, type KBStats } from "@/lib/api";
import { useAuth } from "@/lib/auth";

function formatRate(rate: number): string {
  return `${Math.round(rate * 100)}%`;
}

function formatWhen(iso: string): string {
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}

export function KBStatsBar({ refreshKey = 0 }: { refreshKey?: number }) {
  const { token } = useAuth();
  const [stats, setStats] = useState<KBStats | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(() => {
    fetchKBStats(token)
      .then((payload) => {
        setStats(payload);
        setError(null);
      })
      .catch((err) => {
        setError(err instanceof Error ? err.message : "Failed to load KB stats.");
      });
  }, [token]);

  useEffect(() => {
    load();
  }, [load, refreshKey]);

  if (error && !stats) {
    return (
      <p className="rounded-xl border border-dashed border-edge px-4 py-3 text-xs text-faint">
        KB monitoring unavailable: {error}
      </p>
    );
  }

  if (!stats) return null;

  const usage = stats.path_usage;
  const last = stats.last_import;

  return (
    <section className="rounded-xl border border-edge bg-canvas/40 px-4 py-3 sm:px-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-xs uppercase tracking-wide text-faint">KB monitoring</p>
        <button
          type="button"
          onClick={load}
          className="text-xs text-faint hover:text-fg-secondary"
        >
          Refresh
        </button>
      </div>
      <div className="mt-2 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <div>
          <p className="text-xs text-faint">Entries</p>
          <p className="text-lg font-semibold text-fg">{stats.entry_count}</p>
        </div>
        <div>
          <p className="text-xs text-faint">Path queries (this process)</p>
          <p className="text-lg font-semibold text-fg">{usage.total_queries}</p>
        </div>
        <div>
          <p className="text-xs text-faint">KB hit rate</p>
          <p className="text-lg font-semibold text-fg">
            {usage.total_queries ? formatRate(usage.hit_rate) : "—"}
          </p>
          <p className="text-xs text-faint">
            {usage.kb_hits} hit · {usage.kb_misses} unknown
          </p>
        </div>
        <div>
          <p className="text-xs text-faint">Last import</p>
          {last ? (
            <>
              <p className="text-sm text-fg">
                +{last.inserted} / ~{last.updated}
                {last.dry_run ? " (dry-run)" : ""}
              </p>
              <p className="truncate text-xs text-faint" title={last.source}>
                {formatWhen(last.finished_at)}
              </p>
            </>
          ) : (
            <p className="text-sm text-faint">No refresh recorded yet</p>
          )}
        </div>
      </div>
    </section>
  );
}
