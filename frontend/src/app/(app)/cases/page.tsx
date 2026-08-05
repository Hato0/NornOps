"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";

import { Button } from "@/components/Button";
import { CaseForm } from "@/components/CaseForm";
import { EmptyState } from "@/components/EmptyState";
import { Modal } from "@/components/Modal";
import { PageContainer } from "@/components/PageContainer";
import { StatusBadge } from "@/components/StatusBadge";
import { createCase, listCases, type Case } from "@/lib/api";
import { formatDateTime } from "@/lib/format";
import { useAuth } from "@/lib/auth";

export default function CasesPage() {
  const { token, user } = useAuth();
  const orgId = user?.memberships[0]?.organization_id ?? null;

  const [cases, setCases] = useState<Case[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState<Case["status"] | "all">("all");
  const [tagFilter, setTagFilter] = useState("");

  const load = useCallback(async () => {
    if (orgId == null) return;
    setError(null);
    try {
      setCases(await listCases(orgId, token));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load cases.");
    }
  }, [orgId, token]);

  useEffect(() => {
    load();
  }, [load]);

  const normalizedSearch = search.trim().toLowerCase();
  const availableTags = cases
    ? Array.from(new Set(cases.flatMap((item) => item.tags))).sort((a, b) =>
        a.localeCompare(b),
      )
    : [];
  const filteredCases =
    cases?.filter((item) => {
      const matchesSearch =
        !normalizedSearch ||
        item.title.toLowerCase().includes(normalizedSearch) ||
        (item.description ?? "").toLowerCase().includes(normalizedSearch);
      const matchesStatus = statusFilter === "all" || item.status === statusFilter;
      const matchesTag = !tagFilter || item.tags.includes(tagFilter);
      return matchesSearch && matchesStatus && matchesTag;
    }) ?? null;
  const hasFilters = search.trim() !== "" || statusFilter !== "all" || tagFilter !== "";

  function resetFilters() {
    setSearch("");
    setStatusFilter("all");
    setTagFilter("");
  }

  const newCaseButton = (
    <Button type="button" onClick={() => setCreating(true)} disabled={orgId == null}>
      New case
    </Button>
  );

  return (
    <PageContainer
      title="Cases"
      description="Track investigations across your organization."
      actions={newCaseButton}
    >
      {error && (
        <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-sm text-rose-300">
          {error}
        </div>
      )}

      {cases === null && !error && <p className="text-sm text-faint">Loading cases…</p>}

      {cases && cases.length === 0 && (
        <EmptyState
          title="No cases yet"
          description="Open a case to group related indicators and track an investigation."
        >
          <Button type="button" onClick={() => setCreating(true)}>
            Create your first case
          </Button>
        </EmptyState>
      )}

      {cases && cases.length > 0 && (
        <>
          <div className="flex flex-col gap-3 rounded-xl border border-edge bg-panel-strong/30 p-3 sm:flex-row sm:items-end">
            <label className="min-w-0 flex-1 text-xs text-faint">
              Search cases
              <input
                type="search"
                value={search}
                onChange={(event) => setSearch(event.target.value)}
                placeholder="Search title or description"
                className="mt-1 w-full rounded-md border border-edge bg-canvas/50 px-3 py-2 text-sm text-fg placeholder:text-faint focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent"
              />
            </label>
            <label className="text-xs text-faint">
              Status
              <select
                value={statusFilter}
                onChange={(event) =>
                  setStatusFilter(event.target.value as Case["status"] | "all")
                }
                className="mt-1 block rounded-md border border-edge bg-canvas/50 px-3 py-2 text-sm text-fg focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent"
              >
                <option value="all">All statuses</option>
                <option value="open">Open</option>
                <option value="closed">Closed</option>
              </select>
            </label>
            <label className="text-xs text-faint">
              Tag
              <select
                value={tagFilter}
                onChange={(event) => setTagFilter(event.target.value)}
                className="mt-1 block max-w-full rounded-md border border-edge bg-canvas/50 px-3 py-2 text-sm text-fg focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent"
              >
                <option value="">All tags</option>
                {availableTags.map((tag) => (
                  <option key={tag} value={tag}>
                    {tag}
                  </option>
                ))}
              </select>
            </label>
            {hasFilters && (
              <button
                type="button"
                onClick={resetFilters}
                className="whitespace-nowrap rounded-md px-3 py-2 text-sm text-muted transition hover:text-fg"
              >
                Reset filters
              </button>
            )}
          </div>

          <div className="flex items-center justify-between text-xs text-faint">
            <span>
              Showing {filteredCases?.length ?? 0} of {cases.length} case(s)
            </span>
          </div>

          {filteredCases && filteredCases.length > 0 ? (
            <div className="overflow-x-auto rounded-xl border border-edge">
              <table className="min-w-full divide-y divide-edge text-sm">
                <thead className="bg-panel text-left text-xs uppercase tracking-wide text-faint">
                  <tr>
                    <th className="px-4 py-3 font-medium">Title</th>
                    <th className="px-4 py-3 font-medium">Status</th>
                    <th className="px-4 py-3 font-medium">Tags</th>
                    <th className="px-4 py-3 font-medium">Updated</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-edge">
                  {filteredCases.map((c) => (
                    <tr key={c.id} className="hover:bg-panel">
                      <td className="px-4 py-3">
                        <Link
                          href={`/cases/${c.id}`}
                          className="font-medium text-fg transition hover:text-accent"
                        >
                          {c.title}
                        </Link>
                      </td>
                      <td className="px-4 py-3">
                        <StatusBadge status={c.status} />
                      </td>
                      <td className="px-4 py-3">
                        {c.tags.length > 0 ? (
                          <div className="flex flex-wrap gap-1.5">
                            {c.tags.map((tag) => (
                              <span
                                key={tag}
                                className="inline-flex items-center rounded-md bg-elevated px-2 py-0.5 text-xs text-fg-secondary ring-1 ring-inset ring-edge"
                              >
                                {tag}
                              </span>
                            ))}
                          </div>
                        ) : (
                          <span className="text-faint">—</span>
                        )}
                      </td>
                      <td className="px-4 py-3 text-muted">{formatDateTime(c.updated_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="rounded-xl border border-dashed border-edge px-4 py-8 text-center">
              <p className="text-sm text-muted">No cases match these filters.</p>
              <button
                type="button"
                onClick={resetFilters}
                className="mt-2 text-sm text-accent transition hover:text-accent"
              >
                Reset filters
              </button>
            </div>
          )}
        </>
      )}

      {creating && orgId != null && (
        <Modal title="New case" onClose={() => setCreating(false)}>
          <CaseForm
            submitLabel="Create case"
            onCancel={() => setCreating(false)}
            onSubmit={async (values) => {
              await createCase(
                orgId,
                {
                  title: values.title,
                  description: values.description || null,
                  status: values.status,
                  tags: values.tags,
                },
                token,
              );
              setCreating(false);
              await load();
            }}
          />
        </Modal>
      )}
    </PageContainer>
  );
}
