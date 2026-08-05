"use client";

import { useState } from "react";
import Link from "next/link";

import { Button } from "@/components/Button";
import { CaseForm } from "@/components/CaseForm";
import { LoadingPanel } from "@/components/LoadingPanel";
import { PageContainer } from "@/components/PageContainer";
import { Modal } from "@/components/Modal";
import { UpgradeHint } from "@/components/UpgradeHint";
import { QuotaUsageBar } from "@/components/QuotaUsageBar";
import { VerdictBadge } from "@/components/VerdictBadge";
import { useAuth } from "@/lib/auth";
import { useEntitlements } from "@/lib/entitlements";
import { useIocSearchState } from "@/lib/ioc-search-state";
import {
  addCaseIOCs,
  createCase,
  createIOC,
  enrichIocs,
  listCases,
  publishCommunityIOC,
  type Case,
  type CaseStatus,
  type IocEnrichItem,
} from "@/lib/api";

function parseValues(raw: string): string[] {
  return raw
    .split(/[\s,]+/)
    .map((value) => value.trim())
    .filter(Boolean);
}

// Stable identity for a result row; values are already deduped by (type, value).
function rowKey(item: IocEnrichItem): string {
  return `${item.type}::${item.value}`;
}

export default function IocSearchPage() {
  const { token, user } = useAuth();
  const { hasFeature, showUpgradeHint, entitlements, refresh: refreshEntitlements } =
    useEntitlements();
  const { input, items, enableAi, setInput, setItems, setEnableAi } = useIocSearchState();
  const orgId = user?.memberships[0]?.organization_id ?? null;
  const aiAllowed = hasFeature("ai");
  const canPublish = hasFeature("community_publish");
  const enrichMeter = entitlements?.meters.enrich;
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [notice, setNotice] = useState<string | null>(null);
  const [cases, setCases] = useState<Case[] | null>(null);
  const [caseDialogOpen, setCaseDialogOpen] = useState(false);
  const [selectedCaseId, setSelectedCaseId] = useState("");
  const [caseLoading, setCaseLoading] = useState(false);
  const [caseError, setCaseError] = useState<string | null>(null);
  const [sharing, setSharing] = useState(false);

  async function shareSelectedToCommunity() {
    if (orgId == null || selectedInView.length === 0) return;
    setSharing(true);
    setError(null);
    setNotice(null);
    try {
      let published = 0;
      for (const item of selectedInView) {
        if (!item.valid) continue;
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
        published += 1;
      }
      setNotice(
        published
          ? `Shared ${published} indicator(s) to Community.`
          : "No valid indicators selected to share.",
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to share to Community.");
    } finally {
      setSharing(false);
    }
  }

  async function handleSubmit(event: React.FormEvent) {
    event.preventDefault();
    const values = parseValues(input);
    if (values.length === 0) {
      setError("Enter at least one indicator to search.");
      return;
    }

    setLoading(true);
    setError(null);
    try {
      const response = await enrichIocs(values, token, {
        enableAi: enableAi && aiAllowed,
        organizationId: orgId,
      });
      setItems(response.results);
      setSelected(new Set());
      setNotice(null);
      void refreshEntitlements();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Enrichment failed.");
    } finally {
      setLoading(false);
    }
  }

  // Only count selections that still exist in the current results.
  const selectedInView = items ? items.filter((item) => selected.has(rowKey(item))) : [];
  const allSelected = !!items && items.length > 0 && selectedInView.length === items.length;
  const someSelected = selectedInView.length > 0 && !allSelected;

  function toggleRow(key: string) {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  }

  function toggleAll() {
    setSelected(allSelected ? new Set() : new Set((items ?? []).map(rowKey)));
  }

  function clearSelection() {
    setSelected(new Set());
  }

  async function openCaseDialog() {
    if (orgId == null) return;
    setCaseError(null);
    setCaseDialogOpen(true);
    if (cases !== null) return;
    setCaseLoading(true);
    try {
      setCases(await listCases(orgId, token));
    } catch (err) {
      setCaseError(err instanceof Error ? err.message : "Failed to load cases.");
    } finally {
      setCaseLoading(false);
    }
  }

  async function addToCase(caseId: number) {
    if (orgId == null || !items) return;
    setCaseLoading(true);
    setCaseError(null);
    try {
      const persisted = await Promise.all(
        selectedInView.map((item) => createIOC(orgId, { type: item.type, value: item.value }, token)),
      );
      const response = await addCaseIOCs(
        orgId,
        caseId,
        persisted.map((ioc, index) => {
          const result = selectedInView[index];
          const verdict = result.verdict?.label;
          return {
            ioc_id: ioc.id,
            snapshot_score: result.verdict?.score ?? null,
            snapshot_verdict:
              verdict === "clean" || verdict === "suspicious" || verdict === "malicious"
                ? verdict
                : null,
            snapshot_explanation: result.verdict?.explanation ?? null,
          };
        }),
        token,
      );
      const added = response.added.length;
      const skipped = response.skipped.length;
      setNotice(
        `Added ${added} indicator(s) to ${cases?.find((item) => item.id === caseId)?.title ?? "the case"}${skipped ? `; ${skipped} already linked or skipped` : ""}.`,
      );
      setSelected(new Set());
      setCaseDialogOpen(false);
    } catch (err) {
      setCaseError(err instanceof Error ? err.message : "Failed to add indicators to the case.");
    } finally {
      setCaseLoading(false);
    }
  }

  return (
    <PageContainer
      title="IOC Search"
      description="Paste one or many indicators to normalize, enrich, and score them."
    >
      <QuotaUsageBar />
      <form onSubmit={handleSubmit} className="space-y-3">
        <textarea
          value={input}
          onChange={(event) => setInput(event.target.value)}
          rows={6}
          placeholder="Paste IOCs here — one per line or comma-separated (IPs, domains, URLs, hashes, emails)"
          className="w-full rounded-lg border border-edge bg-panel p-3 font-mono text-sm text-fg placeholder:text-faint focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent"
        />
        <div className="flex flex-wrap items-center gap-4">
          <Button type="submit" disabled={loading}>
            {loading ? (
              <span className="inline-flex items-center gap-2">
                <span
                  className="h-3.5 w-3.5 animate-spin rounded-full border-2 border-edge-strong border-t-white"
                  aria-hidden
                />
                Enriching…
              </span>
            ) : (
              "Enrich"
            )}
          </Button>
          <label
            className={`inline-flex items-center gap-2 text-sm text-fg-secondary ${
              aiAllowed ? "cursor-pointer" : "cursor-not-allowed opacity-60"
            }`}
            title={aiAllowed ? undefined : "AI context requires Starter or higher"}
          >
            <input
              type="checkbox"
              checked={enableAi && aiAllowed}
              onChange={(event) => setEnableAi(event.target.checked)}
              disabled={loading || !aiAllowed}
              className="h-4 w-4 cursor-pointer rounded border-edge-strong bg-elevated text-accent focus:ring-accent disabled:cursor-not-allowed"
            />
            <span>AI context summary</span>
          </label>
          {enrichMeter && enrichMeter.limit != null && (
            <span className="text-sm text-faint">
              Enrich {enrichMeter.used}/{enrichMeter.limit} today
            </span>
          )}
          {items && !loading && (
            <span className="text-sm text-faint">{items.length} indicator(s)</span>
          )}
        </div>
        {showUpgradeHint && !aiAllowed && (
          <div className="mt-3">
            <UpgradeHint feature="AI context" />
          </div>
        )}
      </form>

      {loading && (
        <div className="mt-6">
          <LoadingPanel
            title="Enriching indicators"
            messages={
              enableAi
                ? [
                    "Normalizing and querying VirusTotal, AbuseIPDB, GreyNoise…",
                    "Collecting community comments and sandbox context…",
                    "Running NVIDIA AI summary for scoring context…",
                    "This can take up to a minute for large models…",
                  ]
                : [
                    "Normalizing and querying VirusTotal, AbuseIPDB, GreyNoise…",
                    "Collecting community comments and sandbox context…",
                    "Scoring from engine and sandbox signals…",
                  ]
            }
          />
        </div>
      )}

      {error && !loading && (
        <div className="mt-4 rounded-lg border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-sm text-rose-300">
          {error}
        </div>
      )}

      {notice && !loading && (
        <div className="mt-4 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-4 py-3 text-sm text-emerald-300">
          {notice}
        </div>
      )}

      {selectedInView.length > 0 && !loading && (
        <div className="mt-4 flex flex-wrap items-center gap-3 rounded-lg border border-accent/30 bg-accent/10 px-4 py-3">
          <span className="text-sm font-medium text-fg">
            {selectedInView.length} selected
          </span>
          <div className="ml-auto flex items-center gap-2">
            <Button type="button" onClick={openCaseDialog} disabled={orgId == null}>
              Add selected to case
            </Button>
            <Button
              type="button"
              onClick={() => void shareSelectedToCommunity()}
              disabled={orgId == null || sharing || !canPublish}
              title={
                canPublish ? undefined : "Community publish requires the Pro plan"
              }
            >
              {sharing ? "Sharing…" : "Share to Community"}
            </Button>
            <button
              type="button"
              onClick={clearSelection}
              className="rounded-md px-3 py-2 text-sm text-muted transition hover:text-fg"
            >
              Clear
            </button>
          </div>
        </div>
      )}

      {items && items.length > 0 && !loading && (
        <>
          {items.some((item) => item.verdict?.ai_context?.error) && (
            <div className="mt-4 rounded-lg border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-sm text-amber-200/90">
              AI context timed out or failed for one or more indicators. Engine/sandbox scores are
              still shown; open Details for the error message.
            </div>
          )}
          <div className="mt-6 overflow-x-auto rounded-xl border border-edge">
          <table className="min-w-full divide-y divide-edge text-sm">
            <thead className="bg-panel text-left text-xs uppercase tracking-wide text-faint">
              <tr>
                <th className="w-10 px-4 py-3">
                  <input
                    type="checkbox"
                    aria-label="Select all indicators"
                    checked={allSelected}
                    ref={(el) => {
                      if (el) el.indeterminate = someSelected;
                    }}
                    onChange={toggleAll}
                    className="h-4 w-4 cursor-pointer rounded border-edge-strong bg-elevated text-accent focus:ring-accent"
                  />
                </th>
                <th className="px-4 py-3 font-medium">IOC</th>
                <th className="px-4 py-3 font-medium">Type</th>
                <th className="px-4 py-3 font-medium">Score</th>
                <th className="px-4 py-3 font-medium">Verdict</th>
                <th className="px-4 py-3 font-medium">Explanation</th>
                <th className="px-4 py-3" />
              </tr>
            </thead>
            <tbody className="divide-y divide-edge">
              {items.map((item, index) => {
                const key = rowKey(item);
                const isSelected = selected.has(key);
                return (
                  <tr
                    key={`${key}-${index}`}
                    className={isSelected ? "bg-accent/10" : "hover:bg-panel"}
                  >
                    <td className="px-4 py-3">
                      <input
                        type="checkbox"
                        aria-label={`Select ${item.value}`}
                        checked={isSelected}
                        onChange={() => toggleRow(key)}
                        className="h-4 w-4 cursor-pointer rounded border-edge-strong bg-elevated text-accent focus:ring-accent"
                      />
                    </td>
                    <td
                      className="max-w-xs truncate px-4 py-3 font-mono text-fg"
                      title={item.value}
                    >
                      {item.value}
                    </td>
                    <td className="px-4 py-3 text-muted">{item.type}</td>
                    <td className="px-4 py-3 text-fg-secondary">
                      {item.verdict ? `${item.verdict.score}` : "—"}
                    </td>
                    <td className="px-4 py-3">
                      <VerdictBadge label={item.verdict ? item.verdict.label : "invalid"} />
                    </td>
                    <td
                      className="max-w-md truncate px-4 py-3 text-muted"
                      title={
                        item.verdict?.score_reasons?.length
                          ? item.verdict.score_reasons.join(" · ")
                          : item.verdict?.explanation ?? ""
                      }
                    >
                      {item.verdict
                        ? item.verdict.score_reasons?.length
                          ? item.verdict.score_reasons[0] +
                            (item.verdict.score_reasons.length > 1
                              ? ` · +${item.verdict.score_reasons.length - 1} more`
                              : "")
                          : "No risk signals"
                        : "Not a valid indicator"}
                    </td>
                    <td className="px-4 py-3 text-right">
                      <Link
                        href={`/iocs/${encodeURIComponent(item.value)}?type=${encodeURIComponent(item.type)}&ai=${enableAi ? "1" : "0"}`}
                        className="text-xs font-medium text-accent transition hover:text-accent"
                      >
                        Details
                      </Link>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          </div>
        </>
      )}

      {items && items.length === 0 && !loading && (
        <p className="mt-6 text-sm text-faint">No indicators found in the input.</p>
      )}

      {caseDialogOpen && (
        <Modal title={`Add ${selectedInView.length} indicator(s) to a case`} onClose={() => !caseLoading && setCaseDialogOpen(false)}>
          <div className="space-y-4">
            <p className="text-sm text-muted">Choose an existing case or create a new one.</p>
            {caseError && <p className="text-sm text-rose-300">{caseError}</p>}
            {caseLoading && cases === null ? (
              <p className="text-sm text-faint">Loading cases…</p>
            ) : (
              <>
                <label className="block space-y-1">
                  <span className="text-sm text-fg-secondary">Existing case</span>
                  <select
                    value={selectedCaseId}
                    onChange={(event) => setSelectedCaseId(event.target.value)}
                    className="w-full rounded-md border border-edge-strong bg-panel-strong px-3 py-2 text-sm text-fg focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent"
                  >
                    <option value="">Select a case</option>
                    {cases?.map((item) => (
                      <option key={item.id} value={item.id}>{item.title}</option>
                    ))}
                  </select>
                </label>
                <div className="flex items-center gap-3">
                  <Button
                    type="button"
                    onClick={() => selectedCaseId && addToCase(Number(selectedCaseId))}
                    disabled={!selectedCaseId || caseLoading}
                  >
                    {caseLoading ? "Adding…" : "Add to case"}
                  </Button>
                  <span className="text-xs text-faint">or create new</span>
                </div>
                <div className="border-t border-edge pt-4">
                  <CaseForm
                    submitLabel="Create and add"
                    onCancel={() => setCaseDialogOpen(false)}
                    onSubmit={async (values) => {
                      if (orgId == null) return;
                      setCaseLoading(true);
                      try {
                        const created = await createCase(orgId, {
                          title: values.title,
                          description: values.description || null,
                          status: values.status as CaseStatus,
                          tags: values.tags,
                        }, token);
                        setCases((current) => (current ? [created, ...current] : [created]));
                        await addToCase(created.id);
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
