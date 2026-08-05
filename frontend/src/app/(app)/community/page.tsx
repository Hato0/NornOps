"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";

import { Button } from "@/components/Button";
import { EmptyState } from "@/components/EmptyState";
import { Modal } from "@/components/Modal";
import { PageContainer } from "@/components/PageContainer";
import { UpgradeHint } from "@/components/UpgradeHint";
import { VerdictBadge } from "@/components/VerdictBadge";
import { useAuth } from "@/lib/auth";
import { useEntitlements } from "@/lib/entitlements";
import {
  importCommunityIOC,
  listCommunityIOCs,
  publishCommunityIOC,
  unpublishCommunityIOC,
  type CommunityIOC,
} from "@/lib/api";

const TYPE_FILTERS = ["", "ip", "domain", "url", "hash", "email"] as const;

function formatRelative(iso: string): string {
  const then = new Date(iso).getTime();
  if (Number.isNaN(then)) return "";
  const seconds = Math.max(0, Math.round((Date.now() - then) / 1000));
  if (seconds < 60) return "just now";
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  return `${Math.floor(seconds / 86400)}d ago`;
}

export default function CommunityPage() {
  const { token, user } = useAuth();
  const { hasFeature, showUpgradeHint } = useEntitlements();
  const orgId = user?.memberships[0]?.organization_id ?? null;
  const canPublish = hasFeature("community_publish");

  const [q, setQ] = useState("");
  const [type, setType] = useState("");
  const [items, setItems] = useState<CommunityIOC[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<number | null>(null);

  const [publishOpen, setPublishOpen] = useState(false);
  const [publishValue, setPublishValue] = useState("");
  const [publishNote, setPublishNote] = useState("");
  const [publishTags, setPublishTags] = useState("");
  const [publishing, setPublishing] = useState(false);
  const [publishError, setPublishError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const response = await listCommunityIOCs(
        { q: q.trim() || undefined, type: type || undefined, limit: 100 },
        token,
      );
      setItems(response.items);
      setTotal(response.total);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load community feed.");
    } finally {
      setLoading(false);
    }
  }, [q, type, token]);

  useEffect(() => {
    void load();
  }, [load]);

  async function handlePublish(event: React.FormEvent) {
    event.preventDefault();
    if (orgId == null) return;
    setPublishing(true);
    setPublishError(null);
    try {
      await publishCommunityIOC(
        {
          organization_id: orgId,
          value: publishValue.trim(),
          description: publishNote.trim() || null,
          tags: publishTags
            .split(",")
            .map((tag) => tag.trim())
            .filter(Boolean),
        },
        token,
      );
      setPublishOpen(false);
      setPublishValue("");
      setPublishNote("");
      setPublishTags("");
      setNotice("Published to the community feed.");
      await load();
    } catch (err) {
      setPublishError(err instanceof Error ? err.message : "Publish failed.");
    } finally {
      setPublishing(false);
    }
  }

  async function handleImport(item: CommunityIOC) {
    if (orgId == null) return;
    setBusyId(item.id);
    setNotice(null);
    setError(null);
    try {
      const result = await importCommunityIOC(item.id, orgId, token);
      setNotice(
        result.created
          ? `Imported ${result.value} into your organization.`
          : `${result.value} was already in your organization.`,
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Import failed.");
    } finally {
      setBusyId(null);
    }
  }

  async function handleUnpublish(item: CommunityIOC) {
    setBusyId(item.id);
    setNotice(null);
    setError(null);
    try {
      await unpublishCommunityIOC(item.id, token);
      setNotice(`Removed ${item.value} from the community feed.`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unpublish failed.");
    } finally {
      setBusyId(null);
    }
  }

  return (
    <PageContainer
      title="Community"
      description="Shared indicators contributed by NornOps analysts. Browse tips, then import into your org."
    >
      <div className="flex flex-wrap items-end gap-3">
        <label className="min-w-[14rem] flex-1 space-y-1">
          <span className="text-xs uppercase tracking-wide text-faint">Search</span>
          <input
            value={q}
            onChange={(event) => setQ(event.target.value)}
            placeholder="Value or note…"
            className="w-full rounded-md border border-edge-strong bg-panel-strong px-3 py-2 text-sm text-fg placeholder:text-faint focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent"
          />
        </label>
        <label className="space-y-1">
          <span className="text-xs uppercase tracking-wide text-faint">Type</span>
          <select
            value={type}
            onChange={(event) => setType(event.target.value)}
            className="rounded-md border border-edge-strong bg-panel-strong px-3 py-2 text-sm text-fg focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent"
          >
            {TYPE_FILTERS.map((option) => (
              <option key={option || "all"} value={option}>
                {option || "All types"}
              </option>
            ))}
          </select>
        </label>
        <Button
          type="button"
          onClick={() => setPublishOpen(true)}
          disabled={orgId == null || !canPublish}
          title={canPublish ? undefined : "Publishing requires the Pro plan"}
        >
          Publish indicator
        </Button>
      </div>

      {!canPublish && showUpgradeHint && (
        <div className="mt-4">
          <UpgradeHint feature="Community publish" />
        </div>
      )}

      {notice && (
        <div className="mt-4 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-4 py-3 text-sm text-emerald-300">
          {notice}
        </div>
      )}
      {error && (
        <div className="mt-4 rounded-lg border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-sm text-rose-300">
          {error}
        </div>
      )}

      {loading ? (
        <p className="mt-8 text-sm text-faint">Loading community feed…</p>
      ) : items.length === 0 ? (
        <div className="mt-8">
          <EmptyState
            title="No community indicators yet"
            description="Be the first to share a tip from IOC Search or publish one here."
          >
            <Button
              type="button"
              onClick={() => setPublishOpen(true)}
              disabled={orgId == null || !canPublish}
            >
              Publish indicator
            </Button>
          </EmptyState>
        </div>
      ) : (
        <div className="mt-6 overflow-x-auto rounded-xl border border-edge">
          <div className="border-b border-edge px-4 py-2 text-xs text-faint">
            {total} indicator{total === 1 ? "" : "s"}
          </div>
          <table className="min-w-full divide-y divide-edge text-sm">
            <thead className="bg-panel text-left text-xs uppercase tracking-wide text-faint">
              <tr>
                <th className="px-4 py-3 font-medium">IOC</th>
                <th className="px-4 py-3 font-medium">Type</th>
                <th className="px-4 py-3 font-medium">Verdict</th>
                <th className="px-4 py-3 font-medium">Note</th>
                <th className="px-4 py-3 font-medium">Shared by</th>
                <th className="px-4 py-3 font-medium" />
              </tr>
            </thead>
            <tbody className="divide-y divide-edge">
              {items.map((item) => (
                <tr key={item.id} className="hover:bg-panel">
                  <td className="max-w-xs truncate px-4 py-3 font-mono text-fg" title={item.value}>
                    {item.value}
                  </td>
                  <td className="px-4 py-3 text-muted">{item.type}</td>
                  <td className="px-4 py-3">
                    {item.snapshot_verdict ? (
                      <div className="flex items-center gap-2">
                        <VerdictBadge label={item.snapshot_verdict} />
                        {item.snapshot_score != null && (
                          <span className="text-xs text-faint">{item.snapshot_score}</span>
                        )}
                      </div>
                    ) : (
                      <span className="text-faint">—</span>
                    )}
                  </td>
                  <td className="max-w-sm px-4 py-3 text-muted">
                    <p className="truncate" title={item.description ?? ""}>
                      {item.description || "—"}
                    </p>
                    {item.tags.length > 0 && (
                      <p className="mt-1 text-xs text-faint">{item.tags.join(" · ")}</p>
                    )}
                  </td>
                  <td className="px-4 py-3 text-xs text-faint">
                    <p>{item.publisher_org_name || "Unknown org"}</p>
                    <p>{formatRelative(item.updated_at)}</p>
                  </td>
                  <td className="px-4 py-3 text-right">
                    <div className="flex flex-wrap justify-end gap-2">
                      <Link
                        href={`/iocs/${encodeURIComponent(item.value)}?type=${encodeURIComponent(item.type)}`}
                        className="text-xs font-medium text-accent hover:text-accent-hover"
                      >
                        Enrich
                      </Link>
                      <button
                        type="button"
                        disabled={orgId == null || busyId === item.id}
                        onClick={() => void handleImport(item)}
                        className="text-xs font-medium text-accent hover:text-accent-hover disabled:opacity-50"
                      >
                        Import
                      </button>
                      {item.can_unpublish && (
                        <button
                          type="button"
                          disabled={busyId === item.id}
                          onClick={() => void handleUnpublish(item)}
                          className="text-xs font-medium text-rose-400 hover:text-rose-300 disabled:opacity-50"
                        >
                          Unpublish
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {publishOpen && (
        <Modal title="Publish indicator" onClose={() => !publishing && setPublishOpen(false)}>
          <form onSubmit={handlePublish} className="space-y-4">
            <p className="text-sm text-muted">
              Share a cleaned tip with other NornOps tenants. Republishing the same indicator updates
              the existing feed entry.
            </p>
            {publishError && <p className="text-sm text-rose-300">{publishError}</p>}
            <label className="block space-y-1">
              <span className="text-sm text-fg-secondary">Indicator</span>
              <input
                required
                value={publishValue}
                onChange={(event) => setPublishValue(event.target.value)}
                placeholder="IP, domain, URL, hash, or email"
                className="w-full rounded-md border border-edge-strong bg-panel-strong px-3 py-2 font-mono text-sm text-fg focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent"
              />
            </label>
            <label className="block space-y-1">
              <span className="text-sm text-fg-secondary">Note</span>
              <textarea
                value={publishNote}
                onChange={(event) => setPublishNote(event.target.value)}
                rows={3}
                placeholder="Why this matters (optional)"
                className="w-full rounded-md border border-edge-strong bg-panel-strong px-3 py-2 text-sm text-fg focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent"
              />
            </label>
            <label className="block space-y-1">
              <span className="text-sm text-fg-secondary">Tags</span>
              <input
                value={publishTags}
                onChange={(event) => setPublishTags(event.target.value)}
                placeholder="phishing, c2 (comma-separated)"
                className="w-full rounded-md border border-edge-strong bg-panel-strong px-3 py-2 text-sm text-fg focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent"
              />
            </label>
            <div className="flex justify-end gap-2">
              <button
                type="button"
                disabled={publishing}
                onClick={() => setPublishOpen(false)}
                className="rounded-md px-3 py-2 text-sm text-muted hover:text-fg"
              >
                Cancel
              </button>
              <Button type="submit" disabled={publishing || !publishValue.trim()}>
                {publishing ? "Publishing…" : "Publish"}
              </Button>
            </div>
          </form>
        </Modal>
      )}
    </PageContainer>
  );
}
