"use client";

import { useEffect, useState } from "react";
import { useSearchParams } from "next/navigation";

import { Button } from "@/components/Button";
import { PageContainer } from "@/components/PageContainer";
import { KBStatsBar } from "@/components/path/KBStatsBar";
import { PathEncyclopediaResult } from "@/components/path/PathEncyclopediaResult";
import { useAuth } from "@/lib/auth";
import { useEntitlements } from "@/lib/entitlements";
import {
  analyzePathEncyclopedia,
  searchExecutableKB,
  type ExecutableKBSearchResult,
  type PathEncyclopediaResponse,
  type PathOS,
} from "@/lib/api";
import { UpgradeHint } from "@/components/UpgradeHint";

type Mode = "analyze" | "search";

export default function PathEncyclopediaPage() {
  const { token, user } = useAuth();
  const { hasFeature, showUpgradeHint } = useEntitlements();
  const orgId = user?.memberships[0]?.organization_id ?? null;
  const pathAllowed = hasFeature("path_encyclopedia");
  const searchParams = useSearchParams();
  const requestedPath = searchParams.get("path");
  const requestedOS = searchParams.get("os") as PathOS | null;
  const requestedHash = searchParams.get("hash");
  const shouldAutoAnalyze = searchParams.get("auto") === "1";
  const [mode, setMode] = useState<Mode>("analyze");
  const [path, setPath] = useState("");
  const [os, setOs] = useState<PathOS | "">("");
  const [fileHash, setFileHash] = useState("");
  const [query, setQuery] = useState("");
  const [analysis, setAnalysis] = useState<PathEncyclopediaResponse | null>(null);
  const [results, setResults] = useState<ExecutableKBSearchResult[] | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [statsRefreshKey, setStatsRefreshKey] = useState(0);

  useEffect(() => {
    if (!shouldAutoAnalyze || !requestedPath) return;
    if (!pathAllowed) {
      setError("Path Encyclopedia is not included in your plan.");
      return;
    }
    const validOS = requestedOS === "windows" || requestedOS === "linux" || requestedOS === "macos";
    const hash = requestedHash?.trim() || undefined;
    setMode("analyze");
    setPath(requestedPath);
    setOs(validOS ? requestedOS : "");
    if (hash) setFileHash(hash);
    setLoading(true);
    setError(null);
    analyzePathEncyclopedia(
      requestedPath,
      validOS ? requestedOS : undefined,
      token,
      hash,
      orgId,
    )
      .then((payload) => {
        setAnalysis(payload);
        setStatsRefreshKey((value) => value + 1);
      })
      .catch((err) => setError(err instanceof Error ? err.message : "Path analysis failed."))
      .finally(() => setLoading(false));
  }, [requestedPath, requestedOS, requestedHash, shouldAutoAnalyze, token, orgId, pathAllowed]);

  async function handleAnalyze(event: React.FormEvent) {
    event.preventDefault();
    if (!pathAllowed) {
      setError("Path Encyclopedia is not included in your plan.");
      return;
    }
    if (!path.trim()) {
      setError("Enter a file path to analyze.");
      return;
    }
    setLoading(true);
    setError(null);
    try {
      setAnalysis(
        await analyzePathEncyclopedia(
          path.trim(),
          os || undefined,
          token,
          fileHash.trim() || undefined,
          orgId,
        ),
      );
      setStatsRefreshKey((value) => value + 1);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Path analysis failed.");
    } finally {
      setLoading(false);
    }
  }

  async function handleSearch(event: React.FormEvent) {
    event.preventDefault();
    if (!query.trim()) {
      setError("Enter a filename or search term.");
      return;
    }
    setLoading(true);
    setError(null);
    try {
      setResults(await searchExecutableKB(query.trim(), token));
    } catch (err) {
      setError(err instanceof Error ? err.message : "KB search failed.");
    } finally {
      setLoading(false);
    }
  }

  function analyzeCanonical(entry: ExecutableKBSearchResult) {
    const canonicalPath = entry.canonical_paths[0];
    if (!canonicalPath) return;
    setPath(canonicalPath);
    setOs(entry.os === "windows" || entry.os === "linux" || entry.os === "macos" ? entry.os : "");
    setMode("analyze");
    setAnalysis(null);
    setError(null);
  }

  return (
    <PageContainer
      title="Path Encyclopedia"
      description="Triage executable paths against expected locations, KB metadata, and reputation."
    >
      <KBStatsBar refreshKey={statsRefreshKey} />

      {!pathAllowed && showUpgradeHint && (
        <div className="mb-4">
          <UpgradeHint feature="Path Encyclopedia" />
        </div>
      )}

      <section className="rounded-xl border border-edge bg-panel p-4 sm:p-5">
        <div className="flex flex-wrap gap-1 rounded-lg bg-canvas/60 p-1 sm:inline-flex">
          {(["analyze", "search"] as const).map((option) => (
            <button
              key={option}
              type="button"
              onClick={() => {
                setMode(option);
                setError(null);
              }}
              className={`rounded-md px-3 py-2 text-sm transition ${
                mode === option ? "bg-elevated text-fg" : "text-faint hover:text-fg"
              }`}
            >
              {option === "analyze" ? "Analyze path" : "Search executable KB"}
            </button>
          ))}
        </div>

        {mode === "analyze" ? (
          <form onSubmit={handleAnalyze} className="mt-4 space-y-3">
            <div className="flex flex-col gap-3 sm:flex-row sm:items-end">
              <label className="min-w-0 flex-1 text-xs text-faint">
                Full file path
                <input
                  value={path}
                  onChange={(event) => setPath(event.target.value)}
                  placeholder={"C:\\Windows\\System32\\powershell.exe or /usr/bin/bash"}
                  className="mt-1 w-full rounded-md border border-edge bg-canvas/50 px-3 py-2.5 font-mono text-sm text-fg placeholder:text-faint focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent"
                />
              </label>
              <label className="text-xs text-faint">
                OS (optional)
                <select
                  value={os}
                  onChange={(event) => setOs(event.target.value as PathOS | "")}
                  className="mt-1 block rounded-md border border-edge bg-canvas/50 px-3 py-2.5 text-sm text-fg focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent"
                >
                  <option value="">Auto-detect</option>
                  <option value="windows">Windows</option>
                  <option value="linux">Linux</option>
                  <option value="macos">macOS</option>
                </select>
              </label>
              <Button type="submit" disabled={loading || !pathAllowed}>
                {loading ? "Analyzing…" : "Analyze"}
              </Button>
            </div>
            <label className="block text-xs text-faint">
              File hash (optional — enables VirusTotal reputation)
              <input
                value={fileHash}
                onChange={(event) => setFileHash(event.target.value)}
                placeholder="SHA-1 or SHA-256"
                className="mt-1 w-full rounded-md border border-edge bg-canvas/50 px-3 py-2 font-mono text-sm text-fg placeholder:text-faint focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent sm:max-w-xl"
              />
            </label>
          </form>
        ) : (
          <form onSubmit={handleSearch} className="mt-4 flex flex-col gap-3 sm:flex-row sm:items-end">
            <label className="min-w-0 flex-1 text-xs text-faint">
              Filename or keyword
              <input
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                placeholder="powershell.exe, Microsoft, scripting"
                className="mt-1 w-full rounded-md border border-edge bg-canvas/50 px-3 py-2.5 font-mono text-sm text-fg placeholder:text-faint focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent"
              />
            </label>
            <Button type="submit" disabled={loading}>
              {loading ? "Searching…" : "Search"}
            </Button>
          </form>
        )}
      </section>

      {error && (
        <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-sm text-rose-300">
          {error}
        </div>
      )}

      {mode === "analyze" && analysis && <PathEncyclopediaResult analysis={analysis} />}

      {mode === "search" && results && (
        results.length > 0 ? (
          <section className="overflow-x-auto rounded-xl border border-edge">
            <table className="min-w-full divide-y divide-edge text-sm">
              <thead className="bg-panel text-left text-xs uppercase tracking-wide text-faint">
                <tr>
                  <th className="px-4 py-3 font-medium">Executable</th>
                  <th className="px-4 py-3 font-medium">Product / vendor</th>
                  <th className="px-4 py-3 font-medium">OS</th>
                  <th className="px-4 py-3 font-medium">Tags</th>
                  <th className="px-4 py-3" />
                </tr>
              </thead>
              <tbody className="divide-y divide-edge">
                {results.map((entry) => (
                  <tr key={`${entry.os}:${entry.filename}`} className="hover:bg-panel">
                    <td className="px-4 py-3">
                      <p className="font-mono text-fg">{entry.filename}</p>
                      <p
                        className="mt-1 max-w-md truncate text-xs text-faint"
                        title={entry.description ?? ""}
                      >
                        {entry.description ?? "No description."}
                      </p>
                    </td>
                    <td className="px-4 py-3 text-fg-secondary">
                      {entry.product ?? "—"}
                      <span className="block text-xs text-faint">{entry.vendor ?? "—"}</span>
                    </td>
                    <td className="px-4 py-3 text-muted">{entry.os}</td>
                    <td className="px-4 py-3">
                      <div className="flex flex-wrap gap-1">
                        {entry.tags.map((tag) => (
                          <span
                            key={tag}
                            className="rounded-md bg-elevated px-2 py-0.5 text-xs text-fg-secondary"
                          >
                            {tag}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td className="px-4 py-3 text-right">
                      <button
                        type="button"
                        onClick={() => analyzeCanonical(entry)}
                        disabled={entry.canonical_paths.length === 0}
                        className="whitespace-nowrap text-xs font-medium text-accent hover:text-accent disabled:opacity-50"
                      >
                        Analyze path
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>
        ) : (
          <p className="rounded-xl border border-dashed border-edge px-4 py-8 text-center text-sm text-faint">
            No executable KB entries matched that search.
          </p>
        )
      )}
    </PageContainer>
  );
}
