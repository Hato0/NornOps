import type { ReactNode } from "react";

import { VerdictBadge } from "@/components/VerdictBadge";
import { SignalChip } from "@/components/path/SignalChip";
import type { PathEncyclopediaResponse } from "@/lib/api";

const CATEGORY_LABELS: Record<string, string> = {
  network_share: "Network share",
  temp_dir: "Temp directory",
  appdata_dir: "AppData",
  programdata_dir: "ProgramData",
  system_dir: "System directory",
  program_files: "Program Files",
  user_profile_root: "User profile",
  unknown: "Unknown location",
};

const CATEGORY_RISK: Record<string, "high" | "medium" | "low"> = {
  network_share: "high",
  temp_dir: "high",
  appdata_dir: "high",
  programdata_dir: "high",
  system_dir: "low",
  program_files: "low",
  user_profile_root: "medium",
  unknown: "medium",
};

function categoryLabel(category: string): string {
  return CATEGORY_LABELS[category] ?? category.replaceAll("_", " ");
}

function hasUsableReputation(analysis: PathEncyclopediaResponse): boolean {
  const { reputation } = analysis;
  return reputation.verdict !== "unknown" || reputation.detection_count > 0;
}

function dataSources(analysis: PathEncyclopediaResponse): string[] {
  const sources = ["path heuristics"];
  if (analysis.executable_metadata) sources.unshift("xCyclopedia");
  if (hasUsableReputation(analysis)) sources.push("external reputation (VirusTotal)");
  return sources;
}

function pathImpactSummary(analysis: PathEncyclopediaResponse): string {
  const { signals, summary } = analysis;
  const bits: string[] = [];
  if (signals.expected_path_match) {
    bits.push("Expected install path strengthens trust");
  } else if (signals.kb_match) {
    bits.push("Known executable off its canonical path lowers trust");
  } else {
    bits.push("No KB match — path heuristics dominate");
  }
  if (signals.high_risk_location) {
    bits.push("writable/high-risk location weighs against legitimacy");
  }
  bits.push(`merged verdict is ${summary.verdict.replaceAll("_", " ")}`);
  return bits.join("; ") + ".";
}

function Card({
  title,
  children,
  className = "",
}: {
  title: string;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={`rounded-xl border border-edge bg-panel p-5 ${className}`}>
      <h2 className="text-sm font-semibold text-fg-secondary">{title}</h2>
      <div className="mt-3">{children}</div>
    </section>
  );
}

function MetaRow({ label, value }: { label: string; value: ReactNode }) {
  return (
    <div className="min-w-0">
      <p className="text-xs uppercase tracking-wide text-faint">{label}</p>
      <div className="mt-1 text-sm text-fg-secondary">{value}</div>
    </div>
  );
}

export function PathEncyclopediaResult({ analysis }: { analysis: PathEncyclopediaResponse }) {
  const sources = dataSources(analysis);
  const category = analysis.summary.category;
  const risk = CATEGORY_RISK[category] ?? "medium";
  const reputation = analysis.reputation;
  const usableRep = hasUsableReputation(analysis);
  const meta = analysis.executable_metadata;

  return (
    <div className="grid gap-4 lg:grid-cols-2">
      {/* Summary hero */}
      <section className="rounded-xl border border-edge bg-panel p-5 lg:col-span-2">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0">
            <p className="break-all font-mono text-sm text-fg">
              {analysis.path_details.normalized_path}
            </p>
            <p className="mt-1 text-xs uppercase tracking-wide text-faint">
              {categoryLabel(category)}
            </p>
          </div>
          <VerdictBadge label={analysis.summary.verdict} />
        </div>
        <div className="mt-5 flex flex-wrap items-end gap-5">
          <div>
            <p className="text-xs uppercase tracking-wide text-faint">Score</p>
            <p className="text-3xl font-semibold text-fg">
              {analysis.summary.score}
              <span className="text-base font-normal text-faint">/100</span>
            </p>
          </div>
          <p className="max-w-3xl text-sm leading-relaxed text-fg-secondary">
            {analysis.summary.explanation}
          </p>
        </div>
      </section>

      {/* Data sources */}
      <section className="rounded-xl border border-dashed border-edge bg-canvas/30 px-5 py-4 lg:col-span-2">
        <p className="text-xs uppercase tracking-wide text-faint">Data sources</p>
        <p className="mt-1 text-sm text-fg-secondary">
          Based on {sources.join(" + ")}.
        </p>
        <div className="mt-2 flex flex-wrap gap-2">
          {sources.map((source) => (
            <span
              key={source}
              className="rounded-md bg-elevated/80 px-2 py-0.5 text-xs text-muted ring-1 ring-inset ring-edge-strong"
            >
              {source}
            </span>
          ))}
        </div>
      </section>

      {/* Path analysis */}
      <Card title="Path analysis">
        <div className="grid gap-4 sm:grid-cols-2">
          <MetaRow label="Category" value={categoryLabel(category)} />
          <MetaRow
            label="Location risk"
            value={
              <span
                className={
                  risk === "high"
                    ? "text-rose-300"
                    : risk === "low"
                      ? "text-emerald-300"
                      : "text-amber-300"
                }
              >
                {risk}
              </span>
            }
          />
          <MetaRow
            label="Drive / root"
            value={
              <span className="font-mono">{analysis.path_details.drive_or_root ?? "—"}</span>
            }
          />
          <MetaRow
            label="Basename"
            value={<span className="font-mono">{analysis.path_details.basename}</span>}
          />
        </div>
        <p className="mt-3 break-all font-mono text-xs text-faint">
          {analysis.path_details.directories.join(" / ") || "—"}
        </p>
        <div className="mt-4 flex flex-wrap gap-2">
          <SignalChip label="KB entry" active={analysis.signals.kb_match} positive />
          <SignalChip
            label="Expected path"
            active={analysis.signals.expected_path_match}
            positive
          />
          <SignalChip
            label="High-risk location"
            active={analysis.signals.high_risk_location}
            danger
          />
        </div>
        <p className="mt-4 text-sm leading-relaxed text-muted">
          {pathImpactSummary(analysis)}
        </p>
      </Card>

      {/* Reputation */}
      <Card title="Reputation">
        {usableRep ? (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-3">
              <VerdictBadge label={reputation.verdict} />
              <span className="text-xs text-faint">Source: VirusTotal</span>
            </div>
            <div className="flex items-baseline gap-2">
              <p className="text-2xl font-semibold text-fg">
                {reputation.detection_count}
                <span className="text-base font-normal text-faint">
                  /{reputation.total_engines || "—"}
                </span>
              </p>
              <p className="text-xs text-faint">engine detections</p>
            </div>
            {(reputation.categories.length > 0 || reputation.tags.length > 0) && (
              <div className="flex flex-wrap gap-1.5">
                {reputation.categories.slice(0, 4).map((item) => (
                  <span
                    key={`cat:${item}`}
                    className="rounded-md bg-elevated px-2 py-0.5 text-xs text-muted"
                  >
                    {item}
                  </span>
                ))}
                {reputation.tags.slice(0, 4).map((tag) => (
                  <span
                    key={`tag:${tag}`}
                    className="rounded-md bg-elevated/60 px-2 py-0.5 text-xs text-faint"
                  >
                    {tag}
                  </span>
                ))}
              </div>
            )}
          </div>
        ) : (
          <div className="space-y-2">
            <div className="flex flex-wrap items-center gap-3">
              <VerdictBadge label="unknown" />
              <span className="text-xs text-faint">Source: VirusTotal</span>
            </div>
            <p className="text-sm text-muted">
              {reputation.error?.includes("No file hash")
                ? "No reputation yet. Provide a SHA-1 or SHA-256 hash to query VirusTotal."
                : reputation.error ||
                  "No usable reputation result for this path."}
            </p>
          </div>
        )}
      </Card>

      {/* Executable metadata */}
      <Card title="Executable metadata" className="lg:col-span-2">
        {meta ? (
          <div className="space-y-4">
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
              <MetaRow
                label="Filename"
                value={<span className="font-mono text-fg">{meta.filename}</span>}
              />
              <MetaRow label="Product" value={meta.product ?? "—"} />
              <MetaRow label="Vendor" value={meta.vendor ?? "—"} />
              <MetaRow
                label="KB match"
                value={
                  analysis.signals.expected_path_match
                    ? "Canonical path"
                    : "Filename only"
                }
              />
            </div>
            {meta.description && (
              <p className="text-sm leading-relaxed text-muted">{meta.description}</p>
            )}
            <div className="grid gap-4 md:grid-cols-2">
              <div>
                <p className="text-xs uppercase tracking-wide text-faint">
                  Canonical paths
                </p>
                <ul className="mt-1 max-h-36 space-y-1 overflow-y-auto font-mono text-xs text-fg-secondary">
                  {meta.canonical_paths.map((item) => (
                    <li key={item} className="break-all">
                      {item}
                    </li>
                  ))}
                </ul>
              </div>
              {meta.known_misuse_notes ? (
                <div>
                  <p className="text-xs uppercase tracking-wide text-amber-500/80">
                    Known misuse notes
                  </p>
                  <p className="mt-1 text-sm leading-relaxed text-amber-200/80">
                    {meta.known_misuse_notes}
                  </p>
                </div>
              ) : (
                <div>
                  <p className="text-xs uppercase tracking-wide text-faint">
                    Known misuse notes
                  </p>
                  <p className="mt-1 text-sm text-faint">None recorded for this entry.</p>
                </div>
              )}
            </div>
          </div>
        ) : (
          <p className="text-sm text-muted">
            No executable KB / xCyclopedia entry matched this filename. Path heuristics and
            reputation (if any) drive the verdict.
          </p>
        )}
      </Card>
    </div>
  );
}
