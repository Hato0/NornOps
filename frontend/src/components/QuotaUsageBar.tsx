"use client";

import Link from "next/link";

import { useEntitlements } from "@/lib/entitlements";

const METER_LABELS: Record<string, string> = {
  enrich: "Enrich",
  ai: "AI",
  path: "Path",
};

/** Shows daily meter usage when limits exist (cloud). Warns near / at exhaustion. */
export function QuotaUsageBar() {
  const { entitlements, isCloud, showUpgradeHint } = useEntitlements();
  if (!isCloud || !entitlements) return null;

  const meters = Object.entries(entitlements.meters).filter(
    ([, usage]) => usage.limit != null && usage.limit > 0,
  );
  if (meters.length === 0 && !showUpgradeHint) return null;

  const exhausted = meters.filter(([, u]) => u.limit != null && u.used >= u.limit);
  const near = meters.filter(
    ([, u]) => u.limit != null && u.limit > 0 && u.used / u.limit >= 0.8 && u.used < u.limit,
  );

  return (
    <div className="rounded-xl border border-edge bg-panel px-4 py-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <p className="text-xs font-semibold uppercase tracking-wide text-faint">
            Plan · {entitlements.plan}
          </p>
          {exhausted.length > 0 && (
            <p className="mt-1 text-sm text-rose-300">
              Daily quota exhausted for {exhausted.map(([id]) => METER_LABELS[id] ?? id).join(", ")}.
              Resets at UTC midnight
              {showUpgradeHint ? (
                <>
                  {" "}
                  — <Link href="/pricing" className="underline-offset-2 hover:underline">upgrade</Link>
                </>
              ) : null}
              .
            </p>
          )}
          {exhausted.length === 0 && near.length > 0 && (
            <p className="mt-1 text-sm text-amber-200/90">
              Approaching daily limit for {near.map(([id]) => METER_LABELS[id] ?? id).join(", ")}.
            </p>
          )}
        </div>
        {showUpgradeHint && (
          <Link
            href="/pricing"
            className="rounded-md border border-accent/40 px-3 py-1.5 text-sm text-accent transition hover:border-accent"
          >
            Upgrade
          </Link>
        )}
      </div>
      {meters.length > 0 && (
        <ul className="mt-3 flex flex-wrap gap-4 text-sm text-fg-secondary">
          {meters.map(([id, usage]) => {
            const limit = usage.limit ?? 0;
            const pct = limit > 0 ? Math.min(100, Math.round((usage.used / limit) * 100)) : 0;
            return (
              <li key={id} className="min-w-[8rem]">
                <div className="flex justify-between text-xs text-faint">
                  <span>{METER_LABELS[id] ?? id}</span>
                  <span>
                    {usage.used}/{limit}
                  </span>
                </div>
                <div className="mt-1 h-1.5 overflow-hidden rounded-full bg-elevated">
                  <div
                    className={`h-full rounded-full ${
                      pct >= 100 ? "bg-rose-400" : pct >= 80 ? "bg-amber-400" : "bg-accent"
                    }`}
                    style={{ width: `${pct}%` }}
                  />
                </div>
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}
