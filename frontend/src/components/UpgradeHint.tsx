"use client";

import Link from "next/link";

import { useEntitlements } from "@/lib/entitlements";

/** Soft upgrade strip — only when cloud edition reports upgrade_available. */
export function UpgradeHint({ feature }: { feature?: string }) {
  const { showUpgradeHint, entitlements } = useEntitlements();
  if (!showUpgradeHint) return null;

  const plan = entitlements?.plan ?? "free";
  return (
    <p className="rounded-md border border-accent/30 bg-accent/5 px-3 py-2 text-sm text-fg-secondary">
      You&apos;re on the <span className="font-medium text-fg">{plan}</span> plan
      {feature ? ` — ${feature} needs a higher tier` : ""}.{" "}
      <Link href="/pricing" className="font-medium text-accent underline-offset-2 hover:underline">
        View pricing
      </Link>
    </p>
  );
}
