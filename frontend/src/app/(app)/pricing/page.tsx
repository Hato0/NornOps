"use client";

import { useEffect, useState } from "react";
import { useRouter, useSearchParams } from "next/navigation";

import { Button } from "@/components/Button";
import { PageContainer } from "@/components/PageContainer";
import { useAuth } from "@/lib/auth";
import { useEntitlements } from "@/lib/entitlements";
import {
  createBillingCheckout,
  createBillingPortal,
  listBillingPlans,
  type BillingPlan,
  type BillingPlans,
} from "@/lib/api";

export default function PricingPage() {
  const router = useRouter();
  const { token } = useAuth();
  const { entitlements, refresh } = useEntitlements();
  const searchParams = useSearchParams();
  const [data, setData] = useState<BillingPlans | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busyPlan, setBusyPlan] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    if (searchParams.get("ok") === "1") {
      setNotice("Subscription updated. Quotas refresh within a minute after Stripe confirms.");
      void refresh();
    }
  }, [searchParams, refresh]);

  useEffect(() => {
    if (!token) return;
    let cancelled = false;
    listBillingPlans(token)
      .then((plans) => {
        if (cancelled) return;
        // Self-host has no Stripe surface — do not show cloud marketing tiers.
        if (plans.edition === "self_hosted") {
          router.replace("/dashboard");
          return;
        }
        setData(plans);
      })
      .catch((err) => {
        if (!cancelled) setError(err instanceof Error ? err.message : "Failed to load plans.");
      });
    return () => {
      cancelled = true;
    };
  }, [token, router]);

  const currentPlan = data?.current_plan ?? entitlements?.plan ?? null;
  const checkoutEnabled = Boolean(data?.checkout_enabled);

  async function startCheckout(plan: BillingPlan) {
    if (!token) return;
    if (plan.id !== "starter" && plan.id !== "pro") return;
    setBusyPlan(plan.id);
    setError(null);
    try {
      const origin = window.location.origin;
      const { url } = await createBillingCheckout(
        {
          plan: plan.id,
          success_url: `${origin}/pricing?ok=1`,
          cancel_url: `${origin}/pricing`,
        },
        token,
      );
      if (typeof url !== "string" || !url.startsWith("https://")) {
        throw new Error("Checkout did not return a valid Stripe URL. Check Stripe env keys/prices.");
      }
      window.location.assign(url);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Checkout failed.");
      setBusyPlan(null);
    }
  }

  async function openPortal() {
    if (!token) return;
    setBusyPlan("portal");
    setError(null);
    try {
      const { url } = await createBillingPortal(
        {
          return_url: `${window.location.origin}/pricing`,
        },
        token,
      );
      if (typeof url !== "string" || !url.startsWith("https://")) {
        throw new Error("Billing portal did not return a valid Stripe URL.");
      }
      window.location.assign(url);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not open billing portal.");
      setBusyPlan(null);
    }
  }

  return (
    <PageContainer
      title="Pricing"
      description="NornOps Cloud — free taste, then Starter or Pro for production quotas."
      actions={
        checkoutEnabled && currentPlan && currentPlan !== "free" ? (
          <Button type="button" onClick={() => void openPortal()} disabled={busyPlan === "portal"}>
            {busyPlan === "portal" ? "Opening…" : "Manage billing"}
          </Button>
        ) : undefined
      }
    >
      {notice && (
        <p className="rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-sm text-emerald-200">
          {notice}
        </p>
      )}
      {error && (
        <p className="rounded-md border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-sm text-rose-300">
          {error}
        </p>
      )}

      {!data ? (
        <p className="text-sm text-faint">Loading plans…</p>
      ) : (
        <div className="grid gap-4 lg:grid-cols-3">
          {data.plans.map((plan) => {
            const isCurrent = currentPlan === plan.id;
            return (
              <article
                key={plan.id}
                className={`flex flex-col rounded-xl border p-5 ${
                  plan.highlighted
                    ? "border-accent/50 bg-accent/5"
                    : "border-edge bg-panel"
                }`}
              >
                <div className="flex items-baseline justify-between gap-2">
                  <h2 className="font-display text-lg font-semibold text-fg">{plan.name}</h2>
                  <span className="text-sm font-medium text-fg-secondary">{plan.price_label}</span>
                </div>
                <p className="mt-2 text-sm text-muted">{plan.blurb}</p>
                <ul className="mt-4 space-y-1.5 text-sm text-fg-secondary">
                  {plan.meters.map((meter) => (
                    <li key={meter.id}>
                      {meter.label}:{" "}
                      <span className="text-fg">
                        {meter.daily_limit === 0
                          ? "not included"
                          : meter.daily_limit == null
                            ? "unlimited"
                            : meter.daily_limit.toLocaleString()}
                      </span>
                    </li>
                  ))}
                </ul>
                <ul className="mt-4 flex-1 space-y-1.5 text-sm text-fg-secondary">
                  {plan.features.map((feature) => (
                    <li key={feature} className="flex gap-2">
                      <span className="text-accent" aria-hidden>
                        ·
                      </span>
                      <span>{feature}</span>
                    </li>
                  ))}
                </ul>
                <div className="mt-6">
                  {isCurrent ? (
                    <p className="text-center text-sm font-medium text-accent">Current plan</p>
                  ) : plan.id === "free" ? (
                    <p className="text-center text-sm text-faint">Included at signup</p>
                  ) : checkoutEnabled ? (
                    <Button
                      type="button"
                      className="w-full"
                      disabled={busyPlan != null || !token}
                      onClick={() => void startCheckout(plan)}
                    >
                      {busyPlan === plan.id ? "Redirecting…" : `Upgrade to ${plan.name}`}
                    </Button>
                  ) : (
                    <p className="text-center text-sm text-faint">
                      {data.edition === "self_hosted"
                        ? "Cloud checkout unavailable on self-host"
                        : "Billing not configured yet"}
                    </p>
                  )}
                </div>
              </article>
            );
          })}
        </div>
      )}
    </PageContainer>
  );
}
