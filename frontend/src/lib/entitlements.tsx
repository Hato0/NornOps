"use client";

import {
  createContext,
  useContext,
  useEffect,
  useState,
  type ReactNode,
} from "react";

import { getOrgEntitlements, type Entitlements } from "@/lib/api";
import { useAuth } from "@/lib/auth";

type EntitlementsContextValue = {
  entitlements: Entitlements | null;
  loading: boolean;
  refresh: () => Promise<void>;
  hasFeature: (feature: string) => boolean;
  isCloud: boolean;
  showUpgradeHint: boolean;
};

const EntitlementsContext = createContext<EntitlementsContextValue | null>(null);

export function EntitlementsProvider({ children }: { children: ReactNode }) {
  const { token, user } = useAuth();
  const orgId = user?.memberships[0]?.organization_id ?? null;
  const [entitlements, setEntitlements] = useState<Entitlements | null>(null);
  const [loading, setLoading] = useState(true);

  async function refresh() {
    if (!token || orgId == null) {
      setEntitlements(null);
      setLoading(false);
      return;
    }
    setLoading(true);
    try {
      setEntitlements(await getOrgEntitlements(orgId, token));
    } catch {
      setEntitlements(null);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void refresh();
    // eslint-disable-next-line react-hooks/exhaustive-deps -- reload when auth org changes
  }, [token, orgId]);

  const isCloud =
    entitlements?.edition === "cloud" ||
    process.env.NEXT_PUBLIC_NORNOPS_EDITION === "cloud";

  const value: EntitlementsContextValue = {
    entitlements,
    loading,
    refresh,
    hasFeature: (feature) => entitlements?.features[feature] !== false,
    isCloud,
    showUpgradeHint: Boolean(isCloud && entitlements?.upgrade_available),
  };

  return (
    <EntitlementsContext.Provider value={value}>{children}</EntitlementsContext.Provider>
  );
}

export function useEntitlements() {
  const ctx = useContext(EntitlementsContext);
  if (!ctx) throw new Error("useEntitlements must be used within EntitlementsProvider");
  return ctx;
}
