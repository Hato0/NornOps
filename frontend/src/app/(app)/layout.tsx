"use client";

import { useRouter } from "next/navigation";
import { useEffect, type ReactNode } from "react";

import { Navbar } from "@/components/Navbar";
import { useAuth } from "@/lib/auth";
import { EntitlementsProvider } from "@/lib/entitlements";
import { IocSearchProvider } from "@/lib/ioc-search-state";

export default function AppLayout({ children }: { children: ReactNode }) {
  const router = useRouter();
  const { token, loading } = useAuth();

  useEffect(() => {
    if (!loading && !token) router.replace("/login");
  }, [loading, token, router]);

  if (loading || !token) {
    return <div className="flex min-h-screen items-center justify-center text-faint">Loading…</div>;
  }

  return (
    <EntitlementsProvider>
      <IocSearchProvider>
        <div className="min-h-screen">
          <Navbar />
          <main className="mx-auto max-w-6xl px-6 py-8">{children}</main>
        </div>
      </IocSearchProvider>
    </EntitlementsProvider>
  );
}
