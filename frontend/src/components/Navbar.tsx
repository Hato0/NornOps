"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useState } from "react";

import { BrandLockup } from "@/components/Brand";
import { ThemeToggle } from "@/components/ThemeToggle";
import { useAuth } from "@/lib/auth";
import { useEntitlements } from "@/lib/entitlements";

const baseLinks = [
  { href: "/dashboard", label: "Dashboard" },
  { href: "/iocs", label: "IOC Search" },
  { href: "/path-encyclopedia", label: "Path Encyclopedia" },
  { href: "/cases", label: "Cases" },
  { href: "/community", label: "Community" },
];

export function Navbar() {
  const pathname = usePathname();
  const { user, logout } = useAuth();
  const { isCloud } = useEntitlements();
  const [open, setOpen] = useState(false);

  // Pricing / Stripe is cloud-only; self-host is unlimited with operator keys.
  const links = isCloud
    ? [...baseLinks, { href: "/pricing", label: "Pricing" }]
    : baseLinks;

  return (
    <header className="border-b border-edge bg-nav backdrop-blur-md">
      <nav className="mx-auto max-w-6xl px-6">
        <div className="flex h-14 items-center justify-between">
          <div className="flex items-center gap-6">
            <Link href="/dashboard" className="shrink-0 transition hover:opacity-90">
              <BrandLockup
                markClassName="h-7 w-7"
                wordmarkClassName="font-display text-base font-semibold tracking-tight text-fg"
              />
            </Link>
            <ul className="hidden gap-1 md:flex">
              {links.map((link) => (
                <li key={link.href}>
                  <NavItem href={link.href} label={link.label} active={pathname.startsWith(link.href)} />
                </li>
              ))}
            </ul>
          </div>

          <div className="hidden items-center gap-3 text-sm text-muted md:flex">
            <ThemeToggle />
            {user && <span className="max-w-[14rem] truncate">{user.email}</span>}
            <button type="button" onClick={logout} className="rounded-md px-3 py-1.5 hover:text-fg">
              Sign out
            </button>
          </div>

          <div className="flex items-center gap-2 md:hidden">
            <ThemeToggle />
            <button
              type="button"
              onClick={() => setOpen((v) => !v)}
              aria-label="Toggle navigation"
              aria-expanded={open}
              className="rounded-md px-2 py-1.5 text-fg-secondary hover:text-fg"
            >
              {open ? "✕" : "☰"}
            </button>
          </div>
        </div>

        {open && (
          <div className="space-y-1 border-t border-edge py-3 md:hidden">
            {links.map((link) => (
              <NavItem
                key={link.href}
                href={link.href}
                label={link.label}
                active={pathname.startsWith(link.href)}
                block
                onClick={() => setOpen(false)}
              />
            ))}
            <div className="flex items-center justify-between border-t border-edge pt-3 text-sm text-muted">
              {user && <span className="px-3">{user.email}</span>}
              <button type="button" onClick={logout} className="rounded-md px-3 py-1.5 hover:text-fg">
                Sign out
              </button>
            </div>
          </div>
        )}
      </nav>
    </header>
  );
}

function NavItem({
  href,
  label,
  active,
  block = false,
  onClick,
}: {
  href: string;
  label: string;
  active: boolean;
  block?: boolean;
  onClick?: () => void;
}) {
  return (
    <Link
      href={href}
      onClick={onClick}
      className={`rounded-md px-3 py-1.5 text-sm transition ${block ? "block" : ""} ${
        active ? "bg-elevated text-fg" : "text-muted hover:text-fg"
      }`}
    >
      {label}
    </Link>
  );
}
