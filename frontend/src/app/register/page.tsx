"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";

import { BrandLockup } from "@/components/Brand";
import { Button } from "@/components/Button";
import { TextField } from "@/components/TextField";
import { ThemeToggle } from "@/components/ThemeToggle";
import { register } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { validateEmail, validatePassword, validateRequired } from "@/lib/validation";

export default function RegisterPage() {
  const router = useRouter();
  const { login } = useAuth();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [organization, setOrganization] = useState("");
  const [fieldErrors, setFieldErrors] = useState<{
    organization?: string | null;
    email?: string | null;
    password?: string | null;
  }>({});
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);

    const errors = {
      organization: validateRequired(organization, "Organization name"),
      email: validateEmail(email),
      password: validatePassword(password),
    };
    setFieldErrors(errors);
    if (errors.organization || errors.email || errors.password) return;

    setSubmitting(true);
    try {
      await register(email, password, organization);
      await login(email, password);
      router.push("/dashboard");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Registration failed");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <main className="relative flex min-h-screen items-center justify-center px-4 py-10">
      <div className="absolute right-4 top-4">
        <ThemeToggle />
      </div>
      <form
        onSubmit={onSubmit}
        noValidate
        className="w-full max-w-sm space-y-5 rounded-2xl border border-edge bg-panel-strong/80 p-8 shadow-[0_0_60px_-30px_rgba(45,212,191,0.35)]"
      >
        <div className="space-y-3">
          <BrandLockup />
          <div>
            <h1 className="font-display text-xl font-semibold tracking-tight">Create account</h1>
            <p className="text-sm text-muted">Set up your organization on NornOps</p>
          </div>
        </div>

        <TextField id="organization" label="Organization name" value={organization} error={fieldErrors.organization} onChange={(e) => setOrganization(e.target.value)} />
        <TextField id="email" label="Email" type="email" autoComplete="email" value={email} error={fieldErrors.email} onChange={(e) => setEmail(e.target.value)} />
        <TextField id="password" label="Password" type="password" autoComplete="new-password" value={password} error={fieldErrors.password} onChange={(e) => setPassword(e.target.value)} />

        {error && <p className="text-sm text-red-400">{error}</p>}

        <Button type="submit" className="w-full" disabled={submitting}>
          {submitting ? "Creating…" : "Create account"}
        </Button>

        <p className="text-center text-sm text-muted">
          Already have an account?{" "}
          <Link href="/login" className="text-accent hover:underline">
            Sign in
          </Link>
        </p>
      </form>
    </main>
  );
}
