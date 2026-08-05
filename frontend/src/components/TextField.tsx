import { type InputHTMLAttributes } from "react";

type Props = InputHTMLAttributes<HTMLInputElement> & { label: string; error?: string | null };

export function TextField({ label, id, error, className = "", ...props }: Props) {
  return (
    <label htmlFor={id} className="block space-y-1">
      <span className="text-sm text-fg-secondary">{label}</span>
      <input
        id={id}
        aria-invalid={error ? true : undefined}
        className={`w-full rounded-md border bg-panel-strong px-3 py-2 text-sm text-fg placeholder:text-faint focus:outline-none focus:ring-1 ${
          error
            ? "border-red-500 focus:border-red-500 focus:ring-red-500"
            : "border-edge-strong focus:border-accent focus:ring-accent"
        } ${className}`}
        {...props}
      />
      {error && <span className="text-xs text-red-400">{error}</span>}
    </label>
  );
}
