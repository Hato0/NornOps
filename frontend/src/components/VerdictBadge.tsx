const VERDICT_STYLES: Record<string, string> = {
  clean: "bg-emerald-500/15 text-emerald-300 ring-emerald-500/30",
  harmless: "bg-emerald-500/15 text-emerald-300 ring-emerald-500/30",
  likely_legit: "bg-emerald-500/15 text-emerald-300 ring-emerald-500/30",
  suspicious: "bg-amber-500/15 text-amber-300 ring-amber-500/30",
  malicious: "bg-rose-500/15 text-rose-300 ring-rose-500/30",
  high_risk: "bg-rose-500/15 text-rose-300 ring-rose-500/30",
  unknown: "bg-elevated text-muted ring-edge",
  invalid: "bg-elevated text-muted ring-edge",
};

const VERDICT_LABELS: Record<string, string> = {
  likely_legit: "Likely legit",
  high_risk: "High risk",
  harmless: "Harmless",
};

export function VerdictBadge({ label }: { label: string }) {
  const style = VERDICT_STYLES[label] ?? VERDICT_STYLES.invalid;
  const text = VERDICT_LABELS[label] ?? label.replaceAll("_", " ");
  return (
    <span
      className={`inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-medium capitalize ring-1 ring-inset ${style}`}
    >
      {text}
    </span>
  );
}
