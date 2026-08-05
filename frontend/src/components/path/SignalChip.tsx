type Props = {
  label: string;
  active: boolean;
  /** When active, use a positive (green) tone instead of caution (amber). */
  positive?: boolean;
  /** When active, use a danger (rose) tone. */
  danger?: boolean;
};

export function SignalChip({ label, active, positive = false, danger = false }: Props) {
  const tone = !active
    ? "bg-elevated/60 text-faint ring-edge-strong"
    : danger
      ? "bg-rose-500/10 text-rose-300 ring-rose-500/30"
      : positive
        ? "bg-emerald-500/10 text-emerald-300 ring-emerald-500/30"
        : "bg-amber-500/10 text-amber-300 ring-amber-500/30";

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md px-2 py-1 text-xs ring-1 ring-inset ${tone}`}
    >
      <span aria-hidden>{active ? "●" : "○"}</span>
      {label}
    </span>
  );
}
