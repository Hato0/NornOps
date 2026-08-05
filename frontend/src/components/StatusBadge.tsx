import type { CaseStatus } from "@/lib/api";

const STATUS_STYLES: Record<CaseStatus, string> = {
  open: "bg-accent/15 text-accent ring-accent/30",
  closed: "bg-elevated text-muted ring-edge",
};

export function StatusBadge({ status }: { status: CaseStatus }) {
  return (
    <span
      className={`inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-medium capitalize ring-1 ring-inset ${STATUS_STYLES[status]}`}
    >
      {status}
    </span>
  );
}
