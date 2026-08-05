import { type ReactNode } from "react";

type Props = {
  title: string;
  description?: string;
  children?: ReactNode;
};

export function EmptyState({ title, description, children }: Props) {
  return (
    <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-edge bg-panel-strong/30 px-6 py-16 text-center">
      <p className="text-sm font-medium text-fg-secondary">{title}</p>
      {description && <p className="mt-1 max-w-sm text-sm text-faint">{description}</p>}
      {children && <div className="mt-4">{children}</div>}
    </div>
  );
}
