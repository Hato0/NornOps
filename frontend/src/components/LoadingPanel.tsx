"use client";

import { useEffect, useState } from "react";

type Props = {
  title?: string;
  messages?: string[];
  className?: string;
};

const DEFAULT_MESSAGES = [
  "Querying threat intel sources…",
  "Collecting community comments…",
  "Building AI context summary…",
  "Scoring indicator…",
];

export function LoadingPanel({
  title = "Working…",
  messages = DEFAULT_MESSAGES,
  className = "",
}: Props) {
  const [index, setIndex] = useState(0);

  useEffect(() => {
    if (messages.length <= 1) return;
    const timer = window.setInterval(() => {
      setIndex((current) => (current + 1) % messages.length);
    }, 2200);
    return () => window.clearInterval(timer);
  }, [messages]);

  return (
    <div
      role="status"
      aria-live="polite"
      className={`flex flex-col items-center justify-center gap-4 rounded-xl border border-edge bg-panel px-6 py-10 ${className}`}
    >
      <span
        className="h-9 w-9 animate-spin rounded-full border-2 border-edge-strong border-t-accent"
        aria-hidden
      />
      <div className="text-center">
        <p className="text-sm font-medium text-fg">{title}</p>
        <p className="mt-1 text-sm text-faint">{messages[index] ?? messages[0]}</p>
      </div>
    </div>
  );
}
