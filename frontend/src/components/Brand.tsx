type BrandMarkProps = {
  className?: string;
  title?: string;
};

/** Three-thread Norn mark — fate lines woven into an abstract N. */
export function BrandMark({ className = "h-8 w-8", title = "NornOps" }: BrandMarkProps) {
  return (
    <svg
      viewBox="0 0 40 40"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      role="img"
      aria-label={title}
    >
      <title>{title}</title>
      <rect width="40" height="40" rx="10" fill="url(#norn-bg)" />
      <path
        d="M11 29V11h3.2l8.4 12.6V11H29v18h-3.2L17.4 16.4V29H11Z"
        fill="url(#norn-n)"
        opacity="0.92"
      />
      <path
        d="M8.5 14c6.5 1.5 10.5 4.2 13.5 8.8"
        stroke="url(#norn-thread-a)"
        strokeWidth="1.6"
        strokeLinecap="round"
      />
      <path
        d="M9 21.5c7.2 0 12.2 1.8 15.8 6.2"
        stroke="url(#norn-thread-b)"
        strokeWidth="1.5"
        strokeLinecap="round"
      />
      <path
        d="M12 8.8c4.8 3.4 8.2 8.6 10.4 15.4"
        stroke="url(#norn-thread-c)"
        strokeWidth="1.4"
        strokeLinecap="round"
        opacity="0.9"
      />
      <defs>
        <linearGradient id="norn-bg" x1="6" y1="4" x2="36" y2="38" gradientUnits="userSpaceOnUse">
          <stop stopColor="#134e4a" />
          <stop offset="1" stopColor="#0f172a" />
        </linearGradient>
        <linearGradient id="norn-n" x1="11" y1="11" x2="29" y2="29" gradientUnits="userSpaceOnUse">
          <stop stopColor="#ecfeff" />
          <stop offset="1" stopColor="#99f6e4" />
        </linearGradient>
        <linearGradient id="norn-thread-a" x1="8" y1="14" x2="24" y2="24" gradientUnits="userSpaceOnUse">
          <stop stopColor="#2dd4bf" />
          <stop offset="1" stopColor="#38bdf8" />
        </linearGradient>
        <linearGradient id="norn-thread-b" x1="9" y1="21" x2="26" y2="28" gradientUnits="userSpaceOnUse">
          <stop stopColor="#22d3ee" />
          <stop offset="1" stopColor="#14b8a6" />
        </linearGradient>
        <linearGradient id="norn-thread-c" x1="12" y1="9" x2="24" y2="24" gradientUnits="userSpaceOnUse">
          <stop stopColor="#5eead4" />
          <stop offset="1" stopColor="#38bdf8" />
        </linearGradient>
      </defs>
    </svg>
  );
}

type BrandLockupProps = {
  className?: string;
  markClassName?: string;
  wordmarkClassName?: string;
  href?: string;
};

export function BrandLockup({
  className = "",
  markClassName = "h-8 w-8",
  wordmarkClassName = "font-display text-lg tracking-tight text-fg",
}: BrandLockupProps) {
  return (
    <span className={`inline-flex items-center gap-2.5 ${className}`}>
      <BrandMark className={markClassName} />
      <span className={wordmarkClassName}>
        Norn<span className="text-accent">Ops</span>
      </span>
    </span>
  );
}
