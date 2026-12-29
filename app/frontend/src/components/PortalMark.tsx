import { useId } from "react";

interface PortalMarkProps {
  connected: boolean;
  size?: number;
  className?: string;
}

/**
 * Brand squircle badge matching app-icon.svg: obsidian surface with crisp inner rim,
 * portal brackets, and a luminous terracotta bridge beam when connected (or quiet dot on standby).
 */
export function PortalMark({ connected, size = 26, className = "" }: PortalMarkProps) {
  const uid = useId();
  const bgId = `cgw-bg-${uid}`;
  const rimId = `cgw-rim-${uid}`;
  const beamId = `cgw-beam-${uid}`;

  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 44 44"
      fill="none"
      aria-hidden="true"
      className={`shrink-0 ${className}`}
    >
      <defs>
        <linearGradient id={bgId} x1="22" y1="2" x2="22" y2="42" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#272B34" />
          <stop offset="100%" stopColor="#121419" />
        </linearGradient>
        <linearGradient id={rimId} x1="22" y1="2" x2="22" y2="42" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#FFFFFF" stopOpacity="0.22" />
          <stop offset="100%" stopColor="#FFFFFF" stopOpacity="0.05" />
        </linearGradient>
        <linearGradient id={beamId} x1="14" y1="22" x2="30" y2="22" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#EE8D66" />
          <stop offset="50%" stopColor="#E1724A" />
          <stop offset="100%" stopColor="#EE8D66" />
        </linearGradient>
      </defs>

      <rect x="1.5" y="1.5" width="41" height="41" rx="10" fill={`url(#${bgId})`} />
      <rect x="2" y="2" width="40" height="40" rx="9.5" stroke={`url(#${rimId})`} strokeWidth="1" />

      <path
        d="M19.2 14.2H17.2C12.892 14.2 9.4 17.692 9.4 22C9.4 26.308 12.892 29.8 17.2 29.8H19.2"
        stroke="#F3F4F6"
        strokeWidth="3.1"
        strokeLinecap="round"
        strokeLinejoin="round"
        className={`tactile-transition ${connected ? "opacity-95" : "opacity-65"}`}
      />
      <path
        d="M24.8 14.2H26.8C31.108 14.2 34.6 17.692 34.6 22C34.6 26.308 31.108 29.8 26.8 29.8H24.8"
        stroke="#F3F4F6"
        strokeWidth="3.1"
        strokeLinecap="round"
        strokeLinejoin="round"
        className={`tactile-transition ${connected ? "opacity-95" : "opacity-65"}`}
      />

      <rect
        x="14.2"
        y="20.2"
        width="15.6"
        height="3.6"
        rx="1.8"
        fill={`url(#${beamId})`}
        style={{ transformOrigin: "22px 22px" }}
        className={`tactile-transition ${
          connected ? "opacity-100 scale-x-100" : "opacity-0 scale-x-50"
        }`}
      />
      <circle
        cx="22"
        cy="22"
        r="2.2"
        fill="#E8845D"
        style={{ transformOrigin: "22px 22px" }}
        className={`tactile-transition ${
          connected ? "opacity-0 scale-50" : "opacity-60 scale-100"
        }`}
      />
    </svg>
  );
}
