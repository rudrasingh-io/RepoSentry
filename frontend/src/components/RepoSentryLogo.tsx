import React from "react";

interface RepoSentryLogoProps {
  className?: string;
}

/** Concept B — Hex-Vault Split geometric vector mark. */
export const RepoSentryLogo: React.FC<RepoSentryLogoProps> = ({ className = "h-7 w-7" }) => (
  <svg
    viewBox="0 0 32 32"
    fill="none"
    xmlns="http://www.w3.org/2000/svg"
    className={className}
    aria-hidden="true"
  >
    <path
      d="M16 2.5L27.5 9.1V13.8L22.5 16.7V11.8L16 8.1L12.6 10.1L8.3 7.6L16 2.5Z"
      fill="currentColor"
    />
    <path
      d="M4.5 10.9L9.5 13.8V20.2L16 23.9L19.4 21.9L23.7 24.4L16 29.5L4.5 22.9V10.9Z"
      fill="currentColor"
    />
    <path
      d="M27.5 16.5V22.9L25.4 24.1L21.1 21.6L22.5 20.8V19.4L27.5 16.5Z"
      fill="#0F766E"
    />
  </svg>
);
