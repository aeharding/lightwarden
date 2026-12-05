export function FeatherVaultLogo({ size = 32, className = "" }: { size?: number; className?: string }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 64 64"
      fill="none"
      className={`lw-logo ${className}`}
      aria-hidden="true"
    >
      <rect width="64" height="64" rx="15" className="lw-brand-tile" />
      <path
        fill="#ffffff"
        fillRule="evenodd"
        clipRule="evenodd"
        d="M31.6 12.2 L16.2 16.4 C14.9 16.8 14 18 14 19.4 V29.6 C14 41.8 21.8 49.5 31.1 53.5 C31.7 53.8 32.3 53.8 32.9 53.5 C42.2 49.5 48.2 41.9 49.6 32.2 C49.8 30.8 48.7 30.4 47.4 30.6 L42.8 31.2 C47.8 29.4 51.6 26.7 53.2 22.8 C53.8 21.4 52.8 20.6 51.4 21.1 C48.4 22.2 45.6 22.7 42.2 22.9 C48.8 20.8 54.0 17.3 55.6 11.7 C56.0 10.3 54.9 9.7 53.6 10.3 C48.4 12.7 43.2 12.2 31.6 12.2 Z M32 23.0 A5.0 5.0 0 1 0 32 33.0 A5.0 5.0 0 1 0 32 23.0 Z"
      />
      <path
        className="lw-brand-tile"
        d="M29.6 30.6 H34.4 L36.1 39.8 C36.2 40.5 35.7 41.2 34.9 41.2 H29.1 C28.3 41.2 27.8 40.5 27.9 39.8 Z"
      />
    </svg>
  );
}
