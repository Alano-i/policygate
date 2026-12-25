interface BrandLogoProps {
  size?: number;
  className?: string;
  variant?: "default" | "dashboard";
}

export function BrandLogo({ size, className = "", variant = "default" }: BrandLogoProps) {
  if (variant === "dashboard") {
    return (
      <svg
        className={className || undefined}
        viewBox="17 12 94 104"
        width={size}
        height={size}
        aria-hidden="true"
      >
        <path fill="currentColor" d="M64 17 104 32v27c0 23-14 40-40 52C38 99 24 82 24 59V32z" />
        <path fill="var(--pgd-logo)" d="M64 29 93 40v19c0 17-10 30-29 40-19-10-29-23-29-40V40z" />
        <path fill="var(--pgd-arch)" d="M46 74V56a18 18 0 0 1 36 0v18H71V56a7 7 0 0 0-14 0v18z" />
        <circle fill="var(--pgd-mint)" cx="64" cy="83" r="6" />
      </svg>
    );
  }

  const resolvedSize = size ?? 22;
  return (
    <svg
      className={`shrink-0 inline-block align-middle ${className}`.trim()}
      viewBox="17 12 94 104"
      width={resolvedSize}
      height={resolvedSize}
      aria-hidden="true"
    >
      <path
        className="fill-[var(--accent)]"
        d="M64 17 104 32v27c0 23-14 40-40 52C38 99 24 82 24 59V32z"
      />
      <path
        className="fill-[#ffffff] [[data-theme=dark]_&]:fill-[#111824]"
        d="M64 29 93 40v19c0 17-10 30-29 40-19-10-29-23-29-40V40z"
      />
      <path
        className="fill-[#1157d4] [[data-theme=dark]_&]:fill-[#ffffff]"
        d="M46 74V56a18 18 0 0 1 36 0v18H71V56a7 7 0 0 0-14 0v18z"
      />
      <circle
        className="fill-[#008263] [[data-theme=dark]_&]:fill-[#59deb4]"
        cx="64"
        cy="83"
        r="6"
      />
    </svg>
  );
}
