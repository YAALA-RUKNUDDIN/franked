export function FrankedMark({ size = 34 }: { size?: number }) {
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 48 48"
      width={size}
      height={size}
      aria-hidden="true"
    >
      <path d="M6 6H16V42H6Z" fill="#161822" />
      <path d="M16 6H42L36 15H16Z" fill="#161822" />
      <path d="M16 20H38L32 29H16Z" fill="#161822" />
      <path d="M22 33H42V42H22Z" fill="#C93B22" />
    </svg>
  );
}
