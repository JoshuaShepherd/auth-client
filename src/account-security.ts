export type AccountSecurityUrlOptions = {
  brokerUrl: string;
  /** Absolute HTTPS URL on the tenant — broker validates origin against registered clients. */
  returnTo: string;
};

/**
 * Build the broker credential-management URL for Bundle A “Manage →” links.
 * Query param name is `return_to` (agreed broker ↔ tenant contract).
 */
export function buildAccountSecurityUrl(
  opts: AccountSecurityUrlOptions,
): string {
  const url = new URL("/account/security", opts.brokerUrl);
  url.searchParams.set("return_to", opts.returnTo);
  return url.toString();
}
