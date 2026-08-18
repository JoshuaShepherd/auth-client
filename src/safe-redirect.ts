/**
 * Restrict post-auth navigation to same-origin relative paths.
 * Used for `next` / `redirect` / `returnTo` (OAuth callback, sign-in return).
 * Zero app-deps so this package stays publishable.
 * Keep in sync with src/lib/auth/safe-redirect.ts.
 */
const SAFE_ORIGIN = "https://safe.invalid";

export function safeRelativeReturnPath(
  value: string | null | undefined,
  fallback = "/",
): string {
  if (value == null || value === "") return fallback;
  let decoded: string;
  try {
    decoded = decodeURIComponent(value);
  } catch {
    return fallback;
  }
  const t = decoded.trim().replace(/\\/g, "/");
  if (t.toLowerCase().startsWith("javascript:")) return fallback;
  if (!t.startsWith("/") || t.startsWith("//")) return fallback;
  if (t.startsWith("/auth/callback")) return fallback;
  try {
    const resolved = new URL(t, SAFE_ORIGIN);
    if (resolved.origin !== SAFE_ORIGIN) return fallback;
    if (resolved.protocol !== "https:") return fallback;
    const path = `${resolved.pathname}${resolved.search}${resolved.hash}`;
    if (!path.startsWith("/") || path.startsWith("//")) return fallback;
    return path;
  } catch {
    return fallback;
  }
}
