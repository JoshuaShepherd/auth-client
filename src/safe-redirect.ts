/**
 * Restrict post-auth navigation to same-origin relative paths.
 * Used for `next` / `redirect` / `returnTo` (OAuth callback, sign-in, signup email link).
 *
 * Isomorphic — no app `@/` imports. Safe for browser and Node.
 */

/** Dummy origin for URL parsing when the caller does not pass a real one. */
export const DEFAULT_SAFE_REDIRECT_ORIGIN = 'https://safe-redirect.invalid';

const MAX_DECODE_PASSES = 5;

function fullyDecode(value: string): string | null {
  let decoded = value;
  for (let i = 0; i < MAX_DECODE_PASSES; i++) {
    try {
      const next = decodeURIComponent(decoded);
      if (next === decoded) return decoded;
      decoded = next;
    } catch {
      return null;
    }
  }
  return decoded;
}

/**
 * @param value - User-controlled redirect / return path
 * @param fallback - Returned when value is missing or unsafe (default `/`)
 * @param origin - Deployment origin used for same-origin checks (default dummy)
 */
export function safeRelativeReturnPath(
  value: string | null | undefined,
  fallback = '/',
  origin: string = DEFAULT_SAFE_REDIRECT_ORIGIN
): string {
  if (value == null || value === '') return fallback;

  const decoded = fullyDecode(value);
  if (decoded == null) return fallback;

  const t = decoded.trim();
  if (!t) return fallback;

  // Control chars / header injection
  if (/[\u0000-\u001f\u007f]/.test(t)) return fallback;

  // Backslashes normalize to `/` in some browsers (`/\host` → `//host`)
  if (t.includes('\\')) return fallback;

  const lower = t.toLowerCase();
  if (
    lower.startsWith('javascript:') ||
    lower.startsWith('data:') ||
    lower.startsWith('vbscript:')
  ) {
    return fallback;
  }

  // Must be a path-absolute relative URL
  if (!t.startsWith('/') || t.startsWith('//')) return fallback;

  // Avoid redirect loops into the OAuth callback itself
  if (t.startsWith('/auth/callback')) return fallback;

  try {
    const base = new URL(origin);
    const resolved = new URL(t, base);
    if (resolved.origin !== base.origin) return fallback;
    return `${resolved.pathname}${resolved.search}${resolved.hash}`;
  } catch {
    return fallback;
  }
}
