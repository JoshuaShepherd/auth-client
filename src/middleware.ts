/**
 * Silent SSO middleware factory.
 * Runs prompt=none only on identity-relevant routes (decision 9).
 * Skips crawler UAs — SEO control.
 */

import { safeRelativeReturnPath } from './safe-redirect';

const IDENTITY_PATHS = [
  /^\/account(\/|$)/,
  /^\/dashboard(\/|$)/,
  /^\/courses\/[^/]+\/learn(\/|$)/,
  /^\/checkout(\/|$)/,
  /^\/assessments(\/|$)/,
  /^\/$/,
];

const CRAWLER_UA =
  /googlebot|bingbot|slurp|duckduckbot|baiduspider|yandexbot|facebookexternalhit|twitterbot|linkedinbot|embedly|quora link preview|showyoubot|outbrain|pinterest|applebot|semrushbot|ahrefsbot|mj12bot|dotbot|rogerbot/i;

export type MiddlewareConfig = {
  brokerUrl: string;
  clientId: string;
  redirectUri: string;
  sessionCookieName?: string;
  hasSession?: (req: Request) => boolean | Promise<boolean>;
};

export function createAuthMiddleware(cfg: MiddlewareConfig) {
  const sessionCookie =
    cfg.sessionCookieName ?? 'sb-vhaiiiykcukrlyvwlgip-auth-token';

  return async function middleware(req: Request): Promise<Response | null> {
    const url = new URL(req.url);
    const path = url.pathname;
    const ua = req.headers.get('user-agent') ?? '';

    if (CRAWLER_UA.test(ua)) return null;
    if (!IDENTITY_PATHS.some(re => re.test(path))) return null;

    const cookieHeader = req.headers.get('cookie') ?? '';
    const hasSession =
      (await cfg.hasSession?.(req)) ??
      cookieHeader.includes(`${sessionCookie}=`);
    if (hasSession) return null;

    const signin = new URL('/auth/signin', url.origin);
    signin.searchParams.set('silent', '1');
    // path is from URL.pathname (server-derived); still sanitize before storing as returnTo
    signin.searchParams.set(
      'next',
      safeRelativeReturnPath(path + url.search, '/', url.origin)
    );
    return Response.redirect(signin.toString(), 302);
  };
}

export { IDENTITY_PATHS, CRAWLER_UA };
