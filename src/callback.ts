import { PKCE_COOKIE } from './signin';
import { safeRelativeReturnPath } from './safe-redirect';

/** Exact @supabase/ssr cookie name for project vhaiiiykcukrlyvwlgip */
export const SUPABASE_AUTH_COOKIE = 'sb-vhaiiiykcukrlyvwlgip-auth-token';

export type CallbackConfig = {
  brokerUrl: string;
  clientId: string;
  clientSecret: string;
  redirectUri: string;
};

type CookieStore = {
  get: (name: string) => { value: string } | undefined;
  set: (name: string, value: string, options?: Record<string, unknown>) => void;
};

export function createCallbackHandler(cfg: CallbackConfig) {
  return async function handler(req: Request, cookies: CookieStore) {
    const url = new URL(req.url);
    const code = url.searchParams.get('code');
    const state = url.searchParams.get('state');
    const err = url.searchParams.get('error');

    if (err === 'login_required') {
      return Response.redirect(new URL('/', req.url), 302);
    }

    const raw = cookies.get(PKCE_COOKIE)?.value;
    if (!raw || !code || !state) {
      return new Response('Bad request', { status: 400 });
    }
    let stored: { verifier: string; state: string; returnTo: string };
    try {
      stored = JSON.parse(decodeURIComponent(raw));
    } catch {
      return new Response('Bad request', { status: 400 });
    }
    if (stored.state !== state) {
      return new Response('Invalid state', { status: 400 });
    }

    const tokenRes = await fetch(new URL('/token', cfg.brokerUrl), {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        grant_type: 'authorization_code',
        code,
        client_id: cfg.clientId,
        client_secret: cfg.clientSecret,
        code_verifier: stored.verifier,
        redirect_uri: cfg.redirectUri,
      }),
    });
    if (!tokenRes.ok) {
      return new Response('Token exchange failed', { status: 400 });
    }
    const tokens = await tokenRes.json();

    // Match @supabase/ssr session cookie JSON shape
    const sessionValue = JSON.stringify({
      access_token: tokens.access_token,
      refresh_token: tokens.refresh_token,
      expires_in: tokens.expires_in,
      token_type: tokens.token_type ?? 'bearer',
      user: tokens.user,
      expires_at: Math.floor(Date.now() / 1000) + (tokens.expires_in ?? 3600),
    });

    cookies.set(SUPABASE_AUTH_COOKIE, sessionValue, {
      path: '/',
      sameSite: 'lax',
      secure: true,
      httpOnly: false,
      maxAge: 400 * 24 * 60 * 60,
    });
    cookies.set(PKCE_COOKIE, '', { path: '/', maxAge: 0 });

    const dest = safeRelativeReturnPath(
      stored.returnTo,
      '/',
      new URL(req.url).origin
    );
    return Response.redirect(new URL(dest, req.url), 302);
  };
}
