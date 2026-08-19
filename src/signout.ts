import { createHmac, timingSafeEqual } from 'node:crypto';

export type SignOutMode = 'local' | 'global';

export type SignOutConfig = {
  brokerUrl: string;
  clientId: string;
  postLogoutRedirectUri: string;
};

/** Label for local control: "Sign out of this site." — never bare "Sign out". */
export const LOCAL_SIGNOUT_LABEL = 'Sign out of this site';

export function buildGlobalLogoutUrl(cfg: SignOutConfig): string {
  const url = new URL('/logout', cfg.brokerUrl);
  url.searchParams.set('client_id', cfg.clientId);
  url.searchParams.set('post_logout_redirect_uri', cfg.postLogoutRedirectUri);
  return url.toString();
}

function b64urlToBuffer(input: string): Buffer {
  const padded = input.replace(/-/g, '+').replace(/_/g, '/');
  const pad =
    padded.length % 4 === 0 ? '' : '='.repeat(4 - (padded.length % 4));
  return Buffer.from(padded + pad, 'base64');
}

/**
 * Verify an OIDC-style logout_token (JWT) signed with HS256 using the client secret.
 * Requires `events` claim containing backchannel-logout, and matching `aud` when provided.
 */
export function verifyLogoutToken(
  token: string,
  opts: { clientSecret: string; clientId: string; issuer?: string }
):
  | { ok: true; payload: Record<string, unknown> }
  | { ok: false; reason: string } {
  const parts = token.split('.');
  if (parts.length !== 3) {
    return { ok: false, reason: 'malformed_jwt' };
  }
  const [headerB64, payloadB64, sigB64] = parts as [string, string, string];
  let header: { alg?: string; typ?: string };
  try {
    header = JSON.parse(b64urlToBuffer(headerB64).toString('utf8'));
  } catch {
    return { ok: false, reason: 'bad_header' };
  }
  if (header.alg !== 'HS256') {
    return { ok: false, reason: 'unsupported_alg' };
  }

  const expected = createHmac('sha256', opts.clientSecret)
    .update(`${headerB64}.${payloadB64}`)
    .digest();
  const actual = b64urlToBuffer(sigB64);
  if (expected.length !== actual.length || !timingSafeEqual(expected, actual)) {
    return { ok: false, reason: 'bad_signature' };
  }

  let payload: Record<string, unknown>;
  try {
    payload = JSON.parse(b64urlToBuffer(payloadB64).toString('utf8'));
  } catch {
    return { ok: false, reason: 'bad_payload' };
  }

  const { aud } = payload;
  if (typeof aud === 'string' && aud !== opts.clientId) {
    return { ok: false, reason: 'bad_aud' };
  }
  if (Array.isArray(aud) && !aud.includes(opts.clientId)) {
    return { ok: false, reason: 'bad_aud' };
  }

  if (
    opts.issuer &&
    typeof payload.iss === 'string' &&
    payload.iss !== opts.issuer
  ) {
    return { ok: false, reason: 'bad_iss' };
  }

  const { events } = payload;
  if (
    !events ||
    typeof events !== 'object' ||
    !(
      'http://schemas.openid.net/event/backchannel-logout' in (events as object)
    )
  ) {
    return { ok: false, reason: 'missing_backchannel_event' };
  }

  const { exp } = payload;
  if (typeof exp === 'number' && exp < Math.floor(Date.now() / 1000)) {
    return { ok: false, reason: 'expired' };
  }

  return { ok: true, payload };
}

/**
 * Tenant back-channel logout receiver factory.
 * Clears local Supabase cookies when the broker POSTs after global logout.
 */
export function createBackchannelLogoutHandler(opts: {
  clearSession: () => void | Promise<void>;
  clientSecret: string;
  clientId: string;
  /** Optional issuer (AUTH_BROKER_URL) for iss claim check */
  issuer?: string;
}) {
  return async function handler(req: Request): Promise<Response> {
    if (req.method !== 'POST') {
      return new Response('Method not allowed', { status: 405 });
    }

    const contentType = req.headers.get('content-type') ?? '';
    let logoutToken: string | null = null;

    try {
      if (contentType.includes('application/x-www-form-urlencoded')) {
        const form = await req.formData();
        const v = form.get('logout_token');
        logoutToken = typeof v === 'string' ? v : null;
      } else {
        const body = (await req.json().catch(() => null)) as {
          logout_token?: string;
          logoutToken?: string;
        } | null;
        logoutToken = body?.logout_token ?? body?.logoutToken ?? null;
      }
    } catch {
      return new Response('Bad request', { status: 400 });
    }

    if (!logoutToken || !opts.clientSecret) {
      return new Response('Unauthorized', { status: 401 });
    }

    const verified = verifyLogoutToken(logoutToken, {
      clientSecret: opts.clientSecret,
      clientId: opts.clientId,
      issuer: opts.issuer,
    });
    if (!verified.ok) {
      return new Response('Unauthorized', { status: 401 });
    }

    await opts.clearSession();
    return new Response(null, { status: 204 });
  };
}
