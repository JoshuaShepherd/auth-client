import { createHmac, timingSafeEqual } from "node:crypto";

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

function b64url(buf: Buffer): string {
  return buf
    .toString("base64")
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");
}

/** HS256 logout_token (OIDC back-channel). Returns false on any mismatch. */
export function verifyBackchannelLogoutToken(
  token: string,
  secret: string,
): boolean {
  const parts = token.split(".");
  if (parts.length !== 3 || !secret) return false;
  const [headerB64, payloadB64, sigB64] = parts;
  let header: { alg?: string; typ?: string };
  try {
    header = JSON.parse(Buffer.from(headerB64, "base64url").toString("utf8")) as {
      alg?: string;
    };
  } catch {
    return false;
  }
  if (header.alg !== "HS256") return false;
  const expected = b64url(
    createHmac("sha256", secret).update(`${headerB64}.${payloadB64}`).digest(),
  );
  const a = Buffer.from(expected);
  const b = Buffer.from(sigB64);
  if (a.length !== b.length) return false;
  if (!timingSafeEqual(a, b)) return false;
  try {
    const payload = JSON.parse(
      Buffer.from(payloadB64, "base64url").toString("utf8"),
    ) as { exp?: number };
    if (typeof payload.exp === "number" && payload.exp * 1000 < Date.now()) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

async function readLogoutToken(req: Request): Promise<string | null> {
  const contentType = req.headers.get("content-type") ?? "";
  if (contentType.includes("application/x-www-form-urlencoded")) {
    const text = await req.text();
    return new URLSearchParams(text).get("logout_token");
  }
  if (contentType.includes("application/json")) {
    const body = (await req.json().catch(() => null)) as
      | { logout_token?: string }
      | null;
    return typeof body?.logout_token === "string" ? body.logout_token : null;
  }
  const auth = req.headers.get("authorization");
  if (auth?.startsWith("Bearer ")) return auth.slice(7).trim();
  return null;
}

/**
 * Tenant back-channel logout receiver factory.
 * Clears local Supabase cookies when the broker POSTs after global logout.
 */
export function createBackchannelLogoutHandler(opts: {
  clientSecret: string;
  clearSession: () => void | Promise<void>;
}) {
  return async function handler(req: Request): Promise<Response> {
    if (req.method !== "POST") {
      return new Response("Method not allowed", { status: 405 });
    }
    const token = await readLogoutToken(req);
    if (!token || !verifyBackchannelLogoutToken(token, opts.clientSecret)) {
      return new Response("Invalid logout token", { status: 401 });
    }
    await opts.clearSession();
    return new Response(null, { status: 204 });
  };
}
