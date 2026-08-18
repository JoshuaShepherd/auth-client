// src/pkce.ts
async function createPkcePair() {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  const verifier = base64Url(bytes);
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(verifier)
  );
  const challenge = base64Url(new Uint8Array(digest));
  return { verifier, challenge };
}
function base64Url(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i++)
    binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
function createState() {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return base64Url(bytes);
}

// src/safe-redirect.ts
var SAFE_ORIGIN = "https://safe.invalid";
function safeRelativeReturnPath(value, fallback = "/") {
  if (value == null || value === "") return fallback;
  let decoded;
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

// src/signin.ts
var PKCE_COOKIE = "mb_pkce";
async function buildAuthorizeRedirect(opts) {
  const { verifier, challenge } = await createPkcePair();
  const state = createState();
  const payload = encodeURIComponent(
    JSON.stringify({
      verifier,
      state,
      returnTo: safeRelativeReturnPath(opts.returnTo)
    })
  );
  const url = new URL("/authorize", opts.brokerUrl);
  url.searchParams.set("client_id", opts.clientId);
  url.searchParams.set("redirect_uri", opts.redirectUri);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("state", state);
  url.searchParams.set("code_challenge", challenge);
  url.searchParams.set("code_challenge_method", "S256");
  const setCookie = `${PKCE_COOKIE}=${payload}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=600`;
  return { url: url.toString(), setCookie };
}

// src/callback.ts
var SUPABASE_AUTH_COOKIE = "sb-vhaiiiykcukrlyvwlgip-auth-token";
function createCallbackHandler(cfg) {
  return async function handler(req, cookies) {
    const url = new URL(req.url);
    const code = url.searchParams.get("code");
    const state = url.searchParams.get("state");
    const err = url.searchParams.get("error");
    if (err === "login_required") {
      return Response.redirect(new URL("/", req.url), 302);
    }
    const raw = cookies.get(PKCE_COOKIE)?.value;
    if (!raw || !code || !state) {
      return new Response("Bad request", { status: 400 });
    }
    let stored;
    try {
      stored = JSON.parse(decodeURIComponent(raw));
    } catch {
      return new Response("Bad request", { status: 400 });
    }
    if (stored.state !== state) {
      return new Response("Invalid state", { status: 400 });
    }
    const tokenRes = await fetch(new URL("/token", cfg.brokerUrl), {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        grant_type: "authorization_code",
        code,
        client_id: cfg.clientId,
        client_secret: cfg.clientSecret,
        code_verifier: stored.verifier,
        redirect_uri: cfg.redirectUri
      })
    });
    if (!tokenRes.ok) {
      return new Response("Token exchange failed", { status: 400 });
    }
    const tokens = await tokenRes.json();
    const sessionValue = JSON.stringify({
      access_token: tokens.access_token,
      refresh_token: tokens.refresh_token,
      expires_in: tokens.expires_in,
      token_type: tokens.token_type ?? "bearer",
      user: tokens.user,
      expires_at: Math.floor(Date.now() / 1e3) + (tokens.expires_in ?? 3600)
    });
    cookies.set(SUPABASE_AUTH_COOKIE, sessionValue, {
      path: "/",
      sameSite: "lax",
      secure: true,
      httpOnly: false,
      maxAge: 400 * 24 * 60 * 60
    });
    cookies.set(PKCE_COOKIE, "", { path: "/", maxAge: 0 });
    const dest = safeRelativeReturnPath(stored.returnTo);
    return Response.redirect(new URL(dest, req.url), 302);
  };
}

// src/middleware.ts
var IDENTITY_PATHS = [
  /^\/account(\/|$)/,
  /^\/dashboard(\/|$)/,
  /^\/courses\/[^/]+\/learn(\/|$)/,
  /^\/checkout(\/|$)/,
  /^\/assessments(\/|$)/,
  /^\/$/
];
var CRAWLER_UA = /googlebot|bingbot|slurp|duckduckbot|baiduspider|yandexbot|facebookexternalhit|twitterbot|linkedinbot|embedly|quora link preview|showyoubot|outbrain|pinterest|applebot|semrushbot|ahrefsbot|mj12bot|dotbot|rogerbot/i;
function createAuthMiddleware(cfg) {
  const sessionCookie = cfg.sessionCookieName ?? "sb-vhaiiiykcukrlyvwlgip-auth-token";
  return async function middleware(req) {
    const url = new URL(req.url);
    const path = url.pathname;
    const ua = req.headers.get("user-agent") ?? "";
    if (CRAWLER_UA.test(ua)) return null;
    if (!IDENTITY_PATHS.some((re) => re.test(path))) return null;
    const cookieHeader = req.headers.get("cookie") ?? "";
    const hasSession = await cfg.hasSession?.(req) ?? cookieHeader.includes(`${sessionCookie}=`);
    if (hasSession) return null;
    const signin = new URL("/auth/signin", url.origin);
    signin.searchParams.set("silent", "1");
    signin.searchParams.set("next", path + url.search);
    return Response.redirect(signin.toString(), 302);
  };
}

// src/signout.ts
import { createHmac, timingSafeEqual } from "crypto";
var LOCAL_SIGNOUT_LABEL = "Sign out of this site";
function buildGlobalLogoutUrl(cfg) {
  const url = new URL("/logout", cfg.brokerUrl);
  url.searchParams.set("client_id", cfg.clientId);
  url.searchParams.set("post_logout_redirect_uri", cfg.postLogoutRedirectUri);
  return url.toString();
}
function b64url(buf) {
  return buf.toString("base64").replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}
function verifyBackchannelLogoutToken(token, secret) {
  const parts = token.split(".");
  if (parts.length !== 3 || !secret) return false;
  const [headerB64, payloadB64, sigB64] = parts;
  let header;
  try {
    header = JSON.parse(Buffer.from(headerB64, "base64url").toString("utf8"));
  } catch {
    return false;
  }
  if (header.alg !== "HS256") return false;
  const expected = b64url(
    createHmac("sha256", secret).update(`${headerB64}.${payloadB64}`).digest()
  );
  const a = Buffer.from(expected);
  const b = Buffer.from(sigB64);
  if (a.length !== b.length) return false;
  if (!timingSafeEqual(a, b)) return false;
  try {
    const payload = JSON.parse(
      Buffer.from(payloadB64, "base64url").toString("utf8")
    );
    if (typeof payload.exp === "number" && payload.exp * 1e3 < Date.now()) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}
async function readLogoutToken(req) {
  const contentType = req.headers.get("content-type") ?? "";
  if (contentType.includes("application/x-www-form-urlencoded")) {
    const text = await req.text();
    return new URLSearchParams(text).get("logout_token");
  }
  if (contentType.includes("application/json")) {
    const body = await req.json().catch(() => null);
    return typeof body?.logout_token === "string" ? body.logout_token : null;
  }
  const auth = req.headers.get("authorization");
  if (auth?.startsWith("Bearer ")) return auth.slice(7).trim();
  return null;
}
function createBackchannelLogoutHandler(opts) {
  return async function handler(req) {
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
export {
  CRAWLER_UA,
  IDENTITY_PATHS,
  LOCAL_SIGNOUT_LABEL,
  PKCE_COOKIE,
  SUPABASE_AUTH_COOKIE,
  buildAuthorizeRedirect,
  buildGlobalLogoutUrl,
  createAuthMiddleware,
  createBackchannelLogoutHandler,
  createCallbackHandler,
  createPkcePair,
  createState,
  safeRelativeReturnPath,
  verifyBackchannelLogoutToken
};
