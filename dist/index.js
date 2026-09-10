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
var DEFAULT_SAFE_REDIRECT_ORIGIN = "https://safe-redirect.invalid";
var MAX_DECODE_PASSES = 5;
function fullyDecode(value) {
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
function safeRelativeReturnPath(value, fallback = "/", origin = DEFAULT_SAFE_REDIRECT_ORIGIN) {
  if (value == null || value === "") return fallback;
  const decoded = fullyDecode(value);
  if (decoded == null) return fallback;
  const t = decoded.trim();
  if (!t) return fallback;
  if (/[\u0000-\u001f\u007f]/.test(t)) return fallback;
  if (t.includes("\\")) return fallback;
  const lower = t.toLowerCase();
  if (lower.startsWith("javascript:") || lower.startsWith("data:") || lower.startsWith("vbscript:")) {
    return fallback;
  }
  if (!t.startsWith("/") || t.startsWith("//")) return fallback;
  if (t.startsWith("/auth/callback")) return fallback;
  try {
    const base = new URL(origin);
    const resolved = new URL(t, base);
    if (resolved.origin !== base.origin) return fallback;
    return `${resolved.pathname}${resolved.search}${resolved.hash}`;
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
      returnTo: safeRelativeReturnPath(opts.returnTo, "/")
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
    const dest = safeRelativeReturnPath(
      stored.returnTo,
      "/",
      new URL(req.url).origin
    );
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
    signin.searchParams.set(
      "next",
      safeRelativeReturnPath(path + url.search, "/", url.origin)
    );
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
function b64urlToBuffer(input) {
  const padded = input.replace(/-/g, "+").replace(/_/g, "/");
  const pad = padded.length % 4 === 0 ? "" : "=".repeat(4 - padded.length % 4);
  return Buffer.from(padded + pad, "base64");
}
function verifyLogoutToken(token, opts) {
  const parts = token.split(".");
  if (parts.length !== 3) {
    return { ok: false, reason: "malformed_jwt" };
  }
  const [headerB64, payloadB64, sigB64] = parts;
  let header;
  try {
    header = JSON.parse(b64urlToBuffer(headerB64).toString("utf8"));
  } catch {
    return { ok: false, reason: "bad_header" };
  }
  if (header.alg !== "HS256") {
    return { ok: false, reason: "unsupported_alg" };
  }
  const expected = createHmac("sha256", opts.clientSecret).update(`${headerB64}.${payloadB64}`).digest();
  const actual = b64urlToBuffer(sigB64);
  if (expected.length !== actual.length || !timingSafeEqual(expected, actual)) {
    return { ok: false, reason: "bad_signature" };
  }
  let payload;
  try {
    payload = JSON.parse(b64urlToBuffer(payloadB64).toString("utf8"));
  } catch {
    return { ok: false, reason: "bad_payload" };
  }
  const { aud } = payload;
  if (typeof aud === "string" && aud !== opts.clientId) {
    return { ok: false, reason: "bad_aud" };
  }
  if (Array.isArray(aud) && !aud.includes(opts.clientId)) {
    return { ok: false, reason: "bad_aud" };
  }
  if (opts.issuer && typeof payload.iss === "string" && payload.iss !== opts.issuer) {
    return { ok: false, reason: "bad_iss" };
  }
  const { events } = payload;
  if (!events || typeof events !== "object" || !("http://schemas.openid.net/event/backchannel-logout" in events)) {
    return { ok: false, reason: "missing_backchannel_event" };
  }
  const { exp } = payload;
  if (typeof exp === "number" && exp < Math.floor(Date.now() / 1e3)) {
    return { ok: false, reason: "expired" };
  }
  return { ok: true, payload };
}
function createBackchannelLogoutHandler(opts) {
  return async function handler(req) {
    if (req.method !== "POST") {
      return new Response("Method not allowed", { status: 405 });
    }
    const contentType = req.headers.get("content-type") ?? "";
    let logoutToken = null;
    try {
      if (contentType.includes("application/x-www-form-urlencoded")) {
        const form = await req.formData();
        const v = form.get("logout_token");
        logoutToken = typeof v === "string" ? v : null;
      } else {
        const body = await req.json().catch(() => null);
        logoutToken = body?.logout_token ?? body?.logoutToken ?? null;
      }
    } catch {
      return new Response("Bad request", { status: 400 });
    }
    if (!logoutToken || !opts.clientSecret) {
      return new Response("Unauthorized", { status: 401 });
    }
    const verified = verifyLogoutToken(logoutToken, {
      clientSecret: opts.clientSecret,
      clientId: opts.clientId,
      issuer: opts.issuer
    });
    if (!verified.ok) {
      return new Response("Unauthorized", { status: 401 });
    }
    await opts.clearSession();
    return new Response(null, { status: 204 });
  };
}

// src/account-security.ts
function buildAccountSecurityUrl(opts) {
  const url = new URL("/account/security", opts.brokerUrl);
  url.searchParams.set("return_to", opts.returnTo);
  return url.toString();
}
export {
  CRAWLER_UA,
  DEFAULT_SAFE_REDIRECT_ORIGIN,
  IDENTITY_PATHS,
  LOCAL_SIGNOUT_LABEL,
  PKCE_COOKIE,
  SUPABASE_AUTH_COOKIE,
  buildAccountSecurityUrl,
  buildAuthorizeRedirect,
  buildGlobalLogoutUrl,
  createAuthMiddleware,
  createBackchannelLogoutHandler,
  createCallbackHandler,
  createPkcePair,
  createState,
  safeRelativeReturnPath,
  verifyLogoutToken
};
