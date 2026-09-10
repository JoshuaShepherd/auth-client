declare function createPkcePair(): Promise<{
    verifier: string;
    challenge: string;
}>;
declare function createState(): string;

declare const PKCE_COOKIE = "mb_pkce";
type SignInOptions = {
    brokerUrl: string;
    clientId: string;
    redirectUri: string;
    returnTo?: string;
};
declare function buildAuthorizeRedirect(opts: SignInOptions): Promise<{
    url: string;
    setCookie: string;
}>;

/** Exact @supabase/ssr cookie name for project vhaiiiykcukrlyvwlgip */
declare const SUPABASE_AUTH_COOKIE = "sb-vhaiiiykcukrlyvwlgip-auth-token";
type CallbackConfig = {
    brokerUrl: string;
    clientId: string;
    clientSecret: string;
    redirectUri: string;
};
type CookieStore = {
    get: (name: string) => {
        value: string;
    } | undefined;
    set: (name: string, value: string, options?: Record<string, unknown>) => void;
};
declare function createCallbackHandler(cfg: CallbackConfig): (req: Request, cookies: CookieStore) => Promise<Response>;

/**
 * Silent SSO middleware factory.
 * Runs prompt=none only on identity-relevant routes (decision 9).
 * Skips crawler UAs — SEO control.
 */
declare const IDENTITY_PATHS: RegExp[];
declare const CRAWLER_UA: RegExp;
type MiddlewareConfig = {
    brokerUrl: string;
    clientId: string;
    redirectUri: string;
    sessionCookieName?: string;
    hasSession?: (req: Request) => boolean | Promise<boolean>;
};
declare function createAuthMiddleware(cfg: MiddlewareConfig): (req: Request) => Promise<Response | null>;

type SignOutMode = 'local' | 'global';
type SignOutConfig = {
    brokerUrl: string;
    clientId: string;
    postLogoutRedirectUri: string;
};
/** Label for local control: "Sign out of this site." — never bare "Sign out". */
declare const LOCAL_SIGNOUT_LABEL = "Sign out of this site";
declare function buildGlobalLogoutUrl(cfg: SignOutConfig): string;
/**
 * Verify an OIDC-style logout_token (JWT) signed with HS256 using the client secret.
 * Requires `events` claim containing backchannel-logout, and matching `aud` when provided.
 */
declare function verifyLogoutToken(token: string, opts: {
    clientSecret: string;
    clientId: string;
    issuer?: string;
}): {
    ok: true;
    payload: Record<string, unknown>;
} | {
    ok: false;
    reason: string;
};
/**
 * Tenant back-channel logout receiver factory.
 * Clears local Supabase cookies when the broker POSTs after global logout.
 */
declare function createBackchannelLogoutHandler(opts: {
    clearSession: () => void | Promise<void>;
    clientSecret: string;
    clientId: string;
    /** Optional issuer (AUTH_BROKER_URL) for iss claim check */
    issuer?: string;
}): (req: Request) => Promise<Response>;

/**
 * Restrict post-auth navigation to same-origin relative paths.
 * Used for `next` / `redirect` / `returnTo` (OAuth callback, sign-in, signup email link).
 *
 * Isomorphic — no app `@/` imports. Safe for browser and Node.
 */
/** Dummy origin for URL parsing when the caller does not pass a real one. */
declare const DEFAULT_SAFE_REDIRECT_ORIGIN = "https://safe-redirect.invalid";
/**
 * @param value - User-controlled redirect / return path
 * @param fallback - Returned when value is missing or unsafe (default `/`)
 * @param origin - Deployment origin used for same-origin checks (default dummy)
 */
declare function safeRelativeReturnPath(value: string | null | undefined, fallback?: string, origin?: string): string;

type AccountSecurityUrlOptions = {
    brokerUrl: string;
    /** Absolute HTTPS URL on the tenant — broker validates origin against registered clients. */
    returnTo: string;
};
/**
 * Build the broker credential-management URL for Bundle A “Manage →” links.
 * Query param name is `return_to` (agreed broker ↔ tenant contract).
 */
declare function buildAccountSecurityUrl(opts: AccountSecurityUrlOptions): string;

export { type AccountSecurityUrlOptions, CRAWLER_UA, type CallbackConfig, DEFAULT_SAFE_REDIRECT_ORIGIN, IDENTITY_PATHS, LOCAL_SIGNOUT_LABEL, type MiddlewareConfig, PKCE_COOKIE, SUPABASE_AUTH_COOKIE, type SignInOptions, type SignOutConfig, type SignOutMode, buildAccountSecurityUrl, buildAuthorizeRedirect, buildGlobalLogoutUrl, createAuthMiddleware, createBackchannelLogoutHandler, createCallbackHandler, createPkcePair, createState, safeRelativeReturnPath, verifyLogoutToken };
