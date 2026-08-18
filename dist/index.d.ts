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
/** HS256 logout_token (OIDC back-channel). Returns false on any mismatch. */
declare function verifyBackchannelLogoutToken(token: string, secret: string): boolean;
/**
 * Tenant back-channel logout receiver factory.
 * Clears local Supabase cookies when the broker POSTs after global logout.
 */
declare function createBackchannelLogoutHandler(opts: {
    clientSecret: string;
    clearSession: () => void | Promise<void>;
}): (req: Request) => Promise<Response>;

declare function safeRelativeReturnPath(value: string | null | undefined, fallback?: string): string;

export { CRAWLER_UA, type CallbackConfig, IDENTITY_PATHS, LOCAL_SIGNOUT_LABEL, type MiddlewareConfig, PKCE_COOKIE, SUPABASE_AUTH_COOKIE, type SignInOptions, type SignOutConfig, type SignOutMode, buildAuthorizeRedirect, buildGlobalLogoutUrl, createAuthMiddleware, createBackchannelLogoutHandler, createCallbackHandler, createPkcePair, createState, safeRelativeReturnPath, verifyBackchannelLogoutToken };
