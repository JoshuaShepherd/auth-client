# `@movemental/auth-client`

Tenant integration for the Movemental auth broker (`https://auth.movemental.ai`).

## Three-file integration

### 1. `app/auth/signin/route.ts`

```ts
import { buildAuthorizeRedirect } from '@movemental/auth-client';
import { NextResponse } from 'next/server';

export async function GET(req: Request) {
  const url = new URL(req.url);
  const silent = url.searchParams.get('silent') === '1';
  const next = url.searchParams.get('next') ?? '/';
  const { url: authorizeUrl, setCookie } = await buildAuthorizeRedirect({
    brokerUrl: process.env.AUTH_BROKER_URL!,
    clientId: process.env.AUTH_CLIENT_ID!,
    redirectUri: `${url.origin}/auth/callback`,
    returnTo: next,
  });
  const dest = new URL(authorizeUrl);
  if (silent) dest.searchParams.set('prompt', 'none');
  const res = NextResponse.redirect(dest);
  res.headers.append('set-cookie', setCookie);
  return res;
}
```

### 2. `app/auth/callback/route.ts`

```ts
import { createCallbackHandler } from '@movemental/auth-client';
import { cookies } from 'next/headers';

const handler = createCallbackHandler({
  brokerUrl: process.env.AUTH_BROKER_URL!,
  clientId: process.env.AUTH_CLIENT_ID!,
  clientSecret: process.env.AUTH_CLIENT_SECRET!, // server-only — never NEXT_PUBLIC_
  redirectUri: process.env.AUTH_REDIRECT_URI!,
});

export async function GET(req: Request) {
  const jar = await cookies();
  return handler(req, {
    get: name => jar.get(name),
    set: (name, value, options) => jar.set(name, value, options),
  });
}
```

### 3. Middleware (identity routes only)

```ts
import { createAuthMiddleware } from '@movemental/auth-client';

const auth = createAuthMiddleware({
  brokerUrl: process.env.AUTH_BROKER_URL!,
  clientId: process.env.AUTH_CLIENT_ID!,
  redirectUri: process.env.AUTH_REDIRECT_URI!,
});

export async function middleware(req: Request) {
  if (process.env.AUTH_BROKER_ENABLED !== 'true') return;
  return (await auth(req)) ?? undefined;
}
```

## Cookie names

For Supabase project `vhaiiiykcukrlyvwlgip`, `@supabase/ssr` writes:

- `sb-vhaiiiykcukrlyvwlgip-auth-token`
- chunked: `sb-vhaiiiykcukrlyvwlgip-auth-token.0`, `.1`, …

## Sign-out

- **Local:** clear tenant cookies + `supabase.auth.signOut()`. Label: **"Sign out of this site."**
- **Global:** redirect to `buildGlobalLogoutUrl(...)`.
- **Back-channel:** broker POSTs `logout_token` to the tenant's
  `POST /auth/backchannel-logout`. Register that URL with the broker
  (fix-01 Phase 7). Tokens are HS256 with `AUTH_CLIENT_SECRET`.
