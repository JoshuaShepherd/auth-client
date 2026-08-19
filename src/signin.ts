import { createPkcePair, createState } from './pkce';
import { safeRelativeReturnPath } from './safe-redirect';

const PKCE_COOKIE = 'mb_pkce';

export type SignInOptions = {
  brokerUrl: string;
  clientId: string;
  redirectUri: string;
  returnTo?: string;
};

export async function buildAuthorizeRedirect(
  opts: SignInOptions
): Promise<{ url: string; setCookie: string }> {
  const { verifier, challenge } = await createPkcePair();
  const state = createState();
  const payload = encodeURIComponent(
    JSON.stringify({
      verifier,
      state,
      returnTo: safeRelativeReturnPath(opts.returnTo, '/'),
    })
  );

  const url = new URL('/authorize', opts.brokerUrl);
  url.searchParams.set('client_id', opts.clientId);
  url.searchParams.set('redirect_uri', opts.redirectUri);
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('state', state);
  url.searchParams.set('code_challenge', challenge);
  url.searchParams.set('code_challenge_method', 'S256');

  const setCookie = `${PKCE_COOKIE}=${payload}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=600`;
  return { url: url.toString(), setCookie };
}

export { PKCE_COOKIE };
