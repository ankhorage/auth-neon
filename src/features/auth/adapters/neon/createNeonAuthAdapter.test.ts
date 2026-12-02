import { beforeAll, expect, test } from 'bun:test';
import { generateKeyPair, SignJWT } from 'jose';

import type { NeonAuthClient } from '../../../../types/neonAuth.js';
import { createNeonAuthAdapter } from './createNeonAuthAdapter.js';

const authUrl = 'https://auth.example.test';
const opaqueSessionToken = 'k7Qm2xV9aT4rWb8NfJ3cYpLz6HdSeU1o';
const user = {
  id: 'subject-1',
  email: 'user@example.test',
  name: 'User',
  image: null,
  emailVerified: true,
  createdAt: '2026-11-01T10:00:00.000Z',
  updatedAt: '2026-11-01T10:00:00.000Z',
};

let signedJwt = '';
let expiresAtSeconds = 0;

beforeAll(async () => {
  const { privateKey } = await generateKeyPair('EdDSA');
  expiresAtSeconds = Math.floor(Date.now() / 1000) + 900;
  signedJwt = await new SignJWT({ email: user.email })
    .setProtectedHeader({ alg: 'EdDSA', kid: 'key-1' })
    .setSubject(user.id)
    .setIssuer(authUrl)
    .setAudience(authUrl)
    .setIssuedAt()
    .setExpirationTime(expiresAtSeconds)
    .sign(privateKey);
});

/*** Better Auth’s documented `signIn.email` body: an opaque session token and no session object. */
function signInBody() {
  return {
    data: { redirect: false, token: opaqueSessionToken, url: undefined, user },
    error: null,
  };
}

/*** Better Auth’s `getSession` body after Neon’s hook replaced `session.token` with the `set-auth-jwt` value. */
function sessionBody(token: string) {
  return {
    data: {
      session: {
        id: 'session-1',
        token,
        userId: user.id,
        expiresAt: '2026-12-09T10:00:00.000Z',
        ipAddress: null,
        userAgent: null,
      },
      user,
    },
    error: null,
  };
}

/*** Create a deterministic official-client boundary without reaching Neon during unit tests. */
function createClient(overrides: Partial<NeonAuthClient> = {}): NeonAuthClient {
  return {
    signIn: { email: () => Promise.resolve(signInBody()) },
    signOut: () => Promise.resolve({}),
    getSession: () => Promise.resolve(sessionBody(signedJwt)),
    ...overrides,
  };
}

test('signs in with the opaque token ignored and returns the signed JWT from the session read', async () => {
  const adapter = createNeonAuthAdapter({ authUrl, client: createClient() });
  expect(
    await adapter.signIn({
      identifier: { kind: 'email', value: 'user@example.test' },
      password: 'secret',
    }),
  ).toEqual({
    ok: true,
    data: {
      accessToken: signedJwt,
      expiresAt: expiresAtSeconds,
      user: { id: 'subject-1', email: 'user@example.test', displayName: 'User' },
    },
  });
});

test('never returns an opaque session token as the access token', async () => {
  const adapter = createNeonAuthAdapter({
    authUrl,
    client: createClient({ getSession: () => Promise.resolve(sessionBody(opaqueSessionToken)) }),
  });
  const providerError = {
    ok: false,
    error: { code: 'provider_error', message: 'Neon Auth could not complete the request.' },
  };
  expect(await adapter.getSession()).toEqual(providerError);
  expect(
    await adapter.signIn({
      identifier: { kind: 'email', value: 'user@example.test' },
      password: 'secret',
    }),
  ).toEqual(providerError);
});

test('does not accept a Supabase-style access_token field or a token that is not EdDSA-signed', async () => {
  const hsToken = await new SignJWT({})
    .setProtectedHeader({ alg: 'HS256' })
    .sign(new Uint8Array(32));
  const bodies = [
    { data: { session: { access_token: signedJwt }, user }, error: null },
    sessionBody(hsToken),
  ];
  for (const body of bodies) {
    const adapter = createNeonAuthAdapter({
      authUrl,
      client: createClient({ getSession: () => Promise.resolve(body) }),
    });
    expect(await adapter.getSession()).toMatchObject({ ok: false });
  }
});

test('reads the current session JWT and treats only an explicit empty body as signed out', async () => {
  const active = createNeonAuthAdapter({ authUrl, client: createClient() });
  expect(await active.getSession()).toMatchObject({ ok: true, data: { accessToken: signedJwt } });
  expect(await active.refreshSession()).toMatchObject({
    ok: true,
    data: { accessToken: signedJwt },
  });
  const signedOut = createNeonAuthAdapter({
    authUrl,
    client: createClient({ getSession: () => Promise.resolve({ data: null, error: null }) }),
  });
  expect(await signedOut.getSession()).toEqual({ ok: true, data: null });
  const failed = createNeonAuthAdapter({
    authUrl,
    client: createClient({
      getSession: () =>
        Promise.resolve({ data: null, error: { status: 500, statusText: 'Server Error' } }),
    }),
  });
  expect(await failed.getSession()).toMatchObject({ ok: false });
});

test('reports a provider failure when sign-in is rejected and never reads a session', async () => {
  let reads = 0;
  const adapter = createNeonAuthAdapter({
    authUrl,
    client: createClient({
      signIn: {
        email: () =>
          Promise.resolve({
            data: null,
            error: { status: 401, message: 'Invalid email or password' },
          }),
      },
      getSession: () => {
        reads += 1;
        return Promise.resolve(sessionBody(signedJwt));
      },
    }),
  });
  expect(
    await adapter.signIn({
      identifier: { kind: 'email', value: 'user@example.test' },
      password: 'wrong',
    }),
  ).toMatchObject({ ok: false });
  expect(reads).toBe(0);
});

test('does not advertise unsupported account or OAuth operations', async () => {
  const adapter = createNeonAuthAdapter({ authUrl, client: createClient() });
  expect(
    await adapter.signUp({ identifier: { kind: 'email', value: 'user@example.test' } }),
  ).toMatchObject({ ok: false, error: { code: 'unsupported_operation' } });
  expect(
    await adapter.startAuthorization({
      provider: 'google',
      redirectUri: 'https://app.example.test/callback',
    }),
  ).toMatchObject({ ok: false, error: { code: 'provider_misconfigured' } });
});

test('rejects invalid email/password input before calling the provider', async () => {
  let calls = 0;
  const adapter = createNeonAuthAdapter({
    authUrl,
    client: createClient({
      signIn: {
        email: () => {
          calls += 1;
          return Promise.resolve(signInBody());
        },
      },
    }),
  });
  expect(
    await adapter.signIn({ identifier: { kind: 'username', value: 'user' }, password: 'secret' }),
  ).toMatchObject({ ok: false, error: { code: 'unsupported_operation' } });
  expect(calls).toBe(0);
});
