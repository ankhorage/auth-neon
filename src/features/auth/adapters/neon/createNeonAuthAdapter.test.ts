import { expect, test } from 'bun:test';

import { createNeonAuthAdapter } from './createNeonAuthAdapter.js';

/*** Create a deterministic official-client boundary without reaching Neon during unit tests. */
function createClient(result: unknown = createSession()) {
  return {
    signIn: { email: () => Promise.resolve(result) },
    signOut: () => Promise.resolve({}),
    getSession: () => Promise.resolve(result),
  };
}

/*** Return the documented Better Auth response shape emitted by Neon’s official SDK. */
function createSession() {
  return {
    data: {
      session: { token: 'jwt', expiresAt: 123 },
      user: { id: 'subject-1', email: 'user@example.test', name: 'User' },
    },
  };
}

test('maps Neon email sign-in and session retrieval into the public auth port', async () => {
  const adapter = createNeonAuthAdapter({
    authUrl: 'https://auth.example.test',
    client: createClient(),
  });
  expect(
    await adapter.signIn({
      identifier: { kind: 'email', value: 'user@example.test' },
      password: 'secret',
    }),
  ).toEqual({
    ok: true,
    data: {
      accessToken: 'jwt',
      expiresAt: 123,
      user: { id: 'subject-1', email: 'user@example.test', displayName: 'User' },
    },
  });
  expect(await adapter.getSession()).toMatchObject({ ok: true, data: { accessToken: 'jwt' } });
});

test('returns null only for an explicit no-session result', async () => {
  const adapter = createNeonAuthAdapter({
    authUrl: 'https://auth.example.test',
    client: createClient({ data: null }),
  });
  expect(await adapter.getSession()).toEqual({ ok: true, data: null });
});

test('does not advertise unsupported account or OAuth operations', async () => {
  const adapter = createNeonAuthAdapter({
    authUrl: 'https://auth.example.test',
    client: createClient(),
  });
  expect(
    await adapter.signUp({ identifier: { kind: 'email', value: 'user@example.test' } }),
  ).toMatchObject({
    ok: false,
    error: { code: 'unsupported_operation' },
  });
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
    authUrl: 'https://auth.example.test',
    client: {
      ...createClient(),
      signIn: {
        email: () => {
          calls += 1;
          return Promise.resolve(createSession());
        },
      },
    },
  });
  expect(
    await adapter.signIn({ identifier: { kind: 'username', value: 'user' }, password: 'secret' }),
  ).toMatchObject({ ok: false, error: { code: 'unsupported_operation' } });
  expect(calls).toBe(0);
});
