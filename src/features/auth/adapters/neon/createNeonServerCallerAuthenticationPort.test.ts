import { afterEach, expect, test } from 'bun:test';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';

import { createNeonServerCallerAuthenticationPort } from './createNeonServerCallerAuthenticationPort.js';

test('accepts only a subject returned by a configured token verifier', async () => {
  const port = createNeonServerCallerAuthenticationPort({
    authUrl: 'https://auth.example.test',
    verifier: () =>
      Promise.resolve({ subject: 'subject-1', claims: { email: 'user@example.test' } }),
  });
  expect(await port.authenticateCaller({ credential: 'jwt' })).toEqual({
    status: 'authenticated',
    caller: { id: 'subject-1', claims: { email: 'user@example.test' } },
  });
});

test('fails closed for missing, expired, and invalid server credentials', async () => {
  const missing = createNeonServerCallerAuthenticationPort({
    authUrl: 'https://auth.example.test',
    verifier: () => Promise.resolve({ subject: 'unused', claims: {} }),
  });
  const invalid = createNeonServerCallerAuthenticationPort({
    authUrl: 'https://auth.example.test',
    verifier: () => Promise.reject(new Error('invalid')),
  });
  expect(await missing.authenticateCaller({})).toEqual({ status: 'missing_credential' });
  expect(await invalid.authenticateCaller({ credential: 'not-a-token' })).toEqual({
    status: 'invalid_credential',
  });
});

const authUrl = 'https://auth.example.test';
const opaqueSessionToken = 'k7Qm2xV9aT4rWb8NfJ3cYpLz6HdSeU1o';
const originalFetch = globalThis.fetch;

afterEach(() => {
  globalThis.fetch = originalFetch;
});

/*** Publish one Ed25519 public key through the stubbed Neon JWKS endpoint and return the signing key. */
async function stubJwks() {
  const { privateKey, publicKey } = await generateKeyPair('EdDSA', { extractable: true });
  const jwk = { ...(await exportJWK(publicKey)), kid: 'key-1', alg: 'EdDSA', use: 'sig' };
  globalThis.fetch = Object.assign(
    (input: Request | URL | string) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      return Promise.resolve(
        url === `${authUrl}/.well-known/jwks.json`
          ? Response.json({ keys: [jwk] })
          : new Response('not found', { status: 404 }),
      );
    },
    { preconnect: originalFetch.preconnect },
  );
  return privateKey;
}

/*** Sign a Neon-shaped session JWT with overridable registered claims. */
function signToken(
  key: Parameters<SignJWT['sign']>[0],
  overrides: {
    audience?: string;
    issuer?: string;
    expiresAt?: number | string;
    omitExpiration?: boolean;
  } = {},
) {
  const token = new SignJWT({ email: 'user@example.test', name: 'User' })
    .setProtectedHeader({ alg: 'EdDSA', kid: 'key-1' })
    .setSubject('subject-1')
    .setIssuer(overrides.issuer ?? authUrl)
    .setAudience(overrides.audience ?? authUrl)
    .setIssuedAt();
  return (
    overrides.omitExpiration === true
      ? token
      : token.setExpirationTime(overrides.expiresAt ?? '15m')
  ).sign(key);
}

test('authenticates a genuine EdDSA JWT from the Neon JWKS and exposes only primitive claims', async () => {
  const key = await stubJwks();
  const port = createNeonServerCallerAuthenticationPort({ authUrl });
  expect(await port.authenticateCaller({ credential: await signToken(key) })).toMatchObject({
    status: 'authenticated',
    caller: { id: 'subject-1', claims: { email: 'user@example.test', aud: authUrl, iss: authUrl } },
  });
});

test('rejects an opaque Neon session token without consulting the JWKS', async () => {
  let fetches = 0;
  globalThis.fetch = Object.assign(
    () => {
      fetches += 1;
      return Promise.resolve(Response.json({ keys: [] }));
    },
    { preconnect: originalFetch.preconnect },
  );
  const port = createNeonServerCallerAuthenticationPort({ authUrl });
  expect(await port.authenticateCaller({ credential: opaqueSessionToken })).toEqual({
    status: 'invalid_credential',
  });
  expect(fetches).toBe(0);
});

test('keeps issuer, audience, algorithm, signature and expiry validation strict', async () => {
  const key = await stubJwks();
  const port = createNeonServerCallerAuthenticationPort({ authUrl });
  const { privateKey: otherKey } = await generateKeyPair('EdDSA');
  const hs256 = await new SignJWT({})
    .setProtectedHeader({ alg: 'HS256' })
    .setSubject('subject-1')
    .sign(new Uint8Array(32));
  expect(
    await port.authenticateCaller({
      credential: await signToken(key, { expiresAt: Math.floor(Date.now() / 1000) - 60 }),
    }),
  ).toEqual({ status: 'expired_credential' });
  for (const credential of [
    await signToken(key, { audience: 'https://other.example.test' }),
    await signToken(key, { issuer: 'https://other.example.test' }),
    await signToken(otherKey),
    hs256,
  ]) {
    expect(await port.authenticateCaller({ credential })).toEqual({ status: 'invalid_credential' });
  }
});

test('rejects a correctly signed token that carries no expiration', async () => {
  const key = await stubJwks();
  const port = createNeonServerCallerAuthenticationPort({ authUrl });
  expect(
    await port.authenticateCaller({ credential: await signToken(key, { omitExpiration: true }) }),
  ).toEqual({ status: 'invalid_credential' });
});
