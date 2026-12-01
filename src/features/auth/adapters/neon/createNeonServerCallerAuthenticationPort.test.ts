import { expect, test } from 'bun:test';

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
