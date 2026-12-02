import type {
  ServerCallerAuthenticationPort,
  ServerCallerAuthenticationResult,
} from '@ankhorage/auth';
import { createRemoteJWKSet, errors, jwtVerify } from 'jose';

import type {
  NeonAuthClientResult,
  NeonJwtVerifier,
  NeonServerCallerAuthenticationConfig,
} from '../../../../types/neonAuth.js';

/*** Create a Worker-compatible verifier for bearer tokens genuinely issued by Neon Auth. */
export function createNeonServerCallerAuthenticationPort(
  config: NeonServerCallerAuthenticationConfig,
): ServerCallerAuthenticationPort {
  const verifier = config.verifier ?? createNeonJwtVerifier(config);
  return {
    authenticateCaller: (input) => authenticateCaller(verifier, input.credential),
  };
}

/*** Verify an opaque bearer credential and expose only a normalized provider-verified caller. */
async function authenticateCaller(
  verifier: NeonJwtVerifier,
  credential: string | undefined,
): Promise<ServerCallerAuthenticationResult> {
  if (credential === undefined || credential.trim().length === 0)
    return { status: 'missing_credential' };
  try {
    const caller = await verifier(credential);
    return { status: 'authenticated', caller: { id: caller.subject, claims: caller.claims } };
  } catch (error) {
    return isExpiredCredential(error)
      ? { status: 'expired_credential' }
      : { status: 'invalid_credential' };
  }
}

/*** Build Neon’s documented EdDSA JWKS verifier with fixed issuer and audience constraints. */
function createNeonJwtVerifier(config: NeonServerCallerAuthenticationConfig): NeonJwtVerifier {
  const authUrl = normalizeAuthUrl(config.authUrl);
  const { origin } = new URL(authUrl);
  const jwks = createRemoteJWKSet(new URL(config.jwksUrl ?? `${authUrl}/.well-known/jwks.json`));
  return async (credential) => {
    const { payload } = await jwtVerify(credential, jwks, {
      algorithms: ['EdDSA'],
      issuer: origin,
      audience: origin,
      // jose only checks `exp` when present; a token must always expire.
      requiredClaims: ['exp', 'iss', 'aud', 'sub'],
    });
    if (typeof payload.sub !== 'string' || payload.sub.length === 0)
      throw new TypeError('Neon Auth token subject is missing.');
    return { subject: payload.sub, claims: portableClaims(payload) };
  };
}

/*** Retain only serializable primitive claims after signature and registered-claim validation succeeds. */
function portableClaims(payload: Record<string, unknown>): NeonAuthClientResult['claims'] {
  return Object.fromEntries(
    Object.entries(payload).filter((entry): entry is [string, boolean | number | string | null] => {
      const [, value] = entry;
      return (
        value === null ||
        typeof value === 'boolean' ||
        typeof value === 'number' ||
        typeof value === 'string'
      );
    }),
  );
}

/*** Classify standard JWT expiry failures without returning their credential or provider diagnostic text. */
function isExpiredCredential(error: unknown): boolean {
  return error instanceof errors.JWTExpired;
}

/*** Normalize the server-only Neon Auth URL before deriving its trusted origin and JWKS endpoint. */
function normalizeAuthUrl(value: string): string {
  const normalized = value.trim().replace(/\/+$/u, '');
  if (normalized.length === 0) throw new TypeError('Neon Auth URL is required.');
  const url = new URL(normalized);
  if (url.protocol !== 'https:' && url.hostname !== 'localhost')
    throw new TypeError('Neon Auth URL must use HTTPS outside localhost.');
  return normalized;
}
