import type { AuthPort } from '@ankhorage/auth';
import type {
  AuthResult,
  AuthSession,
  AuthUser,
  CompleteOAuthAuthorizationInput,
  SignInInput,
  StartOAuthAuthorizationInput,
} from '@ankhorage/contracts/auth';
import { createAuthClient } from '@neon/neon-js/auth';
import { BetterAuthVanillaAdapter } from '@neon/neon-js/auth/vanilla/adapters';
import { decodeJwt, decodeProtectedHeader } from 'jose';

import type { NeonAuthClient, NeonAuthConfig } from '../../../../types/neonAuth.js';

/*** Create the Neon Better Auth implementation of the provider-neutral authentication port. */
export function createNeonAuthAdapter(config: NeonAuthConfig): AuthPort {
  const client = config.client ?? createNeonClient(normalizeAuthUrl(config.authUrl));
  return {
    signIn: (input) => signIn(client, input),
    signUp: () => Promise.resolve(unsupported('sign_up')),
    signOut: () => signOut(client),
    getSession: () => getSession(client),
    refreshSession: () => getSession(client),
    requestPasswordReset: () => Promise.resolve(unsupported('password_reset')),
    verifyOtp: () => Promise.resolve(unsupported('otp')),
    startAuthorization: (input) => Promise.resolve(unsupportedOAuthStart(input)),
    completeAuthorization: (input) => Promise.resolve(unsupportedOAuthCompletion(input)),
  };
}

/*** Create Neon’s official browser-compatible Better Auth client with cookie credentials included. */
function createNeonClient(authUrl: string): NeonAuthClient {
  return createAuthClient(authUrl, {
    adapter: BetterAuthVanillaAdapter({ fetchOptions: { credentials: 'include' } }),
  });
}

/*** Authenticate one email/password identity and return the signed-JWT session Neon issues after it. */
async function signIn(
  client: NeonAuthClient,
  input: SignInInput,
): Promise<AuthResult<AuthSession>> {
  if (input.identifier.kind !== 'email') return unsupported('identifier');
  if (
    input.identifier.value.trim().length === 0 ||
    input.password === undefined ||
    input.password === ''
  )
    return invalidCredentials();
  try {
    const response = asRecord(
      await client.signIn.email({
        email: input.identifier.value,
        password: input.password,
      }),
    );
    // Better Auth's sign-in body carries only the opaque session token; the signed JWT is minted by
    // the follow-up session read, so the sign-in body is never returned as an access token.
    if (response === undefined || response.error != null || asRecord(response.data) === undefined)
      return providerFailure();
    return normalizeSessionResult(await client.getSession());
  } catch {
    return providerFailure();
  }
}

/*** End the active Neon session without exposing provider diagnostics to callers. */
async function signOut(client: NeonAuthClient): Promise<AuthResult> {
  try {
    await client.signOut();
    return { ok: true };
  } catch {
    return providerFailure();
  }
}

/*** Read Neon’s current session, including its signed JWT bearer credential, when one exists. */
async function getSession(client: NeonAuthClient): Promise<AuthResult<AuthSession | null>> {
  try {
    return normalizeOptionalSessionResult(await client.getSession());
  } catch {
    return providerFailure();
  }
}

/*** Normalize Neon’s Better Auth response without exposing provider response objects. */
function normalizeSessionResult(value: unknown): AuthResult<AuthSession> {
  const session = normalizeSession(value);
  return session === undefined ? providerFailure() : { ok: true, data: session };
}

/*** Normalize a session lookup where Neon reports no authenticated user as a successful null result. */
function normalizeOptionalSessionResult(value: unknown): AuthResult<AuthSession | null> {
  if (value === null || value === undefined) return { ok: true, data: null };
  const envelope = asRecord(value);
  if (envelope?.error != null) return providerFailure();
  return envelope?.data === null ? { ok: true, data: null } : normalizeSessionResult(value);
}

/*** Convert Better Auth’s `{ data: { session, user } }` session body into released Ankhorage contracts. */
function normalizeSession(value: unknown): AuthSession | undefined {
  const envelope = asRecord(value);
  if (envelope === undefined || envelope.error != null) return undefined;
  const data = asRecord(envelope.data);
  const user = asRecord(data?.user);
  const id = stringValue(user?.id);
  const accessToken = stringValue(asRecord(data?.session)?.token);
  if (user === undefined || id === undefined || accessToken === undefined) return undefined;
  // Neon replaces `session.token` with a signed JWT only when its `set-auth-jwt` header is present;
  // otherwise the field still holds the opaque session token, which the server cannot verify.
  const expiresAt = readSignedJwtExpiry(accessToken);
  if (expiresAt === null) return undefined;
  return {
    accessToken,
    ...(expiresAt === undefined ? {} : { expiresAt }),
    user: normalizeUser(id, user),
  };
}

/*** Return the JWT expiry in epoch seconds, `undefined` when it has none, or `null` for a non-EdDSA or opaque token. */
function readSignedJwtExpiry(token: string): number | undefined | null {
  try {
    if (decodeProtectedHeader(token).alg !== 'EdDSA') return null;
    return numberValue(decodeJwt(token).exp);
  } catch {
    return null;
  }
}

/*** Retain only the portable user attributes returned by Neon’s authenticated session. */
function normalizeUser(id: string, value: Record<string, unknown>): AuthUser {
  const email = stringValue(value.email);
  const displayName = stringValue(value.name);
  const avatarUrl = stringValue(value.image);
  return {
    id,
    ...(email === undefined ? {} : { email }),
    ...(displayName === undefined ? {} : { displayName }),
    ...(avatarUrl === undefined ? {} : { avatarUrl }),
  };
}

/*** Return an explicit unsupported outcome for AuthPort capabilities Neon composition did not select. */
function unsupported<T>(operation: string): AuthResult<T> {
  return {
    ok: false,
    error: { code: 'unsupported_operation', message: `${operation} is not configured.` },
  };
}

/*** Return an explicit OAuth-start error when OAuth is outside this adapter’s declared capability set. */
function unsupportedOAuthStart(input: StartOAuthAuthorizationInput) {
  return {
    ok: false as const,
    error: {
      code: 'provider_misconfigured' as const,
      stage: 'start' as const,
      message: 'OAuth is not configured for this Neon Auth adapter.',
      provider: input.provider,
      recoverable: false,
    },
  };
}

/*** Return an explicit OAuth-completion error because this adapter creates no OAuth attempts. */
function unsupportedOAuthCompletion(_input: CompleteOAuthAuthorizationInput) {
  return {
    ok: false as const,
    status: 'error' as const,
    error: {
      code: 'authorization_attempt_not_found' as const,
      stage: 'callback' as const,
      message: 'OAuth is not configured for this Neon Auth adapter.',
      recoverable: false,
    },
  };
}

/*** Return a credential error without revealing the submitted identifier or password. */
function invalidCredentials(): AuthResult<never> {
  return {
    ok: false,
    error: { code: 'invalid_credentials', message: 'Email and password are required.' },
  };
}

/*** Map provider and network failures into one stable error that contains no provider diagnostic data. */
function providerFailure<T>(): AuthResult<T> {
  return {
    ok: false,
    error: { code: 'provider_error', message: 'Neon Auth could not complete the request.' },
  };
}

/*** Normalize and validate an Auth URL before it is passed to the official Neon SDK. */
function normalizeAuthUrl(value: string): string {
  const normalized = value.trim().replace(/\/+$/u, '');
  if (normalized.length === 0) throw new TypeError('Neon Auth URL is required.');
  const url = new URL(normalized);
  if (url.protocol !== 'https:' && url.hostname !== 'localhost')
    throw new TypeError('Neon Auth URL must use HTTPS outside localhost.');
  return normalized;
}

/*** Narrow untrusted provider response values into records. */
function asRecord(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === 'object'
    ? (value as Record<string, unknown>)
    : undefined;
}

/*** Read one non-empty string provider field. */
function stringValue(value: unknown): string | undefined {
  return typeof value === 'string' && value.length > 0 ? value : undefined;
}

/*** Read one finite numeric provider field. */
function numberValue(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isFinite(value) ? value : undefined;
}
