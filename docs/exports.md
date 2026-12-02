# Public API

## createNeonAuthAdapter

Kind: `function`
Module: `src/features/auth/adapters/neon/createNeonAuthAdapter.ts`
Source: `src/features/auth/adapters/neon/createNeonAuthAdapter.ts:17:1`

Create the Neon Better Auth implementation of the provider-neutral authentication port.

### Signatures

- `(config: NeonAuthConfig) => AuthPort`
  - config: `NeonAuthConfig`
  - returns: `AuthPort`

## createNeonServerCallerAuthenticationPort

Kind: `function`
Module: `src/features/auth/adapters/neon/createNeonServerCallerAuthenticationPort.ts`
Source: `src/features/auth/adapters/neon/createNeonServerCallerAuthenticationPort.ts:14:1`

Create a Worker-compatible verifier for bearer tokens genuinely issued by Neon Auth.

### Signatures

- `(config: NeonServerCallerAuthenticationConfig) => ServerCallerAuthenticationPort`
  - config: `NeonServerCallerAuthenticationConfig`
  - returns: `ServerCallerAuthenticationPort`

## NeonAuthClient

Kind: `type`
Module: `src/types/neonAuth.ts`
Source: `src/types/neonAuth.ts:2:1`

Describe the official Neon Auth client surface used by the portable adapter.

### Members

| Name | Kind | Type | Required | Description |
| --- | --- | --- | --- | --- |
| getSession | property | `() => Promise<unknown>` | yes |  |
| signIn | property | `{ readonly email: (input: { readonly email: string; readonly password: string; }) => Promise<unknown>; }` | yes |  |
| signOut | property | `() => Promise<unknown>` | yes |  |

## NeonAuthClientResult

Kind: `type`
Module: `src/types/neonAuth.ts`
Source: `src/types/neonAuth.ts:14:1`

Represent the normalized result returned by the optional server token-verification seam.

### Members

| Name | Kind | Type | Required | Description |
| --- | --- | --- | --- | --- |
| claims | property | `Readonly<Record<string, string \| number \| boolean \| null>>` | yes |  |
| subject | property | `string` | yes |  |

## NeonAuthConfig

Kind: `type`
Module: `src/types/neonAuth.ts`
Source: `src/types/neonAuth.ts:20:1`

Configure browser and React Native email/password authentication through Neon Auth.

### Members

| Name | Kind | Type | Required | Description |
| --- | --- | --- | --- | --- |
| authUrl | property | `string` | yes |  |
| client | property | `NeonAuthClient \| undefined` | no |  |

## NeonJwtVerifier

Kind: `unknown`
Module: `src/types/neonAuth.ts`
Source: `src/types/neonAuth.ts:26:1`

Verify a Neon Auth JWT using the configured signature and claim policy.

## NeonServerCallerAuthenticationConfig

Kind: `type`
Module: `src/types/neonAuth.ts`
Source: `src/types/neonAuth.ts:29:1`

Configure server-only verification for bearer tokens issued by Neon Auth.

### Members

| Name | Kind | Type | Required | Description |
| --- | --- | --- | --- | --- |
| authUrl | property | `string` | yes |  |
| jwksUrl | property | `string \| undefined` | no |  |
| verifier | property | `NeonJwtVerifier \| undefined` | no |  |
