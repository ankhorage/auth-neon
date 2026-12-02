/*** Describe the official Neon Auth client surface used by the portable adapter. */
export interface NeonAuthClient {
  readonly signIn: {
    readonly email: (input: {
      readonly email: string;
      readonly password: string;
    }) => Promise<unknown>;
  };
  readonly signOut: () => Promise<unknown>;
  readonly getSession: () => Promise<unknown>;
}

/*** Represent the normalized result returned by the optional server token-verification seam. */
export interface NeonAuthClientResult {
  readonly subject: string;
  readonly claims: Readonly<Record<string, boolean | number | string | null>>;
}

/*** Configure browser and React Native email/password authentication through Neon Auth. */
export interface NeonAuthConfig {
  readonly authUrl: string;
  readonly client?: NeonAuthClient;
}

/*** Verify a Neon Auth JWT using the configured signature and claim policy. */
export type NeonJwtVerifier = (credential: string) => Promise<NeonAuthClientResult>;

/*** Configure server-only verification for bearer tokens issued by Neon Auth. */
export interface NeonServerCallerAuthenticationConfig {
  readonly authUrl: string;
  readonly jwksUrl?: string;
  readonly verifier?: NeonJwtVerifier;
}
