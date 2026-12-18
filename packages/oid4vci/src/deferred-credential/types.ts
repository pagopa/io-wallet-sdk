import type {
  CallbackContext,
  IoWalletSdkConfig,
  ItWalletSpecsVersion,
} from "@pagopa/io-wallet-utils";

interface CreateDeferredCredentialRequestOptionsBase {
  /** The `transaction_id` returned by the Credential Endpoint with HTTP 202. */
  transactionId: string;
}

export interface CreateDeferredCredentialRequestOptionsV1_4 extends CreateDeferredCredentialRequestOptionsBase {
  config: IoWalletSdkConfig<ItWalletSpecsVersion.V1_4>;
}

export interface CreateDeferredCredentialRequestOptionsV1_5 extends CreateDeferredCredentialRequestOptionsBase {
  config: IoWalletSdkConfig<ItWalletSpecsVersion.V1_5>;
}

export type CreateDeferredCredentialRequestOptions =
  | CreateDeferredCredentialRequestOptionsV1_4
  | CreateDeferredCredentialRequestOptionsV1_5;

interface FetchDeferredCredentialResponseOptionsBase extends CreateDeferredCredentialRequestOptionsBase {
  /**
   * DPoP-bound Access Token valid for the credential previously requested.
   * It MUST be bound to the same DPoP key used during the issuance flow; when expired,
   * obtain a new one with `fetchTokenResponse` and `grant_type=refresh_token`.
   */
  accessToken: string;
  callbacks: Pick<CallbackContext, "fetch">;
  /** DPoP proof for the Deferred Endpoint, including the `ath` claim. */
  dPoP: string;
  /** The `deferred_credential_endpoint` from the Credential Issuer metadata. */
  deferredCredentialEndpoint: string;
}

export interface FetchDeferredCredentialResponseOptionsV1_4 extends FetchDeferredCredentialResponseOptionsBase {
  config: IoWalletSdkConfig<ItWalletSpecsVersion.V1_4>;
}

export interface FetchDeferredCredentialResponseOptionsV1_5 extends FetchDeferredCredentialResponseOptionsBase {
  config: IoWalletSdkConfig<ItWalletSpecsVersion.V1_5>;
}

export type FetchDeferredCredentialResponseOptions =
  | FetchDeferredCredentialResponseOptionsV1_4
  | FetchDeferredCredentialResponseOptionsV1_5;
