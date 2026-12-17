import {
  ItWalletSpecsVersion,
  ItWalletSpecsVersionError,
  createVersionDispatcher,
} from "@pagopa/io-wallet-utils";

import type {
  CreateDeferredCredentialRequestOptions,
  CreateDeferredCredentialRequestOptionsV1_4,
} from "./types";
import type { DeferredCredentialRequest } from "./z-deferred-credential-request";

import * as V1_4 from "./v1.4/create-deferred-credential-request";

const SUPPORTED_VERSIONS = [
  ItWalletSpecsVersion.V1_4,
  ItWalletSpecsVersion.V1_5,
] as const;

const unsupported = (options: CreateDeferredCredentialRequestOptions) => {
  throw new ItWalletSpecsVersionError(
    "createDeferredCredentialRequest",
    options.config.itWalletSpecsVersion,
    SUPPORTED_VERSIONS,
  );
};

const dispatchCreateDeferredCredentialRequest = createVersionDispatcher<
  CreateDeferredCredentialRequestOptions,
  DeferredCredentialRequest
>({
  [ItWalletSpecsVersion.V1_0]: unsupported,
  [ItWalletSpecsVersion.V1_3]: unsupported,
  [ItWalletSpecsVersion.V1_4]: (o) =>
    V1_4.createDeferredCredentialRequest(
      o as CreateDeferredCredentialRequestOptionsV1_4,
    ),
  // V1_5 (specs 1.5.0) reuses V1_4: the Deferred Endpoint is unchanged since 1.4.7.
  [ItWalletSpecsVersion.V1_5]: (o) =>
    V1_4.createDeferredCredentialRequest(
      o as CreateDeferredCredentialRequestOptionsV1_4,
    ),
});

/**
 * Creates the body of a Deferred Credential Request (IT-Wallet 1.4.7+).
 *
 * Low-level utility for consumers that perform the HTTP call themselves:
 * send it as `application/json` with `POST` to the `deferred_credential_endpoint`,
 * using the `Authorization: DPoP <access_token>` and `DPoP` headers.
 *
 * @param options - Version config and the `transaction_id` returned by the Credential Endpoint
 * @returns The Deferred Credential Request body (`{ transaction_id }`)
 * @throws {ValidationError} If `transactionId` is empty
 * @throws {ItWalletSpecsVersionError} If the configured version does not support the Deferred Endpoint
 */
export function createDeferredCredentialRequest(
  options: CreateDeferredCredentialRequestOptions,
): DeferredCredentialRequest {
  return dispatchCreateDeferredCredentialRequest(options);
}
