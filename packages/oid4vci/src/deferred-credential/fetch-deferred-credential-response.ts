import {
  ItWalletSpecsVersion,
  ItWalletSpecsVersionError,
  UnexpectedStatusCodeError,
  ValidationError,
  createVersionDispatcher,
} from "@pagopa/io-wallet-utils";

import type {
  FetchDeferredCredentialResponseOptions,
  FetchDeferredCredentialResponseOptionsV1_4,
} from "./types";

import { CredentialResponseV1_3 } from "../credential-response/z-credential-response";
import { FetchDeferredCredentialResponseError } from "../errors";
import * as V1_4 from "./v1.4/fetch-deferred-credential-response";

const SUPPORTED_VERSIONS = [
  ItWalletSpecsVersion.V1_4,
  ItWalletSpecsVersion.V1_5,
] as const;

const unsupported = (options: FetchDeferredCredentialResponseOptions) => {
  throw new ItWalletSpecsVersionError(
    "fetchDeferredCredentialResponse",
    options.config.itWalletSpecsVersion,
    SUPPORTED_VERSIONS,
  );
};

const dispatchFetchDeferredCredentialResponse = createVersionDispatcher<
  FetchDeferredCredentialResponseOptions,
  Promise<CredentialResponseV1_3>
>({
  [ItWalletSpecsVersion.V1_0]: unsupported,
  [ItWalletSpecsVersion.V1_3]: unsupported,
  [ItWalletSpecsVersion.V1_4]: (o) =>
    V1_4.fetchDeferredCredentialResponse(
      o as FetchDeferredCredentialResponseOptionsV1_4,
    ),
  // V1_5 (specs 1.5.0) reuses V1_4: the Deferred Endpoint is unchanged since 1.4.7.
  [ItWalletSpecsVersion.V1_5]: (o) =>
    V1_4.fetchDeferredCredentialResponse(
      o as FetchDeferredCredentialResponseOptionsV1_4,
    ),
});

/**
 * Fetches a deferred credential from the Credential Issuer's Deferred Endpoint (IT-Wallet 1.4.7+).
 *
 * Sends `POST { transaction_id }` authenticated with the DPoP-bound Access Token and DPoP proof.
 * The Issuer responds with:
 * - HTTP 200 and `{ credentials, notification_id? }` when the credential is ready;
 * - HTTP 202 and `{ transaction_id, interval }` when it still needs more time: retry after `interval` seconds.
 *
 * The response body is validated against the schema matching the HTTP status, and on 202
 * the returned `transaction_id` MUST match the one in the request.
 * Use `"credentials" in response` to distinguish the two cases.
 *
 * @param options - Version config, endpoint, Access Token, DPoP proof, `transactionId` and fetch callback
 * @returns The parsed immediate or deferred credential response
 * @throws {DeferredCredentialError} If the HTTP status is not 200 or 202 (e.g. `400 invalid_transaction_id`, see `errorCode`)
 * @throws {ValidationError} If the request or response validation fails, or the 202 `transaction_id` does not match the request
 * @throws {ItWalletSpecsVersionError} If the configured version does not support the Deferred Endpoint
 * @throws {FetchDeferredCredentialResponseError} For unexpected errors
 */
export async function fetchDeferredCredentialResponse(
  options: FetchDeferredCredentialResponseOptions,
): Promise<CredentialResponseV1_3> {
  try {
    return await dispatchFetchDeferredCredentialResponse(options);
  } catch (error) {
    if (
      error instanceof UnexpectedStatusCodeError ||
      error instanceof ValidationError ||
      error instanceof ItWalletSpecsVersionError
    ) {
      throw error;
    }
    throw new FetchDeferredCredentialResponseError(
      `Unexpected error during deferred credential response: ${
        error instanceof Error ? error.message : String(error)
      }`,
      { cause: error },
    );
  }
}
