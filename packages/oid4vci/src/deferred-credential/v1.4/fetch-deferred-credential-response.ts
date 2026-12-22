import {
  CONTENT_TYPES,
  HEADERS,
  ValidationError,
  createFetcher,
  hasStatusOrThrow,
  parseWithErrorHandling,
} from "@pagopa/io-wallet-utils";

import type { FetchDeferredCredentialResponseOptionsV1_4 } from "../types";

import {
  type CredentialResponseV1_3,
  zDeferredCredentialResponseV1_3,
  zImmediateCredentialResponse,
} from "../../credential-response/z-credential-response";
import { DeferredCredentialError } from "../../errors";
import { createDeferredCredentialRequest } from "./create-deferred-credential-request";

export async function fetchDeferredCredentialResponse(
  options: FetchDeferredCredentialResponseOptionsV1_4,
): Promise<CredentialResponseV1_3> {
  const deferredCredentialRequest = createDeferredCredentialRequest(options);

  const fetch = createFetcher(options.callbacks.fetch);
  const response = await fetch(options.deferredCredentialEndpoint, {
    body: JSON.stringify(deferredCredentialRequest),
    headers: {
      [HEADERS.AUTHORIZATION]: `DPoP ${options.accessToken}`,
      [HEADERS.CONTENT_TYPE]: CONTENT_TYPES.JSON,
      [HEADERS.DPOP]: options.dPoP,
    },
    method: "POST",
  });

  await hasStatusOrThrow([200, 202], DeferredCredentialError)(response);

  const responseJson = await response.json();

  if (response.status === 200) {
    return parseWithErrorHandling(
      zImmediateCredentialResponse,
      responseJson,
      "Failed to parse deferred credential response with HTTP 200 (v1.4)",
    );
  }

  const deferredResponse = parseWithErrorHandling(
    zDeferredCredentialResponseV1_3,
    responseJson,
    "Failed to parse deferred credential response with HTTP 202 (v1.4)",
  );

  if (
    deferredResponse.transaction_id !== deferredCredentialRequest.transaction_id
  ) {
    throw new ValidationError(
      "Deferred credential response transaction_id does not match the request",
    );
  }

  return deferredResponse;
}
