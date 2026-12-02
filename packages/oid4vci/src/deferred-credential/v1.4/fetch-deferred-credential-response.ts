import {
  CONTENT_TYPES,
  HEADERS,
  createFetcher,
  hasStatusOrThrow,
  parseWithErrorHandling,
} from "@pagopa/io-wallet-utils";

import type { FetchDeferredCredentialResponseOptionsV1_4 } from "../types";

import {
  type CredentialResponseV1_3,
  zCredentialResponseV1_3,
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

  return parseWithErrorHandling(
    zCredentialResponseV1_3,
    await response.json(),
    "Failed to parse deferred credential response (v1.4)",
  );
}
