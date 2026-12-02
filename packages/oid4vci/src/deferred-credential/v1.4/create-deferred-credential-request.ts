import { parseWithErrorHandling } from "@pagopa/io-wallet-utils";

import type { CreateDeferredCredentialRequestOptionsV1_4 } from "../types";

import {
  type DeferredCredentialRequestV1_4,
  zDeferredCredentialRequestV1_4,
} from "../z-deferred-credential-request";

export function createDeferredCredentialRequest(
  options: CreateDeferredCredentialRequestOptionsV1_4,
): DeferredCredentialRequestV1_4 {
  return parseWithErrorHandling(
    zDeferredCredentialRequestV1_4,
    { transaction_id: options.transactionId },
    "Invalid deferred credential request",
  );
}
