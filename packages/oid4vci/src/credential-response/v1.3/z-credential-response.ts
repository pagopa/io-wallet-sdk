import { z } from "zod";

import { zImmediateCredentialResponse } from "../z-immediate-credential-response";

// The SDK previously used z.strictObject() to enforce the response field list in
// IT-Wallet §12.2.2.5.2 (release 1.5.0) and §13.2.2.5.2 (current edition).
// OpenID4VCI 1.0 §8.3 allows additional response parameters and requires the
// Wallet to ignore unrecognized parameters.
// https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.3
export const zDeferredCredentialResponseV1_3 = z
  .looseObject({
    credentials: z.never().exactOptional(),
    notification_id: z.never().exactOptional(),
  })
  .pipe(
    z.object({
      interval: z
        .number()
        .int()
        .positive()
        .describe(
          "REQUIRED if transaction_id is present, otherwise it MUST NOT be present. The amount of time (in seconds) required before making a Deferred Credential Request",
        ),
      transaction_id: z.string().nonempty(),
    }),
  );

export type DeferredCredentialResponseV1_3 = z.infer<
  typeof zDeferredCredentialResponseV1_3
>;

export const zCredentialResponseV1_3 = z.union([
  zImmediateCredentialResponse,
  zDeferredCredentialResponseV1_3,
]);

export type CredentialResponseV1_3 = z.infer<typeof zCredentialResponseV1_3>;
