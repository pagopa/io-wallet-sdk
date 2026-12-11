import { z } from "zod";

export const zCredentialObject = z.object({
  credential: z.string(),
});

export type CredentialObject = z.infer<typeof zCredentialObject>;

// The SDK previously used z.strictObject() to enforce the response field list in
// IT-Wallet §12.2.2.5.2 and §13.2.2.5.2.
// OpenID4VCI 1.0 §8.3 allows additional response parameters and requires the
// Wallet to ignore unrecognized parameters.
// https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.3
export const zImmediateCredentialResponse = z
  .looseObject({
    interval: z.never().exactOptional(),
    lead_time: z.never().exactOptional(),
    transaction_id: z.never().exactOptional(),
  })
  .pipe(
    z.object({
      credentials: z
        .array(zCredentialObject)
        .nonempty()
        .describe(
          "Conditional. Array of issued Digital Credentials as JSON objects with `credential` member containing encoded credential string. Present for immediate issuance (HTTP 200).",
        ),
      notification_id: z
        .string()
        .optional()
        .describe(
          "OPTIONAL. Identifier for notification requests. Only present with credentials parameter.",
        ),
    }),
  );

export type ImmediateCredentialResponse = z.infer<
  typeof zImmediateCredentialResponse
>;
