import { z } from "zod";

export const zDeferredCredentialRequestV1_4 = z.strictObject({
  transaction_id: z
    .string()
    .nonempty()
    .describe(
      "REQUIRED. String identifying a Deferred Issuance transaction, as returned by the Credential Endpoint.",
    ),
});

export type DeferredCredentialRequestV1_4 = z.infer<
  typeof zDeferredCredentialRequestV1_4
>;

export type DeferredCredentialRequest = DeferredCredentialRequestV1_4;
