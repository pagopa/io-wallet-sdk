import { z } from "zod";

export const zNotificationEventV1_4 = z.enum([
  "credential_accepted",
  "credential_deleted",
  "credential_failure",
]);

export type NotificationEventV1_4 = z.infer<typeof zNotificationEventV1_4>;

export const zNotificationRequestV1_4 = z.object({
  event: zNotificationEventV1_4.describe(
    "REQUIRED. Type of the notification event: credential_accepted, credential_deleted or credential_failure.",
  ),
  event_description: z
    .string()
    // %x20-21 / %x23-5B / %x5D-7E (printable ASCII except '"' and '\')
    .regex(/^[\x20\x21\x23-\x5B\x5D-\x7E]*$/, {
      message:
        "event_description MUST only contain ASCII characters in %x20-21 / %x23-5B / %x5D-7E",
    })
    .optional()
    .describe(
      "OPTIONAL. Human-readable ASCII text providing additional information about the event.",
    ),
  notification_id: z
    .string()
    .nonempty()
    .describe(
      "REQUIRED. The notification_id received in the Credential Response.",
    ),
});

export type NotificationRequestV1_4 = z.infer<typeof zNotificationRequestV1_4>;

export type NotificationEvent = NotificationEventV1_4;
export type NotificationRequest = NotificationRequestV1_4;
