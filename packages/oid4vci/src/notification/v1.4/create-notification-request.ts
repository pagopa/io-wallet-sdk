import { parseWithErrorHandling } from "@pagopa/io-wallet-utils";

import type { CreateNotificationRequestOptionsV1_4 } from "../types";

import {
  type NotificationRequestV1_4,
  zNotificationRequestV1_4,
} from "../z-notification";

export function createNotificationRequest(
  options: CreateNotificationRequestOptionsV1_4,
): NotificationRequestV1_4 {
  return parseWithErrorHandling(
    zNotificationRequestV1_4,
    {
      event: options.event,
      event_description: options.eventDescription,
      notification_id: options.notificationId,
    },
    "Invalid notification request",
  );
}
