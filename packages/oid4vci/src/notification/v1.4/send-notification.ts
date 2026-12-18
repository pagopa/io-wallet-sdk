import {
  CONTENT_TYPES,
  HEADERS,
  createFetcher,
  hasStatusOrThrow,
} from "@pagopa/io-wallet-utils";

import type { SendNotificationOptionsV1_4 } from "../types";

import { NotificationError } from "../../errors";
import { createNotificationRequest } from "./create-notification-request";

export async function sendNotification(
  options: SendNotificationOptionsV1_4,
): Promise<void> {
  const notificationRequest = createNotificationRequest(options);

  const fetch = createFetcher(options.callbacks.fetch);
  const response = await fetch(options.notificationEndpoint, {
    body: JSON.stringify(notificationRequest),
    headers: {
      [HEADERS.AUTHORIZATION]: `DPoP ${options.accessToken}`,
      [HEADERS.CONTENT_TYPE]: CONTENT_TYPES.JSON,
      [HEADERS.DPOP]: options.dPoP,
    },
    method: "POST",
  });

  await hasStatusOrThrow(204, NotificationError)(response);
}
