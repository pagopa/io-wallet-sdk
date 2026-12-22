import {
  ItWalletSpecsVersion,
  ItWalletSpecsVersionError,
  createVersionDispatcher,
} from "@pagopa/io-wallet-utils";

import type {
  CreateNotificationRequestOptions,
  CreateNotificationRequestOptionsV1_4,
} from "./types";
import type { NotificationRequest } from "./z-notification";

import * as V1_4 from "./v1.4/create-notification-request";

const SUPPORTED_VERSIONS = [
  ItWalletSpecsVersion.V1_4,
  ItWalletSpecsVersion.V1_5,
] as const;

const unsupported = (options: CreateNotificationRequestOptions) => {
  throw new ItWalletSpecsVersionError(
    "createNotificationRequest",
    options.config.itWalletSpecsVersion,
    SUPPORTED_VERSIONS,
  );
};

const dispatchCreateNotificationRequest = createVersionDispatcher<
  CreateNotificationRequestOptions,
  NotificationRequest
>({
  [ItWalletSpecsVersion.V1_0]: unsupported,
  [ItWalletSpecsVersion.V1_3]: unsupported,
  [ItWalletSpecsVersion.V1_4]: (o) =>
    V1_4.createNotificationRequest(o as CreateNotificationRequestOptionsV1_4),
  // V1_5 (specs 1.5.0) reuses V1_4: the Notification Endpoint is unchanged since 1.4.7.
  [ItWalletSpecsVersion.V1_5]: (o) =>
    V1_4.createNotificationRequest(o as CreateNotificationRequestOptionsV1_4),
});

/**
 * Creates the body of a Notification Request (IT-Wallet 1.4.7+).
 *
 * Low-level utility for consumers that perform the HTTP call themselves:
 * send it as `application/json` with `POST` to the `notification_endpoint`,
 * using the `Authorization: DPoP <access_token>` and `DPoP` headers. The Issuer responds with HTTP 204.
 *
 * @param options - Version config, `notificationId`, `event` and optional `eventDescription`
 * @returns The Notification Request body (`{ notification_id, event, event_description? }`)
 * @throws {ValidationError} If the values are invalid (e.g. `eventDescription` outside the allowed ASCII set)
 * @throws {ItWalletSpecsVersionError} If the configured version does not support the Notification Endpoint
 */
export function createNotificationRequest(
  options: CreateNotificationRequestOptions,
): NotificationRequest {
  return dispatchCreateNotificationRequest(options);
}
