import {
  ItWalletSpecsVersion,
  ItWalletSpecsVersionError,
  UnexpectedStatusCodeError,
  ValidationError,
  createVersionDispatcher,
} from "@pagopa/io-wallet-utils";

import type {
  SendNotificationOptions,
  SendNotificationOptionsV1_4,
} from "./types";

import { SendNotificationError } from "../errors";
import * as V1_4 from "./v1.4/send-notification";

const SUPPORTED_VERSIONS = [
  ItWalletSpecsVersion.V1_4,
  ItWalletSpecsVersion.V1_5,
] as const;

const unsupported = (options: SendNotificationOptions) => {
  throw new ItWalletSpecsVersionError(
    "sendNotification",
    options.config.itWalletSpecsVersion,
    SUPPORTED_VERSIONS,
  );
};

const dispatchSendNotification = createVersionDispatcher<
  SendNotificationOptions,
  Promise<void>
>({
  [ItWalletSpecsVersion.V1_0]: unsupported,
  [ItWalletSpecsVersion.V1_3]: unsupported,
  [ItWalletSpecsVersion.V1_4]: (o) =>
    V1_4.sendNotification(o as SendNotificationOptionsV1_4),
  // V1_5 (specs 1.5.0) reuses V1_4: the Notification Endpoint is unchanged since 1.4.7.
  [ItWalletSpecsVersion.V1_5]: (o) =>
    V1_4.sendNotification(o as SendNotificationOptionsV1_4),
});

/**
 * Notifies the Credential Issuer about the outcome of a credential issuance (IT-Wallet 1.4.7+).
 *
 * Sends `POST { notification_id, event, event_description? }` to the `notification_endpoint`,
 * authenticated with the DPoP-bound Access Token and DPoP proof, and expects HTTP 204.
 *
 * Events:
 * - `credential_accepted`: the credential was successfully stored;
 * - `credential_deleted`: the issuance was unsuccessful because of a User action;
 * - `credential_failure`: any other unsuccessful case.
 *
 * In batch issuance, a single `notification_id` covers all the issued credentials.
 *
 * @param options - Version config, endpoint, Access Token, DPoP proof, notification values and fetch callback
 * @throws {NotificationError} If the HTTP status is not 204 (e.g. `400 invalid_notification_id`, see `errorCode`)
 * @throws {ValidationError} If the notification request values are invalid
 * @throws {ItWalletSpecsVersionError} If the configured version does not support the Notification Endpoint
 * @throws {SendNotificationError} For unexpected errors
 */
export async function sendNotification(
  options: SendNotificationOptions,
): Promise<void> {
  try {
    await dispatchSendNotification(options);
  } catch (error) {
    if (
      error instanceof UnexpectedStatusCodeError ||
      error instanceof ValidationError ||
      error instanceof ItWalletSpecsVersionError
    ) {
      throw error;
    }
    throw new SendNotificationError(
      `Unexpected error during notification request: ${
        error instanceof Error ? error.message : String(error)
      }`,
      { cause: error },
    );
  }
}
