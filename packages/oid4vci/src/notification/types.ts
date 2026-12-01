import type {
  CallbackContext,
  IoWalletSdkConfig,
  ItWalletSpecsVersion,
} from "@pagopa/io-wallet-utils";

import type { NotificationEventV1_4 } from "./z-notification";

interface CreateNotificationRequestOptionsBase {
  /** Notification event to send to the Credential Issuer. */
  event: NotificationEventV1_4;
  /**
   * Optional human-readable ASCII description of the event.
   * It SHOULD NOT disclose User behavior or the status of the device.
   */
  eventDescription?: string;
  /** The `notification_id` received in the Credential Response. */
  notificationId: string;
}

export interface CreateNotificationRequestOptionsV1_4 extends CreateNotificationRequestOptionsBase {
  config: IoWalletSdkConfig<ItWalletSpecsVersion.V1_4>;
}

export interface CreateNotificationRequestOptionsV1_5 extends CreateNotificationRequestOptionsBase {
  config: IoWalletSdkConfig<ItWalletSpecsVersion.V1_5>;
}

export type CreateNotificationRequestOptions =
  | CreateNotificationRequestOptionsV1_4
  | CreateNotificationRequestOptionsV1_5;

interface SendNotificationOptionsBase extends CreateNotificationRequestOptionsBase {
  /** DPoP-bound Access Token, bound to the same DPoP key used during the issuance flow. */
  accessToken: string;
  callbacks: Pick<CallbackContext, "fetch">;
  /** DPoP proof for the Notification Endpoint, including the `ath` claim. */
  dPoP: string;
  /** The `notification_endpoint` from the Credential Issuer metadata. */
  notificationEndpoint: string;
}

export interface SendNotificationOptionsV1_4 extends SendNotificationOptionsBase {
  config: IoWalletSdkConfig<ItWalletSpecsVersion.V1_4>;
}

export interface SendNotificationOptionsV1_5 extends SendNotificationOptionsBase {
  config: IoWalletSdkConfig<ItWalletSpecsVersion.V1_5>;
}

export type SendNotificationOptions =
  | SendNotificationOptionsV1_4
  | SendNotificationOptionsV1_5;
