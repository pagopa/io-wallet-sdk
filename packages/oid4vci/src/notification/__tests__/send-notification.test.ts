import {
  IoWalletSdkConfig,
  ItWalletSpecsVersion,
  ItWalletSpecsVersionError,
  ValidationError,
} from "@pagopa/io-wallet-utils";
import { beforeEach, describe, expect, it, vi } from "vitest";

import type { SendNotificationOptions } from "../types";

import { NotificationError, SendNotificationError } from "../../errors";
import { createNotificationRequest } from "../create-notification-request";
import { sendNotification } from "../send-notification";

const configFor = <V extends ItWalletSpecsVersion>(version: V) =>
  new IoWalletSdkConfig<V>({ itWalletSpecsVersion: version });

describe("sendNotification", () => {
  const mockFetch = vi.fn();

  const baseOptions = {
    accessToken: "test-access-token",
    callbacks: { fetch: mockFetch },
    config: configFor(ItWalletSpecsVersion.V1_4),
    dPoP: "test-dpop-jwt",
    event: "credential_accepted",
    notificationEndpoint: "https://issuer.example.com/notification",
    notificationId: "dab8ef51-fb43-43a5-a5c1-247c93ddb942",
  } as SendNotificationOptions;

  beforeEach(() => {
    mockFetch.mockReset();
  });

  it("sends the notification and resolves on 204", async () => {
    mockFetch.mockResolvedValue(new Response(null, { status: 204 }));

    await expect(sendNotification(baseOptions)).resolves.toBeUndefined();
    expect(mockFetch).toHaveBeenCalledWith(
      "https://issuer.example.com/notification",
      {
        body: JSON.stringify({
          event: "credential_accepted",
          notification_id: "dab8ef51-fb43-43a5-a5c1-247c93ddb942",
        }),
        headers: {
          Authorization: "DPoP test-access-token",
          "Content-Type": "application/json",
          DPoP: "test-dpop-jwt",
        },
        method: "POST",
      },
    );
  });

  it("throws NotificationError exposing the error code on invalid_notification_id", async () => {
    mockFetch.mockResolvedValue(
      new Response(
        JSON.stringify({
          error: "invalid_notification_id",
          error_description: "The notification_id field is not valid",
        }),
        { headers: { "Content-Type": "application/json" }, status: 400 },
      ),
    );

    const error = await sendNotification(baseOptions).catch((e: unknown) => e);

    expect(error).toBeInstanceOf(NotificationError);
    expect(error).toMatchObject({
      errorCode: "invalid_notification_id",
      statusCode: 400,
    });
  });

  it("throws NotificationError when the Issuer responds 200 instead of 204", async () => {
    mockFetch.mockResolvedValue(new Response("{}", { status: 200 }));

    await expect(sendNotification(baseOptions)).rejects.toBeInstanceOf(
      NotificationError,
    );
  });

  it("wraps network failures in SendNotificationError", async () => {
    mockFetch.mockRejectedValue(new Error("network down"));

    await expect(sendNotification(baseOptions)).rejects.toBeInstanceOf(
      SendNotificationError,
    );
  });

  it("supports V1_5", async () => {
    mockFetch.mockResolvedValue(new Response(null, { status: 204 }));

    await expect(
      sendNotification({
        ...baseOptions,
        config: configFor(ItWalletSpecsVersion.V1_5),
      } as SendNotificationOptions),
    ).resolves.toBeUndefined();
  });

  it.each([ItWalletSpecsVersion.V1_0, ItWalletSpecsVersion.V1_3])(
    "throws ItWalletSpecsVersionError for %s",
    async (version) => {
      await expect(
        sendNotification({
          ...baseOptions,
          config: configFor(version),
        } as unknown as SendNotificationOptions),
      ).rejects.toBeInstanceOf(ItWalletSpecsVersionError);
      expect(mockFetch).not.toHaveBeenCalled();
    },
  );
});

describe("createNotificationRequest", () => {
  const config = configFor(ItWalletSpecsVersion.V1_4);

  it("includes event_description when provided", () => {
    expect(
      createNotificationRequest({
        config,
        event: "credential_failure",
        eventDescription: "Credential verification failed",
        notificationId: "n-1",
      }),
    ).toEqual({
      event: "credential_failure",
      event_description: "Credential verification failed",
      notification_id: "n-1",
    });
  });

  it.each(['quote "', "backslash \\", "accented è", "newline\n"])(
    "rejects event_description with disallowed characters: %j",
    (eventDescription) => {
      expect(() =>
        createNotificationRequest({
          config,
          event: "credential_deleted",
          eventDescription,
          notificationId: "n-1",
        }),
      ).toThrow(ValidationError);
    },
  );

  it("rejects unknown events", () => {
    expect(() =>
      createNotificationRequest({
        config,
        event: "credential_revoked" as "credential_accepted",
        notificationId: "n-1",
      }),
    ).toThrow(ValidationError);
  });
});
