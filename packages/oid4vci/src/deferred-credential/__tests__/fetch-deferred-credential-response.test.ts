import {
  IoWalletSdkConfig,
  ItWalletSpecsVersion,
  ItWalletSpecsVersionError,
  ValidationError,
} from "@pagopa/io-wallet-utils";
import { beforeEach, describe, expect, it, vi } from "vitest";

import type { FetchDeferredCredentialResponseOptions } from "../types";

import {
  DeferredCredentialError,
  FetchDeferredCredentialResponseError,
} from "../../errors";
import { createDeferredCredentialRequest } from "../create-deferred-credential-request";
import { fetchDeferredCredentialResponse } from "../fetch-deferred-credential-response";

const jsonResponse = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), {
    headers: { "Content-Type": "application/json" },
    status,
  });

const configFor = <V extends ItWalletSpecsVersion>(version: V) =>
  new IoWalletSdkConfig<V>({ itWalletSpecsVersion: version });

describe("fetchDeferredCredentialResponse", () => {
  const mockFetch = vi.fn();

  const baseOptions = {
    accessToken: "test-access-token",
    callbacks: { fetch: mockFetch },
    config: configFor(ItWalletSpecsVersion.V1_4),
    dPoP: "test-dpop-jwt",
    deferredCredentialEndpoint: "https://issuer.example.com/deferred",
    transactionId: "8xLOxBtZp8",
  } as FetchDeferredCredentialResponseOptions;

  beforeEach(() => {
    mockFetch.mockReset();
  });

  it("sends a POST with the transaction_id and DPoP headers", async () => {
    mockFetch.mockResolvedValue(
      jsonResponse(202, { interval: 60, transaction_id: "8xLOxBtZp8" }),
    );

    await fetchDeferredCredentialResponse(baseOptions);

    expect(mockFetch).toHaveBeenCalledWith(
      "https://issuer.example.com/deferred",
      {
        body: JSON.stringify({ transaction_id: "8xLOxBtZp8" }),
        headers: {
          Authorization: "DPoP test-access-token",
          "Content-Type": "application/json",
          DPoP: "test-dpop-jwt",
        },
        method: "POST",
      },
    );
  });

  it("returns the credentials when the Issuer responds 200", async () => {
    const body = {
      credentials: [{ credential: "sd-jwt-1" }, { credential: "sd-jwt-2" }],
      notification_id: "dab8ef51-fb43-43a5-a5c1-247c93ddb942",
    };
    mockFetch.mockResolvedValue(jsonResponse(200, body));

    await expect(fetchDeferredCredentialResponse(baseOptions)).resolves.toEqual(
      body,
    );
  });

  it("returns transaction_id and the new interval when the Issuer responds 202", async () => {
    const body = { interval: 864000, transaction_id: "8xLOxBtZp8" };
    mockFetch.mockResolvedValue(jsonResponse(202, body));

    await expect(fetchDeferredCredentialResponse(baseOptions)).resolves.toEqual(
      body,
    );
  });

  it("throws DeferredCredentialError exposing the error code on invalid_transaction_id", async () => {
    mockFetch.mockResolvedValue(
      jsonResponse(400, {
        error: "invalid_transaction_id",
        error_description: "The transaction_id is not valid",
      }),
    );

    const error = await fetchDeferredCredentialResponse(baseOptions).catch(
      (e: unknown) => e,
    );

    expect(error).toBeInstanceOf(DeferredCredentialError);
    expect(error).toMatchObject({
      errorCode: "invalid_transaction_id",
      statusCode: 400,
    });
  });

  it("throws ValidationError when a 202 response lacks interval", async () => {
    mockFetch.mockResolvedValue(
      jsonResponse(202, { transaction_id: "8xLOxBtZp8" }),
    );

    await expect(
      fetchDeferredCredentialResponse(baseOptions),
    ).rejects.toBeInstanceOf(ValidationError);
  });

  it("throws ValidationError when a 202 response has a different transaction_id", async () => {
    mockFetch.mockResolvedValue(
      jsonResponse(202, { interval: 60, transaction_id: "another-tx" }),
    );

    await expect(
      fetchDeferredCredentialResponse(baseOptions),
    ).rejects.toBeInstanceOf(ValidationError);
  });

  it("throws ValidationError when a 200 response carries a deferred body", async () => {
    mockFetch.mockResolvedValue(
      jsonResponse(200, { interval: 60, transaction_id: "8xLOxBtZp8" }),
    );

    await expect(
      fetchDeferredCredentialResponse(baseOptions),
    ).rejects.toBeInstanceOf(ValidationError);
  });

  it("throws ValidationError when a 202 response carries credentials", async () => {
    mockFetch.mockResolvedValue(
      jsonResponse(202, { credentials: [{ credential: "sd-jwt-1" }] }),
    );

    await expect(
      fetchDeferredCredentialResponse(baseOptions),
    ).rejects.toBeInstanceOf(ValidationError);
  });

  it("throws ValidationError when transactionId is empty", async () => {
    await expect(
      fetchDeferredCredentialResponse({ ...baseOptions, transactionId: "" }),
    ).rejects.toBeInstanceOf(ValidationError);
    expect(mockFetch).not.toHaveBeenCalled();
  });

  it("wraps network failures in FetchDeferredCredentialResponseError", async () => {
    mockFetch.mockRejectedValue(new Error("network down"));

    await expect(
      fetchDeferredCredentialResponse(baseOptions),
    ).rejects.toBeInstanceOf(FetchDeferredCredentialResponseError);
  });

  it("supports V1_5", async () => {
    const body = { interval: 60, transaction_id: "8xLOxBtZp8" };
    mockFetch.mockResolvedValue(jsonResponse(202, body));

    await expect(
      fetchDeferredCredentialResponse({
        ...baseOptions,
        config: configFor(ItWalletSpecsVersion.V1_5),
      } as FetchDeferredCredentialResponseOptions),
    ).resolves.toEqual(body);
  });

  it.each([ItWalletSpecsVersion.V1_0, ItWalletSpecsVersion.V1_3])(
    "throws ItWalletSpecsVersionError for %s",
    async (version) => {
      await expect(
        fetchDeferredCredentialResponse({
          ...baseOptions,
          config: configFor(version),
        } as unknown as FetchDeferredCredentialResponseOptions),
      ).rejects.toBeInstanceOf(ItWalletSpecsVersionError);
      expect(mockFetch).not.toHaveBeenCalled();
    },
  );
});

describe("createDeferredCredentialRequest", () => {
  it("builds the request body", () => {
    expect(
      createDeferredCredentialRequest({
        config: configFor(ItWalletSpecsVersion.V1_4),
        transactionId: "8xLOxBtZp8",
      }),
    ).toEqual({ transaction_id: "8xLOxBtZp8" });
  });
});
