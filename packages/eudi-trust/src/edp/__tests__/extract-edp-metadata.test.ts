import { aptitudeCredentialIssuerMetadata } from "@pagopa/io-wallet-oid-federation";
import { describe, expect, it } from "vitest";

import { EDPError, extractEDPMetadata } from "../..";

const policy = {
  authorized_parties: [{ subject_dn: "CN=Library,O=Example University,C=IT" }],
  extension: { future: true },
  policy_info_url: "https://issuer.example/policy-info",
  policy_type: "authorized_rp_only",
  policy_uri: "https://issuer.example/policies/student-card",
};

const cardConfiguration = {
  format: "dc+sd-jwt",
  vct: "https://issuer.example/types/student-card",
};

const { credential_configurations_supported: configurations } =
  aptitudeCredentialIssuerMetadata.parse({
    credential_configurations_supported: {
      card: {
        ...cardConfiguration,
        credential_metadata: { embedded_disclosure_policy: policy },
      },
      otherCard: {
        ...cardConfiguration,
        credential_metadata: {
          embedded_disclosure_policy: {
            policy_type: "no_policy",
            policy_uri: "https://issuer.example/policies/other-card",
          },
        },
      },
      withoutCredentialMetadata: cardConfiguration,
      withoutPolicy: { ...cardConfiguration, credential_metadata: {} },
    },
    credential_endpoint: "https://issuer.example/credential",
    credential_issuer: "https://issuer.example",
    nonce_endpoint: "https://issuer.example/nonce",
  });

describe("extractEDPMetadata", () => {
  it("returns the full policy for the selected configuration", () => {
    const result = extractEDPMetadata(configurations, "card");

    expect(result).toEqual(policy);
    expect(extractEDPMetadata(configurations, "otherCard")).toMatchObject({
      policy_type: "no_policy",
    });
  });

  it.each(["withoutPolicy", "withoutCredentialMetadata"])(
    "returns undefined for %s",
    (id) => {
      expect(extractEDPMetadata(configurations, id)).toBeUndefined();
    },
  );

  it.each(["missing", "other_id"])(
    "rejects an unknown configuration ID (%s)",
    (id) => {
      const extract = () => extractEDPMetadata(configurations, id);

      expect(extract).toThrow(EDPError);
      expect(extract).toThrow(
        expect.objectContaining({
          code: "CREDENTIAL_CONFIGURATION_NOT_FOUND",
        }),
      );
    },
  );
});
