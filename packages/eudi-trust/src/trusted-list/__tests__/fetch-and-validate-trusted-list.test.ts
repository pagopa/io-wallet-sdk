import {
  UnexpectedStatusCodeError,
  ValidationError,
  zJwk,
} from "@pagopa/io-wallet-utils";
import { X509Certificate, generateKeyPairSync } from "node:crypto";
import { describe, expect, it, vi } from "vitest";

import {
  TrustedListXmlOptions,
  createTrustedListXml,
  euLotlXml,
  ojeuLotlCertificates,
  trustedListSnapshotTime,
} from "../../__tests__/trusted-list-fixtures";
import {
  signXml,
  testSigner,
  xadesCallbacks,
} from "../../__tests__/xades-fixtures";
import { XAdESError } from "../../errors";
import { X509CertificateMetadata } from "../../x509/types";
import { TRUSTED_LIST_MEDIA_TYPE, TrustedListProfile } from "../constants";
import {
  ValidateTrustedListOptions,
  fetchTrustedList,
  validateTrustedList,
} from "../fetch-and-validate-trusted-list";

const { EUListOfTrustedLists, EUMemberStateTrustedList } = TrustedListProfile;

const now = new Date("2026-10-13T00:00:00Z");

const metadata: X509CertificateMetadata = {
  organizations: ["Scheme Operator"],
  publicJwk: zJwk.parse(testSigner.publicKey.export({ format: "jwk" })),
};

const signedList = (
  profile = EUMemberStateTrustedList,
  listOptions?: TrustedListXmlOptions,
) => signXml(createTrustedListXml(profile, listOptions));

function options(
  overrides: Partial<ValidateTrustedListOptions> = {},
): ValidateTrustedListOptions {
  return {
    callbacks: {
      ...xadesCallbacks,
      getX509CertificateMetadata: () => metadata,
    },
    now,
    profile: EUMemberStateTrustedList,
    trustedCertificates: [testSigner.certificate],
    xml: signedList(),
    ...overrides,
  };
}

describe("validateTrustedList", () => {
  it("authenticates a Member State Trusted List signed by a trusted certificate", async () => {
    const validateOptions = options();
    const trustedList = await validateTrustedList(validateOptions);

    expect(trustedList.signerCertificate).toBe(testSigner.certificate);
    expect(trustedList.xml).toBe(validateOptions.xml);
    expect(trustedList.document.SchemeInformation.SchemeTerritory).toBe("IT");
  });

  it("authenticates a List of Trusted Lists", async () => {
    const trustedList = await validateTrustedList(
      options({
        profile: EUListOfTrustedLists,
        xml: signedList(EUListOfTrustedLists),
      }),
    );

    expect(trustedList.document.SchemeInformation.SchemeTerritory).toBe("EU");
  });

  it("authenticates the published LOTL against the OJEU certificates", async () => {
    const trustedList = await validateTrustedList({
      callbacks: {
        ...xadesCallbacks,
        getX509CertificateMetadata: (certificate) => {
          const x509 = new X509Certificate(Buffer.from(certificate, "base64"));
          return {
            notAfter: new Date(x509.validTo),
            notBefore: new Date(x509.validFrom),
            organizations: [],
            publicJwk: zJwk.parse(x509.publicKey.export({ format: "jwk" })),
          };
        },
      },
      now: trustedListSnapshotTime,
      profile: EUListOfTrustedLists,
      trustedCertificates: ojeuLotlCertificates,
      xml: euLotlXml,
    });

    expect(ojeuLotlCertificates).toContain(trustedList.signerCertificate);
  });

  it("rejects a malformed Trusted List", async () => {
    await expect(
      validateTrustedList(options({ xml: "<TrustServiceStatusList" })),
    ).rejects.toBeInstanceOf(ValidationError);
  });

  it("rejects a Trusted List of another profile", async () => {
    await expect(
      validateTrustedList(options({ xml: signedList(EUListOfTrustedLists) })),
    ).rejects.toBeInstanceOf(ValidationError);
  });

  it("rejects a Trusted List not yet valid", async () => {
    await expect(
      validateTrustedList(options({ now: new Date("2026-09-30T23:59:59Z") })),
    ).rejects.toMatchObject({ code: "TRUSTED_LIST_NOT_YET_VALID" });
  });

  it("rejects an expired Member State Trusted List", async () => {
    await expect(
      validateTrustedList(options({ now: new Date("2027-01-01T00:00:00Z") })),
    ).rejects.toMatchObject({ code: "EUTL_NEXTUPDATE_PASSED" });
  });

  it("rejects an expired List of Trusted Lists", async () => {
    await expect(
      validateTrustedList(
        options({
          now: new Date("2027-01-01T00:00:00Z"),
          profile: EUListOfTrustedLists,
          xml: signedList(EUListOfTrustedLists),
        }),
      ),
    ).rejects.toMatchObject({ code: "LOTL_NEXTUPDATE_PASSED" });
  });

  it("rejects a closed Trusted List", async () => {
    await expect(
      validateTrustedList(
        options({
          xml: signedList(EUMemberStateTrustedList, { nextUpdate: null }),
        }),
      ),
    ).rejects.toMatchObject({
      code: "EUTL_NEXTUPDATE_PASSED",
      message: "Trusted List is closed",
    });
  });

  it("rejects an invalid signature", async () => {
    const xml = signXml(createTrustedListXml(EUMemberStateTrustedList), {
      privateKey: generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey,
    });

    await expect(validateTrustedList(options({ xml }))).rejects.toBeInstanceOf(
      XAdESError,
    );
  });

  it("rejects a signer certificate not valid at the validation time", async () => {
    const validateOptions = options();
    validateOptions.callbacks.getX509CertificateMetadata = () => ({
      ...metadata,
      notAfter: new Date("2026-10-12T00:00:00Z"),
    });

    await expect(validateTrustedList(validateOptions)).rejects.toMatchObject({
      code: "EUTL_SIGNATURE_VERIFICATION_FAILED",
    });
  });

  it("rejects a Member State Trusted List signer not authenticated by the LOTL", async () => {
    await expect(
      validateTrustedList(options({ trustedCertificates: ["b3RoZXI="] })),
    ).rejects.toMatchObject({
      code: "EUTLSO_SIGNER_CERT_NOT_AUTHENTICATED_BY_LOTL",
    });
  });

  it("rejects a LOTL signer not authenticated by the OJEU", async () => {
    await expect(
      validateTrustedList(
        options({
          profile: EUListOfTrustedLists,
          trustedCertificates: ojeuLotlCertificates,
          xml: signedList(EUListOfTrustedLists),
        }),
      ),
    ).rejects.toMatchObject({
      code: "PIVOT_n_LOTLSO_SIGNER_CERT_NOT_AUTHENTICATED_BY_OJEU",
    });
  });
});

describe("fetchTrustedList", () => {
  const respond = (contentType: string, status = 200) =>
    vi.fn(
      async () =>
        new Response("<TrustServiceStatusList/>", {
          headers: { "Content-Type": contentType },
          status,
        }),
    );

  it.each([
    TRUSTED_LIST_MEDIA_TYPE,
    "application/xml",
    "text/xml; charset=utf-8",
  ])("downloads a Trusted List served as %s", async (contentType) => {
    const fetch = respond(contentType);

    await expect(
      fetchTrustedList({
        callbacks: { fetch },
        trustedListUrl: "https://example.com/tl.xml",
      }),
    ).resolves.toBe("<TrustServiceStatusList/>");
    expect(fetch).toHaveBeenCalledWith(
      "https://example.com/tl.xml",
      expect.objectContaining({
        headers: expect.objectContaining({
          Accept: expect.stringContaining(TRUSTED_LIST_MEDIA_TYPE),
        }),
      }),
    );
  });

  it("rejects an unexpected content type", async () => {
    await expect(
      fetchTrustedList({
        callbacks: { fetch: respond("text/html") },
        trustedListUrl: "https://example.com/tl.xml",
      }),
    ).rejects.toMatchObject({ code: "TRUSTED_LIST_FETCH_FAILED" });
  });

  it("rejects an unexpected status code", async () => {
    await expect(
      fetchTrustedList({
        callbacks: { fetch: respond("application/xml", 404) },
        trustedListUrl: "https://example.com/tl.xml",
      }),
    ).rejects.toBeInstanceOf(UnexpectedStatusCodeError);
  });
});
