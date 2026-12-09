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
import {
  TL_TYPES,
  TRUSTED_LIST_MEDIA_TYPE,
  TrustedListProfile,
} from "../constants";
import {
  ValidateTrustedListOptions,
  fetchAndValidateLOTL,
  fetchAndValidateTrustedList,
  fetchTrustedList,
  validateTrustedList,
} from "../fetch-and-validate-trusted-list";

const { EUListOfTrustedLists, EUMemberStateTrustedList } = TrustedListProfile;

const now = new Date("2026-10-13T00:00:00Z");

const metadata: X509CertificateMetadata = {
  organizations: ["Scheme Operator"],
  publicJwk: zJwk.parse(testSigner.publicKey.export({ format: "jwk" })),
};

const LOTL_URL = "https://ec.europa.eu/tools/lotl/eu-lotl.xml";
const IT_TL_URL = "https://example.com/tl-it.xml";

const pointer = (
  territory: string,
  location: string,
  certificates = [testSigner.certificate],
  mimeType = TRUSTED_LIST_MEDIA_TYPE,
) => ({
  certificates,
  location,
  mimeType,
  territory,
  tslType:
    TL_TYPES[
      territory === "EU" ? EUListOfTrustedLists : EUMemberStateTrustedList
    ],
});

const lotlPointers = [
  pointer("EU", LOTL_URL),
  pointer("IT", "https://example.com/tl-it.pdf", ["cGRm"], "application/pdf"),
  pointer("IT", IT_TL_URL),
];

const signedList = (
  profile = EUMemberStateTrustedList,
  listOptions?: TrustedListXmlOptions,
) =>
  signXml(
    createTrustedListXml(profile, {
      ...(profile === EUListOfTrustedLists && { pointers: lotlPointers }),
      ...listOptions,
    }),
  );

const serve = (files: Record<string, string>) =>
  vi.fn(async (url: string) =>
    files[url]
      ? new Response(files[url], {
          headers: { "Content-Type": TRUSTED_LIST_MEDIA_TYPE },
        })
      : new Response("Not Found", { status: 404 }),
  ) as unknown as typeof fetch;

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
    expect(trustedList.warnings).toEqual([]);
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

  it("accepts an expired Member State Trusted List with a warning", async () => {
    const trustedList = await validateTrustedList(
      options({ now: new Date("2027-01-01T00:00:00Z") }),
    );

    expect(trustedList.warnings).toEqual(["WARNING_EUTL_NEXTUPDATE_PASSED"]);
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
    ).rejects.toMatchObject({ code: "TRUSTED_LIST_CLOSED" });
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

  it("rejects a LOTL signer not listed in the LOTL pointer to itself", async () => {
    await expect(
      validateTrustedList(
        options({
          profile: EUListOfTrustedLists,
          xml: signedList(EUListOfTrustedLists, {
            pointers: [pointer("EU", LOTL_URL, ["b3RoZXI="])],
          }),
        }),
      ),
    ).rejects.toMatchObject({
      code: "LOTL_SIGNER_CERT_NOT_AUTHENTICATED_BY_LOTL",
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

describe("fetchAndValidateLOTL", () => {
  const { callbacks } = options();
  const lotlXml = signedList(EUListOfTrustedLists);

  it("fetches and authenticates the LOTL", async () => {
    const fetch = serve({ [LOTL_URL]: lotlXml });

    const lotl = await fetchAndValidateLOTL({
      callbacks: { ...callbacks, fetch },
      lotlUrl: LOTL_URL,
      now,
      trustedCertificates: [testSigner.certificate],
    });

    expect(lotl.xml).toBe(lotlXml);
    expect(fetch).toHaveBeenCalledOnce();
  });

  it("accepts a LOTL identical to the one at the location of its pointer", async () => {
    const fetch = serve({
      [LOTL_URL]: lotlXml,
      "https://example.com/old-lotl.xml": lotlXml,
    });

    await expect(
      fetchAndValidateLOTL({
        callbacks: { ...callbacks, fetch },
        lotlUrl: "https://example.com/old-lotl.xml",
        now,
        trustedCertificates: [testSigner.certificate],
      }),
    ).resolves.toMatchObject({ xml: lotlXml });
  });

  it("rejects a LOTL differing from the one at the location of its pointer", async () => {
    const fetch = serve({
      [LOTL_URL]: signedList(EUListOfTrustedLists, {
        listIssueDateTime: "2026-10-02T00:00:00Z",
      }),
      "https://example.com/old-lotl.xml": lotlXml,
    });

    await expect(
      fetchAndValidateLOTL({
        callbacks: { ...callbacks, fetch },
        lotlUrl: "https://example.com/old-lotl.xml",
        now,
        trustedCertificates: [testSigner.certificate],
      }),
    ).rejects.toMatchObject({ code: "LOTL_FILE_CONFLICT" });
  });
});

describe("fetchAndValidateTrustedList", () => {
  const { callbacks } = options();

  const validateLotl = (pointers = lotlPointers) =>
    validateTrustedList(
      options({
        profile: EUListOfTrustedLists,
        xml: signedList(EUListOfTrustedLists, { pointers }),
      }),
    );

  it("fetches the Member State Trusted List from the XML pointer of the LOTL", async () => {
    const tlXml = signedList();
    const fetch = serve({ [IT_TL_URL]: tlXml });

    const trustedList = await fetchAndValidateTrustedList({
      callbacks: { ...callbacks, fetch },
      lotl: await validateLotl(),
      now,
      schemeTerritory: "IT",
    });

    expect(trustedList.xml).toBe(tlXml);
    expect(fetch).toHaveBeenCalledWith(IT_TL_URL, expect.anything());
  });

  it("rejects a Trusted List signer not in the certificates of its pointer", async () => {
    const lotl = await validateLotl([
      pointer("EU", LOTL_URL),
      pointer("IT", IT_TL_URL, ["b3RoZXI="]),
    ]);

    await expect(
      fetchAndValidateTrustedList({
        callbacks: {
          ...callbacks,
          fetch: serve({ [IT_TL_URL]: signedList() }),
        },
        lotl,
        now,
        schemeTerritory: "IT",
      }),
    ).rejects.toMatchObject({
      code: "EUTLSO_SIGNER_CERT_NOT_AUTHENTICATED_BY_LOTL",
    });
  });

  it("rejects a Member State without a pointer in the LOTL", async () => {
    await expect(
      fetchAndValidateTrustedList({
        callbacks: { ...callbacks, fetch: serve({}) },
        lotl: await validateLotl(),
        now,
        schemeTerritory: "FR",
      }),
    ).rejects.toMatchObject({ code: "TRUSTED_LIST_POINTER_NOT_FOUND" });
  });

  it("rejects a Trusted List other than the LOTL", async () => {
    await expect(
      fetchAndValidateTrustedList({
        callbacks: { ...callbacks, fetch: serve({}) },
        lotl: await validateTrustedList(options()),
        now,
        schemeTerritory: "IT",
      }),
    ).rejects.toMatchObject({ code: "UNEXPECTED_TRUSTED_LIST_TYPE" });
  });
});

describe("fetchTrustedList", () => {
  const respond = (contentType?: string, status = 200) =>
    vi.fn(
      async () =>
        new Response(new TextEncoder().encode("<TrustServiceStatusList/>"), {
          headers: contentType ? { "Content-Type": contentType } : {},
          status,
        }),
    );

  it("prefers the ETSI media type and accepts any other", async () => {
    const fetch = respond(TRUSTED_LIST_MEDIA_TYPE);

    await fetchTrustedList({
      callbacks: { fetch },
      trustedListUrl: "https://example.com/tl.xml",
    });

    expect(fetch).toHaveBeenCalledWith("https://example.com/tl.xml", {
      headers: { Accept: `${TRUSTED_LIST_MEDIA_TYPE}, */*;q=0.1` },
    });
  });

  it.each([
    TRUSTED_LIST_MEDIA_TYPE,
    "application/xml",
    "text/plain",
    undefined,
  ])("downloads a Trusted List served as %s", async (contentType) => {
    await expect(
      fetchTrustedList({
        callbacks: { fetch: respond(contentType) },
        trustedListUrl: "https://example.com/tl.xml",
      }),
    ).resolves.toBe("<TrustServiceStatusList/>");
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
