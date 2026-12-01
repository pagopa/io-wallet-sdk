import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";

import {
  AptitudeLoTEProfile,
  type AptitudeLoTESource,
  fetchAndValidateAptitudeLoTE,
  getAptitudeTrustAnchors,
  validateAptitudeLoTE,
  validateCertificateChainAgainstAptitudeLoTE,
} from "..";
import {
  createDocument,
  createOJARecord,
  digitalIdentity,
  entityIdentifier,
  getX509CertificateMetadata,
  localizedURI,
  nextUpdate,
  profiles,
  signDocument,
  signers,
  validationTime,
  verifyJwt,
} from "./aptitude-lote-fixtures";

const callbacks = {
  getX509CertificateMetadata,
  hash: (bytes: Uint8Array) => createHash("sha256").update(bytes).digest(),
  verifyJwt,
};
const pid = AptitudeLoTEProfile.EUPIDProvidersList;
const wrpac = AptitudeLoTEProfile.EUWRPACProvidersList;
const qeaa = AptitudeLoTEProfile.EUQEAAProvidersList;
const pidRecord = createOJARecord(pid);
function required<T>(value: T | undefined): T {
  if (value === undefined) throw new Error("Missing fixture value");
  return value;
}

const jsonSource = (jwt: string): AptitudeLoTESource => ({
  format: "json",
  jwt,
});
const validatePID = (jwt = signDocument(createDocument(pidRecord))) =>
  validateAptitudeLoTE({
    callbacks,
    now: validationTime,
    ojaRecord: pidRecord,
    profile: pid,
    source: jsonSource(jwt),
  });

describe("APTITUDE LoTE JSON validation", () => {
  it.each(profiles)(
    "authenticates a signed %s LoTE",
    async (profile, _status, _community, _provider, service) => {
      const ojaRecord = createOJARecord(profile);
      const lote = await validateAptitudeLoTE({
        callbacks,
        now: validationTime,
        ojaRecord,
        profile,
        source: jsonSource(signDocument(createDocument(ojaRecord))),
      });

      const serviceIdentifier =
        service === "Register" ? service : `${service}/Issuance`;
      expect(lote).toMatchObject({
        format: "json",
        profile,
        signerCertificate: signers.current.certificate,
      });
      expect(
        getAptitudeTrustAnchors({
          issuerOrganizationIdentifier: entityIdentifier,
          lote,
          now: validationTime,
          ojaRecord,
          serviceTypeIdentifier: `http://uri.etsi.org/SvcType/${serviceIdentifier}`,
        }),
      ).toEqual([signers.anchor]);
    },
  );

  it("rejects a tampered payload", async () => {
    const jwt = signDocument(createDocument(pidRecord));
    const modified = createDocument(pidRecord);
    modified.ListAndSchemeInformation.LoTESequenceNumber++;
    const [header, , signature] = jwt.split(".");
    const tampered = `${header}.${Buffer.from(JSON.stringify({ LoTE: modified })).toString("base64url")}.${signature}`;
    await expect(validatePID(tampered)).rejects.toMatchObject({
      code: "LoTE_SIGNATURE_VERIFICATION_FAILED",
    });
  });

  it("resolves a signer from the OJA set using the thumbprint even when kid and x5c identify another signer", async () => {
    const ojaRecord = {
      ...pidRecord,
      signingCertificates: [
        signers.previous.certificate,
        signers.current.certificate,
      ],
    };
    const lote = await validateAptitudeLoTE({
      callbacks,
      now: validationTime,
      ojaRecord,
      profile: pid,
      source: jsonSource(
        signDocument(createDocument(ojaRecord), signers.current, {
          kid: "previous",
          x5c: [signers.previous.certificate],
        }),
      ),
    });
    expect(lote.signerCertificate).toBe(signers.current.certificate);
  });

  it("rejects an unauthorized signer before calling the JWT verifier", async () => {
    const verify = vi.fn(verifyJwt);
    await expect(
      validateAptitudeLoTE({
        callbacks: { ...callbacks, verifyJwt: verify },
        now: validationTime,
        ojaRecord: pidRecord,
        profile: pid,
        source: jsonSource(
          signDocument(createDocument(pidRecord), signers.previous),
        ),
      }),
    ).rejects.toMatchObject({
      code: "PIVOT_n_SIGNER_CERT_NOT_AUTHENTICATED_BY_OJA",
    });
    expect(verify).not.toHaveBeenCalled();
  });

  it("rejects a signed LoTE for a different type", async () => {
    await expect(
      validatePID(signDocument(createDocument(createOJARecord(wrpac)))),
    ).rejects.toThrow("Invalid APTITUDE LoTE document");
  });

  it("rejects a signed LoTE for a different endpoint", async () => {
    const document = createDocument({
      ...pidRecord,
      distributionUrl: "https://elsewhere.example.test/current.jwt",
    });
    await expect(validatePID(signDocument(document))).rejects.toMatchObject({
      code: "LoTE_FILE_CONFLICT",
    });
  });

  it("rejects a signer whose certificate does not match the scheme operator", async () => {
    const document = createDocument(pidRecord);
    required(document.ListAndSchemeInformation.SchemeOperatorName[0]).value =
      "Another operator";
    await expect(validatePID(signDocument(document))).rejects.toMatchObject({
      code: "LoTE_SIGNATURE_VERIFICATION_FAILED",
    });
  });

  it("rejects a published trust anchor with a different registration identifier", async () => {
    const document = createDocument(pidRecord);
    const entity = required(document.TrustedEntitiesList[0]);
    required(entity.TrustedEntityInformation.TETradeName[0]).value =
      "NTRBE-000000000";
    await expect(validatePID(signDocument(document))).rejects.toMatchObject({
      code: "INVALID_LoTE",
    });
  });

  it("rejects next update dates beyond six calendar months", async () => {
    const document = createDocument(pidRecord);
    document.ListAndSchemeInformation.NextUpdate = "2027-06-02T00:00:00Z";
    await expect(validatePID(signDocument(document))).rejects.toThrow(
      "six calendar months",
    );
  });

  it("rejects expired lists and rejects reuse from the NextUpdate instant", async () => {
    const now = new Date(nextUpdate);
    await expect(
      validateAptitudeLoTE({
        callbacks,
        now,
        ojaRecord: pidRecord,
        profile: pid,
        source: jsonSource(signDocument(createDocument(pidRecord))),
      }),
    ).rejects.toMatchObject({ code: "LoTE_EXPIRED" });

    const lote = await validatePID();
    expect(() =>
      getAptitudeTrustAnchors({
        lote,
        now,
        ojaRecord: pidRecord,
        serviceTypeIdentifier: "http://uri.etsi.org/SvcType/PID/Issuance",
      }),
    ).toThrow(expect.objectContaining({ code: "LoTE_EXPIRED" }));
  });

  it("invalidates the LoTE after an OJA publication change and accepts a reordered certificate set", async () => {
    const ojaRecord = {
      ...pidRecord,
      signingCertificates: [
        signers.current.certificate,
        signers.previous.certificate,
      ],
    };
    const lote = await validateAptitudeLoTE({
      callbacks,
      now: validationTime,
      ojaRecord,
      profile: pid,
      source: jsonSource(signDocument(createDocument(ojaRecord))),
    });
    const options = {
      lote,
      now: validationTime,
      serviceTypeIdentifier: "http://uri.etsi.org/SvcType/PID/Issuance",
    };
    expect(
      getAptitudeTrustAnchors({
        ...options,
        ojaRecord: {
          ...ojaRecord,
          signingCertificates: [...ojaRecord.signingCertificates].reverse(),
        },
      }),
    ).toEqual([signers.anchor]);
    expect(() =>
      getAptitudeTrustAnchors({
        ...options,
        ojaRecord: {
          ...ojaRecord,
          publicationUrl: "https://oja.example.test/new-publication",
        },
      }),
    ).toThrow(expect.objectContaining({ code: "OJA_RECORD_CHANGED" }));
    expect(() =>
      getAptitudeTrustAnchors({ ...options, ojaRecord: pidRecord }),
    ).toThrow(expect.objectContaining({ code: "OJA_RECORD_CHANGED" }));
  });
});

describe("APTITUDE pivot and mirror validation", () => {
  const oldestUrl = "https://lote.example.test/pivots/1.jwt";
  const newestUrl = "https://lote.example.test/pivots/2.jwt";
  const mirrorUrl = "https://lote.example.test/mirror.jwt";

  function pivot(
    signer: typeof signers.current,
    authorized: string[],
    sequence: number,
  ) {
    const document = createDocument(pidRecord);
    const info = document.ListAndSchemeInformation;
    info.ListIssueDateTime = `2026-11-${27 + sequence}T00:00:00Z`;
    info.NextUpdate = "2026-12-01T00:00:00Z";
    info.LoTESequenceNumber = sequence;
    required(info.PointersToOtherLoTE?.[0]).ServiceDigitalIdentities = [
      digitalIdentity(authorized),
    ];
    return jsonSource(signDocument(document, signer));
  }

  function chain() {
    const current = signers.current.certificate;
    const previous = signers.previous.certificate;
    const document = createDocument(pidRecord);
    document.ListAndSchemeInformation.LoTESequenceNumber = 3;
    document.ListAndSchemeInformation.SchemeInformationURI.unshift(
      localizedURI(newestUrl),
      localizedURI(oldestUrl),
    );
    const linkedArtifacts = new Map([
      [newestUrl, pivot(signers.previous, [previous, current], 2)],
      [oldestUrl, pivot(signers.current, [current, previous], 1)],
    ]);
    return { document, linkedArtifacts };
  }

  it("authenticates current and historical signatures in a two-pivot chain", async () => {
    const { document, linkedArtifacts } = chain();
    await expect(
      validateAptitudeLoTE({
        callbacks,
        linkedArtifacts,
        now: validationTime,
        ojaRecord: pidRecord,
        profile: pid,
        source: jsonSource(signDocument(document)),
      }),
    ).resolves.toMatchObject({ profile: pid });
  });

  it("rejects a broken link to the current signer", async () => {
    const { document, linkedArtifacts } = chain();
    linkedArtifacts.set(
      newestUrl,
      pivot(signers.previous, [signers.previous.certificate], 2),
    );
    await expect(
      validateAptitudeLoTE({
        callbacks,
        linkedArtifacts,
        now: validationTime,
        ojaRecord: pidRecord,
        profile: pid,
        source: jsonSource(signDocument(document)),
      }),
    ).rejects.toMatchObject({
      code: "PIVOT_i-1_SIGNER_CERT_NOT_AUTHENTICATED_BY_PIVOT_i",
    });
  });

  it("rejects a cycle before attempting to load any pivot", async () => {
    const { document } = chain();
    document.ListAndSchemeInformation.SchemeInformationURI.unshift(
      localizedURI(pidRecord.distributionUrl),
    );
    await expect(validatePID(signDocument(document))).rejects.toMatchObject({
      code: "INVALID_LoTE_POINTER",
    });
  });

  it("fetches authentic mirrors using the original signed artifact and rejects conflicting content", async () => {
    const document = createDocument(pidRecord);
    required(
      document.ListAndSchemeInformation.PointersToOtherLoTE?.[0],
    ).LoTELocation = mirrorUrl;
    const jwt = signDocument(document);
    const fetch = vi.fn<typeof globalThis.fetch>(
      async () =>
        new Response(jwt, {
          headers: { "Content-Type": "application/jwt" },
        }),
    );
    const options = {
      callbacks: { ...callbacks, fetch },
      now: validationTime,
      ojaRecord: pidRecord,
      profile: pid,
    };
    await expect(fetchAndValidateAptitudeLoTE(options)).resolves.toMatchObject({
      profile: pid,
    });
    expect(fetch.mock.calls.map(([url]) => url)).toEqual([
      pidRecord.distributionUrl,
      mirrorUrl,
    ]);

    fetch.mockClear();
    fetch.mockImplementationOnce(async () => new Response(jwt));
    fetch.mockImplementationOnce(
      async () => new Response(signDocument(createDocument(pidRecord))),
    );
    await expect(fetchAndValidateAptitudeLoTE(options)).rejects.toMatchObject({
      code: "LoTE_FILE_CONFLICT",
    });
  });

  it("does not dereference links from a list whose signature fails", async () => {
    const document = createDocument(pidRecord);
    required(
      document.ListAndSchemeInformation.PointersToOtherLoTE?.[0],
    ).LoTELocation = mirrorUrl;
    const fetch = vi.fn<typeof globalThis.fetch>(
      async () => new Response(signDocument(document, signers.previous)),
    );
    await expect(
      fetchAndValidateAptitudeLoTE({
        callbacks: { ...callbacks, fetch },
        now: validationTime,
        ojaRecord: pidRecord,
        profile: pid,
      }),
    ).rejects.toMatchObject({
      code: "PIVOT_n_SIGNER_CERT_NOT_AUTHENTICATED_BY_OJA",
    });
    expect(fetch).toHaveBeenCalledTimes(1);
  });
});

describe("APTITUDE LoTE XML validation", () => {
  const ojaRecord = createOJARecord(qeaa, "xml");
  const fixture = readFileSync(
    new URL("./fixtures/qeaa-lote.xades.xml", import.meta.url),
  );
  const source: AptitudeLoTESource = { format: "xml", xml: fixture };
  const document = createDocument(ojaRecord, "xml");
  const verifyXAdES = vi.fn(
    async ({
      authorizedCertificates,
      xml,
    }: {
      authorizedCertificates: readonly string[];
      xml: Uint8Array;
    }) => {
      expect(authorizedCertificates).toEqual(ojaRecord.signingCertificates);
      expect(Buffer.from(xml)).toEqual(fixture);
      return { document, signerCertificate: signers.current.certificate };
    },
  );

  it("passes the original bytes of a signed QEAA fixture to the verifier", async () => {
    const fetch = vi.fn<typeof globalThis.fetch>(
      async () =>
        new Response(new Uint8Array(fixture), {
          headers: { "Content-Type": "application/xml; charset=utf-8" },
        }),
    );
    const lote = await fetchAndValidateAptitudeLoTE({
      callbacks: { ...callbacks, fetch, verifyXAdES },
      now: validationTime,
      ojaRecord,
      profile: qeaa,
    });
    expect(lote).toMatchObject({ document, format: "xml", profile: qeaa });
    expect(verifyXAdES).toHaveBeenCalledTimes(1);
  });

  it("requires a verifier for XML and restricts XML to QEAA", async () => {
    await expect(
      validateAptitudeLoTE({
        callbacks,
        now: validationTime,
        ojaRecord,
        profile: qeaa,
        source,
      }),
    ).rejects.toMatchObject({ code: "UNSUPPORTED_LoTE_FORMAT" });
    await expect(
      validateAptitudeLoTE({
        callbacks: { ...callbacks, verifyXAdES },
        now: validationTime,
        ojaRecord: pidRecord,
        profile: pid,
        source,
      }),
    ).rejects.toMatchObject({ code: "UNSUPPORTED_LoTE_FORMAT" });
  });

  it("rejects an unauthorized certificate returned by the verifier", async () => {
    await expect(
      validateAptitudeLoTE({
        callbacks: {
          ...callbacks,
          verifyXAdES: () => ({
            document,
            signerCertificate: signers.previous.certificate,
          }),
        },
        now: validationTime,
        ojaRecord,
        profile: qeaa,
        source,
      }),
    ).rejects.toMatchObject({
      code: "PIVOT_n_SIGNER_CERT_NOT_AUTHENTICATED_BY_OJA",
    });
  });
});

describe("APTITUDE WRPAC anchor selection", () => {
  it("matches the issuer of the leaf certificate to TETradeName before path validation", async () => {
    const ojaRecord = createOJARecord(wrpac);
    const document = createDocument(ojaRecord);
    const other = structuredClone(required(document.TrustedEntitiesList[0]));
    required(other.TrustedEntityInformation.TETradeName[0]).value =
      "NTRBE-987654321";
    for (const service of other.TrustedEntityServices) {
      service.ServiceInformation.ServiceDigitalIdentity = digitalIdentity([
        signers.otherAnchor,
      ]);
    }
    document.TrustedEntitiesList.push(other);
    const lote = await validateAptitudeLoTE({
      callbacks,
      now: validationTime,
      ojaRecord,
      profile: wrpac,
      source: jsonSource(signDocument(document)),
    });
    const [leaf, intermediate] = ["end-entity", "intermediate"] as const;
    const readMetadata = vi.fn(async () => ({
      ...(await getX509CertificateMetadata(signers.current.certificate)),
      issuerOrganizationIdentifier: entityIdentifier,
    }));
    const verifyX509CertificateChain = vi.fn(() => true);
    const trustAnchor = await validateCertificateChainAgainstAptitudeLoTE({
      callbacks: {
        getX509CertificateMetadata: readMetadata,
        verifyX509CertificateChain,
      },
      chain: [leaf, intermediate],
      lote,
      now: validationTime,
      ojaRecord,
      serviceTypeIdentifier: "http://uri.etsi.org/SvcType/WRPAC/Issuance",
    });
    expect(trustAnchor).toBe(signers.anchor);
    expect(readMetadata).toHaveBeenCalledExactlyOnceWith(leaf);
    expect(verifyX509CertificateChain).toHaveBeenCalledExactlyOnceWith({
      chain: [leaf, intermediate],
      now: validationTime,
      trustAnchor: signers.anchor,
    });
  });
});
