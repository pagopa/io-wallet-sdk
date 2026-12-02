import { describe, expect, it } from "vitest";

import { EDPError, type EvaluateEDPOptions, evaluateEDP } from "../..";

const policyUri = "https://issuer.example/policies/student-card";
const libraryDn = "CN=Library,O=Example University,C=IT";
const libraryEntitlement = "https://issuer.example/entitlements/library";
const rootDn = "CN=Trust Root,O=Example University,C=IT";
const otherRootDn = "CN=Other Root,O=Example University,C=IT";
const serialNumber = 9007199254740993n;

const relyingParty = {
  entitlementUris: [libraryEntitlement],
  subjectDn: libraryDn,
  trustCertificates: [{ issuerDn: rootDn, serialNumber }],
};

const authorizedPartiesPolicy = {
  authorized_parties: [
    { subject_dn: libraryDn },
    { entitlement_uri: libraryEntitlement },
  ],
  policy_type: "authorized_rp_only",
  policy_uri: policyUri,
} satisfies EvaluateEDPOptions["policy"];

const trustRootPolicy = {
  policy_type: "specific_root_of_trust",
  policy_uri: policyUri,
  trusted_roots: [{ issuer_dn: rootDn, serial_number: "09007199254740993" }],
} satisfies EvaluateEDPOptions["policy"];

describe("evaluateEDP", () => {
  it.each([
    undefined,
    { policy_type: "no_policy", policy_uri: policyUri } as const,
  ])("satisfies a policy without restrictions: %j", (policy) => {
    expect(evaluateEDP({ policy, relyingParty })).toBe("EDP_SATISFIED");
  });

  it("accepts an exact subject DN match without an entitlement match", () => {
    expect(
      evaluateEDP({
        policy: authorizedPartiesPolicy,
        relyingParty: { ...relyingParty, entitlementUris: [] },
      }),
    ).toBe("EDP_SATISFIED");
  });

  it("accepts an exact entitlement match without a subject DN match", () => {
    expect(
      evaluateEDP({
        policy: authorizedPartiesPolicy,
        relyingParty: { ...relyingParty, subjectDn: undefined },
      }),
    ).toBe("EDP_SATISFIED");
  });

  it("rejects an unrelated subject and a different entitlement URI", () => {
    expect(
      evaluateEDP({
        policy: authorizedPartiesPolicy,
        relyingParty: {
          ...relyingParty,
          entitlementUris: [libraryEntitlement.toUpperCase()],
          subjectDn: "CN=Another Verifier",
        },
      }),
    ).toBe("EDP_NOT_SATISFIED");
  });

  it.each(["09007199254740993", "0x20000000000001"])(
    "compares the certificate serial as an integer: %s",
    (serial) => {
      expect(
        evaluateEDP({
          policy: {
            ...trustRootPolicy,
            trusted_roots: [{ issuer_dn: rootDn, serial_number: serial }],
          },
          relyingParty,
        }),
      ).toBe("EDP_SATISFIED");
    },
  );

  it("requires the issuer DN and serial to match the same verified certificate", () => {
    expect(
      evaluateEDP({
        policy: trustRootPolicy,
        relyingParty: {
          ...relyingParty,
          trustCertificates: [
            { issuerDn: rootDn, serialNumber: serialNumber - 1n },
            { issuerDn: otherRootDn, serialNumber },
          ],
        },
      }),
    ).toBe("EDP_NOT_SATISFIED");
  });

  it("matches equivalent issuer DNs when an eligible certificate has the same serial", () => {
    const result = evaluateEDP({
      policy: trustRootPolicy,
      relyingParty: {
        ...relyingParty,
        trustCertificates: [
          { issuerDn: "cn=Trust Root,o=Example University,c=IT", serialNumber },
        ],
      },
    });

    expect(result).toBe("EDP_SATISFIED");
  });

  it("does not apply structured issuer DN matching to an authorized party's subject DN", () => {
    const result = evaluateEDP({
      policy: authorizedPartiesPolicy,
      relyingParty: {
        ...relyingParty,
        entitlementUris: [],
        subjectDn: "cn=Library,o=Example University,c=IT",
      },
    });

    expect(result).toBe("EDP_NOT_SATISFIED");
  });

  it("raises an EDP error for a malformed stored certificate serial", () => {
    expect(() =>
      evaluateEDP({
        policy: {
          ...trustRootPolicy,
          trusted_roots: [{ issuer_dn: rootDn, serial_number: "invalid" }],
        },
        relyingParty,
      }),
    ).toThrow(EDPError);
  });
});
