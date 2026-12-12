import type { extractEDPMetadata } from "./extract-edp-metadata";

import { EDPError } from "../errors";
import { matchDistinguishedName } from "./utils";

export type EDPEvaluationResult = "EDP_NOT_SATISFIED" | "EDP_SATISFIED";

export interface VerifiedRelyingPartyEDPEvidence {
  /** Authoritative entitlement and sub-entitlement URIs. */
  entitlementUris: readonly string[];
  /** Subject DN of the relying party from its verified WRPAC, when available. */
  subjectDn?: string;
  /** Eligible roots or intermediate certificates from the verified trust path. */
  trustCertificates: readonly {
    issuerDn: string;
    /** X.509 certificate serial number, decoded as an integer. */
    serialNumber: bigint;
  }[];
}

export interface EvaluateEDPOptions {
  /** Policy stored with the specific attestation being evaluated. */
  policy?: ReturnType<typeof extractEDPMetadata>;
  /** Evidence for the direct or final RP, after all blocking trust checks. */
  relyingParty: VerifiedRelyingPartyEDPEvidence;
}

function parseSerialNumber(serialNumber: string): bigint {
  if (!/^(?:[0-9]+|0x[0-9a-f]+)$/i.test(serialNumber)) {
    throw new EDPError(
      "EDP certificate serial number must be decimal or prefixed hexadecimal.",
      { code: "INVALID_EDP_SERIAL_NUMBER" },
    );
  }
  return BigInt(serialNumber);
}

/**
 * Evaluates one stored APTITUDE EDP before presentation consent.
 * The caller resolves the final RP when an intermediary is involved and
 * supplies only evidence applicable to that RP.
 *
 * @see https://aptitude-consortium.github.io/aptitude-eudi-wallet-specs/latest/rulebook/wp2-trust-specifications/docs/sections/trust-evaluation-process/#embedded-disclosure-policy
 */
export function evaluateEDP({
  policy,
  relyingParty,
}: EvaluateEDPOptions): EDPEvaluationResult {
  if (policy?.policy_type === "authorized_rp_only") {
    const { entitlementUris, subjectDn } = relyingParty;

    const matched = policy.authorized_parties.some(
      ({ entitlement_uri, subject_dn }) =>
        (entitlement_uri !== undefined &&
          entitlementUris.includes(entitlement_uri)) ||
        (subject_dn !== undefined &&
          subjectDn !== undefined &&
          subjectDn === subject_dn),
    );

    return matched ? "EDP_SATISFIED" : "EDP_NOT_SATISFIED";
  }

  if (policy?.policy_type === "specific_root_of_trust") {
    const trustedRoots = policy.trusted_roots.map(
      ({ issuer_dn, serial_number }) => ({
        issuerDn: issuer_dn,
        serialNumber: parseSerialNumber(serial_number),
      }),
    );

    const matched = trustedRoots.some((root) =>
      relyingParty.trustCertificates.some(
        ({ issuerDn, serialNumber }) =>
          serialNumber === root.serialNumber &&
          matchDistinguishedName(issuerDn, root.issuerDn),
      ),
    );

    return matched ? "EDP_SATISFIED" : "EDP_NOT_SATISFIED";
  }

  return "EDP_SATISFIED";
}
