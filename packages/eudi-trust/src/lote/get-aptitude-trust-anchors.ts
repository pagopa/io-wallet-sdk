import type { GetX509CertificateMetadataCallback } from "../x509/types";

import { LoTEError } from "../errors";
import { includesCertificate, normalizeCertificate } from "../x509/certificate";
import {
  type ValidateCertificateChainOptions,
  validateCertificateChain,
} from "../x509/validate-certificate-chain";
import { PUB_EAA_SERVICE_STATUS } from "./constants";
import {
  type AptitudeOJARecord,
  type ValidatedAptitudeLoTE,
  assertCurrentAptitudeLoTE,
} from "./validate-aptitude-lote";
import {
  AptitudeLoTEProfile,
  aptitudeLoTEProfileRules,
} from "./z-aptitude-lote";

export interface GetAptitudeTrustAnchorsOptions {
  /** For WRPAC, use issuer.organizationIdentifier from the end-entity certificate. */
  issuerOrganizationIdentifier?: string;
  lote: ValidatedAptitudeLoTE;
  now?: Date;
  /** The latest trusted OJA record for this LoTE profile. */
  ojaRecord: AptitudeOJARecord;
  serviceTypeIdentifier: string;
}

/** Retrieve DER trust anchors encoded in base64 for a current APTITUDE service. */
export function getAptitudeTrustAnchors(
  options: GetAptitudeTrustAnchorsOptions,
): string[] {
  const {
    issuerOrganizationIdentifier,
    lote,
    ojaRecord,
    serviceTypeIdentifier,
  } = options;
  const now = options.now ?? new Date();
  assertCurrentAptitudeLoTE(lote, ojaRecord, now);
  if (
    !aptitudeLoTEProfileRules(lote.profile).serviceTypes.includes(
      serviceTypeIdentifier,
    )
  ) {
    throw new LoTEError(
      "Service type does not belong to the APTITUDE LoTE profile",
      { code: "UNEXPECTED_LoTE_TYPE" },
    );
  }
  if (
    lote.profile === AptitudeLoTEProfile.EUWRPACProvidersList &&
    !issuerOrganizationIdentifier
  )
    return [];

  // TODO: Add retrospective anchor lookup through PuB-EAA service history or authenticated archived LoTEs.
  const anchors = new Map<string, string>();
  for (const entity of lote.document.TrustedEntitiesList ?? []) {
    if (
      issuerOrganizationIdentifier &&
      !entity.TrustedEntityInformation.TETradeName?.some(
        ({ value }) => value === issuerOrganizationIdentifier,
      )
    )
      continue;

    for (const { ServiceInformation } of entity.TrustedEntityServices) {
      const {
        ServiceDigitalIdentity,
        ServiceStatus,
        ServiceTypeIdentifier,
        StatusStartingTime,
      } = ServiceInformation;
      if (
        ServiceTypeIdentifier !== serviceTypeIdentifier ||
        (ServiceStatus !== undefined &&
          (ServiceStatus !== PUB_EAA_SERVICE_STATUS.notified ||
            (StatusStartingTime && now < new Date(StatusStartingTime))))
      )
        continue;
      for (const { val } of ServiceDigitalIdentity.X509Certificates) {
        anchors.set(normalizeCertificate(val), val);
      }
    }
  }
  return [...anchors.values()];
}

export interface ValidateCertificateChainAgainstAptitudeLoTEOptions
  extends
    Omit<ValidateCertificateChainOptions, "callbacks" | "trustAnchors">,
    Omit<GetAptitudeTrustAnchorsOptions, "issuerOrganizationIdentifier"> {
  callbacks: {
    getX509CertificateMetadata: GetX509CertificateMetadataCallback;
  } & ValidateCertificateChainOptions["callbacks"];
}

/** Select current APTITUDE trust anchors and validate the certificate path against them. */
export async function validateCertificateChainAgainstAptitudeLoTE(
  options: ValidateCertificateChainAgainstAptitudeLoTEOptions,
): Promise<string> {
  const now = options.now ?? new Date();
  const issuerOrganizationIdentifier =
    options.lote.profile === AptitudeLoTEProfile.EUWRPACProvidersList
      ? (await options.callbacks.getX509CertificateMetadata(options.chain[0]))
          .issuerOrganizationIdentifier
      : undefined;
  const trustAnchors = getAptitudeTrustAnchors({
    ...options,
    issuerOrganizationIdentifier,
    now,
  });
  return validateCertificateChain({
    ...options,
    now,
    trustAnchors: trustAnchors.filter(
      (anchor) => !includesCertificate([anchor], options.chain[0]),
    ),
  });
}
