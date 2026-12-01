import { z } from "zod";

import { normalizeCertificate } from "../x509/certificate";
import { LoTEProfile, PUB_EAA_SERVICE_STATUS } from "./constants";
import {
  zListAndSchemeInformation,
  zLocalizedURI,
  zOtherLoTEPointer,
  zPolicyOrLegalNotice,
  zSchemeOperatorAddress,
  zServiceDigitalIdentity,
  zServiceHistoryInstance,
  zServiceInformation,
  zTrustedEntity,
  zTrustedEntityInformation,
  zTrustedEntityService,
  zX509CertificateRef,
} from "./z-lote";

export const AptitudeLoTEProfile = {
  EUEAAProvidersList: LoTEProfile.EUEAAProvidersList,
  EUPIDProvidersList: LoTEProfile.EUPIDProvidersList,
  EUPubEAAProvidersList: LoTEProfile.EUPubEAAProvidersList,
  EUQEAAProvidersList: "EUQEAAProvidersList",
  EUWRPACProvidersList: LoTEProfile.EUWRPACProvidersList,
  EUWRPRCProvidersList: LoTEProfile.EUWRPRCProvidersList,
  EUWalletProvidersList: LoTEProfile.EUWalletProvidersList,
  RegistrarsAndRegistersList: "RegistrarsAndRegistersList",
} as const;

export type AptitudeLoTEProfile =
  (typeof AptitudeLoTEProfile)[keyof typeof AptitudeLoTEProfile];

const ETSI_LISTS = "http://uri.etsi.org/19602";
const ETSI_SERVICES = "http://uri.etsi.org/SvcType";

const providers = {
  [AptitudeLoTEProfile.EUEAAProvidersList]: [
    "EAAProvidersList",
    "EAAProvider",
    "EAA",
  ],
  [AptitudeLoTEProfile.EUPIDProvidersList]: [
    "PIDProvidersList",
    "PIDProvider",
    "PID",
  ],
  [AptitudeLoTEProfile.EUPubEAAProvidersList]: [
    "PubEAAProvidersList",
    "PubEAAProvider",
    "PubEAA",
    "EUPubEAAProvidersList",
  ],
  [AptitudeLoTEProfile.EUQEAAProvidersList]: [
    "QEAAProvidersList",
    "QEAAProvider",
    "QEAA",
  ],
  [AptitudeLoTEProfile.EUWRPACProvidersList]: [
    "WRPACProvidersList",
    "WRPACProvider",
    "WRPAC",
    "EUWRPACProviders",
  ],
  [AptitudeLoTEProfile.EUWRPRCProvidersList]: [
    "WRPRCProvidersList",
    "WRPRCProvider",
    "WRPRC",
  ],
  [AptitudeLoTEProfile.EUWalletProvidersList]: [
    "WalletProvidersList",
    "WalletProvider",
    "WalletSolution",
  ],
  [AptitudeLoTEProfile.RegistrarsAndRegistersList]: [
    "RegistrarsAndRegistersList",
    "Registrar",
    "Register",
  ],
} as const satisfies Record<
  AptitudeLoTEProfile,
  readonly [string, string, string, string?]
>;

export function aptitudeLoTEProfileRules(profile: AptitudeLoTEProfile) {
  const [list, provider, service, communityRules = list] = providers[profile];
  const registrar = profile === AptitudeLoTEProfile.RegistrarsAndRegistersList;
  const serviceType = `${ETSI_SERVICES}/${service}`;
  return {
    communityRules: `${ETSI_LISTS}/${communityRules}/schemerules/EU`,
    entityUriPrefix: `${ETSI_LISTS}/ListOfTrustedEntities/${provider}/`,
    loteType: `${ETSI_LISTS}/LoTEType/${profile}`,
    serviceTypes: registrar
      ? [serviceType]
      : [`${serviceType}/Issuance`, `${serviceType}/Revocation`],
    statusApproach: `${ETSI_LISTS}/${list}/StatusDetn/EU`,
  };
}

export const zDerCertificate = z.string().refine((value) => {
  // Canonical base64 (apart from padding and whitespace introduced by XML).
  const compact = value.replace(/\s/g, "");
  try {
    return (
      compact.length > 0 &&
      btoa(atob(compact)).replace(/=+$/, "") === compact.replace(/=+$/, "")
    );
  } catch {
    return false;
  }
}, "Expected a DER certificate encoded in base64");

const zAptitudeCertificate = zX509CertificateRef.extend({
  encoding: z
    .enum(["urn:ietf:rfc:5280", "urn:ietf:params:tls-cert-type:x509"])
    .optional(),
  specRef: z.enum(["RFC 5280", "RFC5280"]).optional(),
  val: zDerCertificate,
});

const zDigitalIdentity = z
  .object({
    ...zServiceDigitalIdentity.shape,
    X509Certificates: z.array(zAptitudeCertificate).min(1).optional(),
  })
  .refine((identity) =>
    Object.values(identity).some((values) => values?.length),
  );
const zService = zServiceInformation.extend({
  ServiceDigitalIdentity: zDigitalIdentity.safeExtend({
    X509Certificates: z.array(zAptitudeCertificate).min(1),
  }),
  ServiceInformationExtensions: z.array(z.json()).min(1).optional(),
  ServiceTypeIdentifier: z.url(),
  TEServiceDefinitionURI: z.array(zLocalizedURI).min(1).optional(),
});
const zHistory = zServiceHistoryInstance.extend({
  ServiceDigitalIdentity: zDigitalIdentity,
  ServiceInformationExtensions: z.array(z.json()).min(1).optional(),
});
const zTrustedService = zTrustedEntityService.extend({
  ServiceHistory: z.array(zHistory).min(1).optional(),
  ServiceInformation: zService,
});
const zEntity = zTrustedEntity.extend({
  TrustedEntityInformation: zTrustedEntityInformation.extend({
    TEAddress: zTrustedEntityInformation.shape.TEAddress.refine(
      ({ TEElectronicAddress, TEPostalAddress }) =>
        TEPostalAddress.length > 0 &&
        TEElectronicAddress.some(({ uriValue }) =>
          uriValue.startsWith("mailto:"),
        ) &&
        TEElectronicAddress.some(({ uriValue }) => uriValue.startsWith("tel:")),
      "Expected a postal address, contact email and telephone number",
    ),
    TEInformationExtensions: z.array(z.json()).min(1).optional(),
    TEInformationURI: z.array(zLocalizedURI).min(1),
  }),
  TrustedEntityServices: z.array(zTrustedService).min(1),
});

const zScheme = zListAndSchemeInformation.extend({
  DistributionPoints: z.array(z.url()).min(1),
  LoTESequenceNumber: z.number().int().positive(),
  LoTEType: z.url(),
  LoTEVersionIdentifier: z.literal(1),
  PointersToOtherLoTE: z
    .array(
      zOtherLoTEPointer.extend({
        ServiceDigitalIdentities: z.array(zDigitalIdentity).min(1).optional(),
      }),
    )
    .min(1)
    .optional(),
  PolicyOrLegalNotice: z
    .array(
      zPolicyOrLegalNotice.refine(
        (entry) => !!(entry.LoTELegalNotice || entry.LoTEPolicy),
      ),
    )
    .min(1),
  SchemeExtensions: z.array(z.json()).min(1).optional(),
  SchemeInformationURI: z.array(zLocalizedURI).min(2),
  SchemeName: zListAndSchemeInformation.shape.SchemeName.unwrap().min(1),
  SchemeOperatorAddress: zSchemeOperatorAddress.extend({
    SchemeOperatorElectronicAddress: z.array(zLocalizedURI).min(1),
    SchemeOperatorPostalAddress:
      zSchemeOperatorAddress.shape.SchemeOperatorPostalAddress.min(1),
  }),
  SchemeTerritory: z.literal("EU"),
  SchemeTypeCommunityRules: z.array(zLocalizedURI).min(1),
  StatusDeterminationApproach: z.url(),
});

const zAptitudeLoTE = z.object({
  ListAndSchemeInformation: zScheme,
  TrustedEntitiesList: z.array(zEntity).min(1).optional(),
});

export type AptitudeLoTE = z.infer<typeof zAptitudeLoTE>;
export type AptitudeLoTEPointer = NonNullable<
  AptitudeLoTE["ListAndSchemeInformation"]["PointersToOtherLoTE"]
>[number];

function addSixCalendarMonths(issuedAt: Date): Date {
  const end = new Date(issuedAt);
  end.setUTCDate(1);
  end.setUTCMonth(end.getUTCMonth() + 7, 0);
  end.setUTCDate(Math.min(issuedAt.getUTCDate(), end.getUTCDate()));
  return end;
}

function equalServiceAnchors(
  services: z.infer<typeof zTrustedService>[],
  [issuance, revocation]: string[],
): boolean {
  if (!revocation) return true;

  const certificates = (type: string | undefined) =>
    new Set(
      services
        .filter(
          ({ ServiceInformation }) =>
            ServiceInformation.ServiceTypeIdentifier === type,
        )
        .flatMap(({ ServiceInformation }) =>
          ServiceInformation.ServiceDigitalIdentity.X509Certificates.map(
            ({ val }) => normalizeCertificate(val),
          ),
        ),
    );
  const issuanceAnchors = certificates(issuance);
  const revocationAnchors = certificates(revocation);
  if (!issuanceAnchors.size || !revocationAnchors.size) return true;
  return (
    issuanceAnchors.size === revocationAnchors.size &&
    [...issuanceAnchors].every((certificate) =>
      revocationAnchors.has(certificate),
    )
  );
}

function hasPubEAAHistoryIdentity(entry: z.infer<typeof zHistory>): boolean {
  const identity = entry.ServiceDigitalIdentity;
  return !!identity.X509SKIs?.length && identity.X509Certificates === undefined;
}

const zWalletSolutionReference = z.object({
  Critical: z.boolean(),
  ServiceUniqueIdentifier: z.string().min(1),
});

export function zAptitudeLoTEForProfile(profile: AptitudeLoTEProfile) {
  const rules = aptitudeLoTEProfileRules(profile);
  const pubEAA = profile === AptitudeLoTEProfile.EUPubEAAProvidersList;
  const registrar = profile === AptitudeLoTEProfile.RegistrarsAndRegistersList;
  const wallet = profile === AptitudeLoTEProfile.EUWalletProvidersList;
  const statuses: readonly string[] = Object.values(PUB_EAA_SERVICE_STATUS);

  return zAptitudeLoTE.superRefine((lote, ctx) => {
    const issue = (path: (number | string)[], message: string) =>
      ctx.addIssue({ code: "custom", message, path });
    const info = lote.ListAndSchemeInformation;
    const schemePath = ["ListAndSchemeInformation"];
    const issuedAt = new Date(info.ListIssueDateTime);
    const nextUpdate = new Date(info.NextUpdate);
    if (info.LoTEType !== rules.loteType) {
      issue([...schemePath, "LoTEType"], `Expected ${rules.loteType}`);
    }
    if (info.StatusDeterminationApproach !== rules.statusApproach) {
      issue(
        [...schemePath, "StatusDeterminationApproach"],
        `Expected ${rules.statusApproach}`,
      );
    }
    if (
      !info.SchemeTypeCommunityRules.every(
        ({ uriValue }) => uriValue === rules.communityRules,
      )
    ) {
      issue(
        [...schemePath, "SchemeTypeCommunityRules"],
        `Expected ${rules.communityRules}`,
      );
    }
    if (nextUpdate <= issuedAt || nextUpdate > addSixCalendarMonths(issuedAt)) {
      issue(
        [...schemePath, "NextUpdate"],
        "Expected an update after issuance and within six calendar months",
      );
    }
    if (info.HistoricalInformationPeriod !== (pubEAA ? 65535 : undefined)) {
      issue(
        [...schemePath, "HistoricalInformationPeriod"],
        pubEAA ? "Expected 65535" : "Must be absent",
      );
    }
    if (pubEAA && info.PointersToOtherLoTE !== undefined) {
      issue(
        [...schemePath, "PointersToOtherLoTE"],
        "Must be absent for PuB-EAA",
      );
    }

    lote.TrustedEntitiesList?.forEach(
      (
        { TrustedEntityInformation: entity, TrustedEntityServices: services },
        entityIndex,
      ) => {
        const entityPath = ["TrustedEntitiesList", entityIndex];
        const memberStateUri = entity.TEInformationURI.some(
          ({ uriValue }) =>
            uriValue.startsWith(rules.entityUriPrefix) &&
            /^[A-Z]{2}$/.test(uriValue.slice(rules.entityUriPrefix.length)),
        );
        if (!memberStateUri) {
          issue(
            [...entityPath, "TrustedEntityInformation", "TEInformationURI"],
            `Expected a member-state URI under ${rules.entityUriPrefix}`,
          );
        }
        if (
          pubEAA &&
          !entity.TETradeName?.some(({ value }) =>
            /^OJ:[A-Z]{2}\S+/i.test(value),
          )
        ) {
          issue(
            [...entityPath, "TrustedEntityInformation", "TETradeName"],
            "Expected the reference to the law establishing the public sector body",
          );
        }
        if (!equalServiceAnchors(services, rules.serviceTypes)) {
          issue(
            [...entityPath, "TrustedEntityServices"],
            "Issuance and revocation must publish the same Trust Anchors",
          );
        }

        services.forEach(
          ({ ServiceHistory, ServiceInformation }, serviceIndex) => {
            const path = [...entityPath, "TrustedEntityServices", serviceIndex];
            const servicePath = [...path, "ServiceInformation"];
            const {
              ServiceInformationExtensions,
              ServiceStatus,
              ServiceSupplyPoints,
              ServiceTypeIdentifier,
              StatusStartingTime,
            } = ServiceInformation;
            if (!rules.serviceTypes.includes(ServiceTypeIdentifier)) {
              issue(
                [...servicePath, "ServiceTypeIdentifier"],
                "Unexpected service type for this LoTE profile",
              );
            }
            if (
              pubEAA
                ? !StatusStartingTime || !statuses.includes(ServiceStatus ?? "")
                : StatusStartingTime !== undefined ||
                  ServiceStatus !== undefined
            ) {
              issue(
                servicePath,
                "Invalid service status or status starting time for this LoTE profile",
              );
            }
            if (
              ServiceHistory &&
              (!pubEAA || !ServiceHistory.every(hasPubEAAHistoryIdentity))
            ) {
              issue(
                [...path, "ServiceHistory"],
                "Only PuB-EAA may publish service history, with SKIs and without certificates",
              );
            }
            if (registrar && !ServiceSupplyPoints?.length) {
              issue(
                [...servicePath, "ServiceSupplyPoints"],
                "Expected a Register endpoint",
              );
            }
            if (
              wallet &&
              !ServiceInformationExtensions?.some(
                (extension) =>
                  zWalletSolutionReference.safeParse(extension).success,
              )
            ) {
              issue(
                [...servicePath, "ServiceInformationExtensions"],
                "Expected the Wallet Solution reference",
              );
            }
          },
        );
      },
    );
  });
}
