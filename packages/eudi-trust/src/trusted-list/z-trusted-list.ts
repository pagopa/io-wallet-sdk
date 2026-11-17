/**
 * Trusted List Zod Schemas
 *
 * Zod schemas for ETSI TS 119 612 Trusted Lists, applied to the output of
 * `xmlElementToObject`. Container elements holding a single
 * repeated child (e.g. `TSPServices` > `TSPService`) are flattened to arrays,
 * and the `AdditionalInformation` of a pointer is merged into one object.
 *
 * @see https://www.etsi.org/deliver/etsi_ts/119600_119699/119612/02.04.01_60/ts_119612v020401p.pdf
 */

import { z } from "zod";

import { TSL_TAG } from "./constants";

// ============================================================================
// XML Helpers
// ============================================================================

/** A repeatable element, parsed as an object when it occurs once. */
const zMany = <T extends z.ZodType>(schema: T) =>
  z.preprocess(
    (value) => (Array.isArray(value) ? value : [value]),
    z.array(schema),
  );

/** A container element, replaced by its only child. */
const zWrapped = <K extends string, T extends z.ZodType>(key: K, schema: T) =>
  z
    .object({ [key]: schema } as Record<K, T>)
    .transform((container) => (container as Record<K, z.output<T>>)[key]);

const zInteger = z
  .string()
  .regex(/^\d+$/)
  .transform((value) => Number(value));

const zDateTime = z.iso.datetime({ offset: true });

const zBase64 = z
  .string()
  .transform((value) => value.replace(/\s/g, ""))
  .pipe(z.string().min(1));

// ============================================================================
// Multilingual Value Schemas (ETSI TS 119 612 clause 5.1.4)
// ============================================================================

export type MultilingualString = z.infer<typeof zMultilingualString>;
export const zMultilingualString = z.object({
  lang: z.string().min(1),
  value: z.string().min(1),
});

export const zMultilingualNames = zWrapped("Name", zMany(zMultilingualString));

export const zMultilingualPointers = zWrapped(
  "URI",
  zMany(zMultilingualString),
);

// ============================================================================
// Address Schemas (ETSI TS 119 612 clauses 5.3.5 and 5.4.3)
// ============================================================================

export const zTrustedListPostalAddress = z.object({
  CountryName: z.string().min(1),
  Locality: z.string().optional(),
  PostalCode: z.string().optional(),
  StateOrProvince: z.string().optional(),
  StreetAddress: z.string().min(1),
  lang: z.string().min(1),
});

export const zTrustedListAddress = z.object({
  ElectronicAddress: zMultilingualPointers,
  PostalAddresses: zWrapped("PostalAddress", zMany(zTrustedListPostalAddress)),
});

// ============================================================================
// Digital Identity Schemas (ETSI TS 119 612 clause 5.5.3)
// ============================================================================

export type DigitalId = z.infer<typeof zDigitalId>;
export const zDigitalId = z.object({
  KeyValue: z.unknown().optional(),
  Other: z.unknown().optional(),
  /** DER certificate encoded in base64. */
  X509Certificate: zBase64.optional(),
  /** Subject Key Identifier encoded in base64. */
  X509SKI: zBase64.optional(),
  X509SubjectName: z.string().min(1).optional(),
});

/** Possibly empty, e.g. in a service history instance, as allowed by the XML Schema. */
export const zDigitalIdentity = z.union([
  z.literal("").transform((): DigitalId[] => []),
  zWrapped("DigitalId", zMany(zDigitalId)),
]);

// ============================================================================
// Extension Schemas (ETSI TS 119 612 clauses 5.3.17, 5.4.5 and 5.5.9)
// ============================================================================

export type TrustedListExtension = z.infer<typeof zTrustedListExtension>;
export const zTrustedListExtension = z.looseObject({
  Critical: z
    .enum(["true", "false", "1", "0"])
    .transform((value) => value === "true" || value === "1"),
});

export const zTrustedListExtensions = zWrapped(
  "Extension",
  zMany(zTrustedListExtension),
);

// ============================================================================
// Service Schemas (ETSI TS 119 612 clauses 5.5 and 5.6)
// ============================================================================

export const zTSPServiceSupplyPoint = z.union([
  z.string().min(1),
  z.object({ type: z.string().optional(), value: z.string().min(1) }),
]);

export type TSPServiceInformation = z.infer<typeof zTSPServiceInformation>;
export const zTSPServiceInformation = z.object({
  SchemeServiceDefinitionURI: zMultilingualPointers.optional(),
  ServiceDigitalIdentity: zDigitalIdentity.refine(
    (digitalIds) => digitalIds.length > 0,
    "ServiceDigitalIdentity must contain at least one DigitalId",
  ),
  ServiceInformationExtensions: zTrustedListExtensions.optional(),
  ServiceName: zMultilingualNames,
  ServiceStatus: z.url(),
  ServiceSupplyPoints: zWrapped(
    "ServiceSupplyPoint",
    zMany(zTSPServiceSupplyPoint),
  ).optional(),
  ServiceTypeIdentifier: z.url(),
  StatusStartingTime: zDateTime,
  TSPServiceDefinitionURI: zMultilingualPointers.optional(),
});

export type TSPServiceHistoryInstance = z.infer<
  typeof zTSPServiceHistoryInstance
>;
export const zTSPServiceHistoryInstance = z.object({
  ServiceDigitalIdentity: zDigitalIdentity,
  ServiceInformationExtensions: zTrustedListExtensions.optional(),
  ServiceName: zMultilingualNames,
  ServiceStatus: z.url(),
  ServiceTypeIdentifier: z.url(),
  StatusStartingTime: zDateTime,
});

export type TSPService = z.infer<typeof zTSPService>;
export const zTSPService = z.object({
  ServiceHistory: zWrapped(
    "ServiceHistoryInstance",
    zMany(zTSPServiceHistoryInstance),
  ).optional(),
  ServiceInformation: zTSPServiceInformation,
});

// ============================================================================
// Trust Service Provider Schemas (ETSI TS 119 612 clause 5.4)
// ============================================================================

export type TSPInformation = z.infer<typeof zTSPInformation>;
export const zTSPInformation = z.object({
  TSPAddress: zTrustedListAddress,
  TSPInformationExtensions: zTrustedListExtensions.optional(),
  TSPInformationURI: zMultilingualPointers,
  TSPName: zMultilingualNames,
  TSPTradeName: zMultilingualNames.optional(),
});

export type TrustServiceProvider = z.infer<typeof zTrustServiceProvider>;
export const zTrustServiceProvider = z.object({
  TSPInformation: zTSPInformation,
  TSPServices: zWrapped("TSPService", zMany(zTSPService)),
});

// ============================================================================
// Scheme Information Schemas (ETSI TS 119 612 clause 5.3)
// ============================================================================

/** One qualifier per `OtherInformation` element (ETSI TS 119 612 clause 5.3.13). */
const zOtherInformation = z.object({
  MimeType: z.string().optional(),
  SchemeOperatorName: zMultilingualNames.optional(),
  SchemeTerritory: z.string().optional(),
  SchemeTypeCommunityRules: zMultilingualPointers.optional(),
  TSLType: z.url().optional(),
});

export type TrustedListQualifiers = z.infer<typeof zTrustedListQualifiers>;
export const zTrustedListQualifiers = zWrapped(
  "OtherInformation",
  zMany(zOtherInformation),
).transform(
  (qualifiers): z.infer<typeof zOtherInformation> =>
    Object.assign({}, ...qualifiers),
);

export type OtherTSLPointer = z.infer<typeof zOtherTSLPointer>;
export const zOtherTSLPointer = z.object({
  AdditionalInformation: zTrustedListQualifiers,
  ServiceDigitalIdentities: zWrapped(
    "ServiceDigitalIdentity",
    zMany(zDigitalIdentity),
  ),
  TSLLocation: z.url(),
});

/** `null` for a closed Trusted List (ETSI TS 119 612 clause 5.3.15). */
const zNextUpdate = z
  .union([z.literal(""), z.object({ dateTime: zDateTime.optional() })])
  .transform((nextUpdate) =>
    typeof nextUpdate === "string" ? null : (nextUpdate.dateTime ?? null),
  );

export type SchemeInformation = z.infer<typeof zSchemeInformation>;
export const zSchemeInformation = z.object({
  DistributionPoints: zWrapped("URI", zMany(z.string().min(1))).optional(),
  HistoricalInformationPeriod: zInteger.optional(),
  ListIssueDateTime: zDateTime,
  NextUpdate: zNextUpdate,
  PointersToOtherTSL: zWrapped(
    "OtherTSLPointer",
    zMany(zOtherTSLPointer),
  ).optional(),
  PolicyOrLegalNotice: z.unknown().optional(),
  SchemeExtensions: zTrustedListExtensions.optional(),
  SchemeInformationURI: zMultilingualPointers,
  SchemeName: zMultilingualNames,
  SchemeOperatorAddress: zTrustedListAddress,
  SchemeOperatorName: zMultilingualNames,
  SchemeTerritory: z.string().length(2),
  SchemeTypeCommunityRules: zMultilingualPointers,
  StatusDeterminationApproach: z.url(),
  TSLSequenceNumber: zInteger,
  TSLType: z.url(),
  TSLVersionIdentifier: zInteger,
});

// ============================================================================
// Trusted List Root Schemas
// ============================================================================

export type TrustedList = z.infer<typeof zTrustedList>;
export const zTrustedList = z.object({
  Id: z.string().optional(),
  SchemeInformation: zSchemeInformation,
  /** Validated by the signature verification. */
  Signature: z.looseObject({}),
  TSLTag: z.literal(TSL_TAG),
  // Not present when no Trust Service Provider is listed (ETSI TS 119 612 clause 5.3.18)
  TrustServiceProviderList: zWrapped(
    "TrustServiceProvider",
    zMany(zTrustServiceProvider),
  ).optional(),
});

export type TrustedListDocument = z.infer<typeof zTrustedListDocument>;
export const zTrustedListDocument = z.object({
  TrustServiceStatusList: zTrustedList,
});
