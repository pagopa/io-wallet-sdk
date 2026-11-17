/**
 * Supported Trusted List profiles for validation (ETSI TS 119 612 clause 5.3.3).
 */
export enum TrustedListProfile {
  /** The List of Trusted Lists compiled by the European Commission. */
  EUListOfTrustedLists = "EUListOfTrustedLists",
  /** A Member State Trusted List. */
  EUMemberStateTrustedList = "EUMemberStateTrustedList",
}

export const TL_TYPES = {
  [TrustedListProfile.EUListOfTrustedLists]:
    "http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUlistofthelists",
  [TrustedListProfile.EUMemberStateTrustedList]:
    "http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUgeneric",
} as const;

/** Namespace of the `TrustServiceStatusList` root element (ETSI TS 119 612 Annex C). */
export const TSL_NAMESPACE = "http://uri.etsi.org/02231/v2#";

/** `TSLTag` attribute of the `TrustServiceStatusList` root element (ETSI TS 119 612 clause 5.2.1). */
export const TSL_TAG = "http://uri.etsi.org/19612/TSLTag";

/** ETSI TS 119 612 clause 5.3.1. */
export const TSL_VERSION_IDENTIFIER = 6;

/** ETSI TS 119 612 clause 6.2.1.1. */
export const TRUSTED_LIST_MEDIA_TYPE = "application/vnd.etsi.tsl+xml";

/** `SchemeTerritory` of the LOTL and of its pointer to itself (ETSI TS 119 615 clause 4.1.4). */
export const LOTL_SCHEME_TERRITORY = "EU";

/**
 * Service type identifiers relevant to the EUDI Wallet
 * (ETSI TS 119 612 clause 5.5.1.1 and 5.5.1.2).
 */
export const TRUSTED_LIST_SERVICE_TYPES = {
  /** Issuance of PuB-EAAs. */
  PubEAAIssuance: "http://uri.etsi.org/TrstSvc/Svctype/EAA/Pub-EAA",
  /** Issuance of QEAAs (ETSI TS 119 615 PRO-4.12.4-01). */
  QEAAIssuance: "http://uri.etsi.org/TrstSvc/Svctype/EAA/Q",
  /** Issuance of qualified certificates. */
  QualifiedCertificateIssuance: "http://uri.etsi.org/TrstSvc/Svctype/CA/QC",
} as const;

/**
 * Current status values of the services of EU Member State Trusted Lists
 * (ETSI TS 119 612 clause 5.5.4).
 */
export const TRUSTED_LIST_SERVICE_STATUS = {
  deprecatedAtNationalLevel:
    "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/deprecatedatnationallevel",
  granted: "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted",
  recognisedAtNationalLevel:
    "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/recognisedatnationallevel",
  withdrawn: "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/withdrawn",
} as const;
