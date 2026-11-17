import { readFileSync } from "node:fs";

import ojeuLotlCertificatesJson from "../trusted-list/__tests__/fixtures/ojeu-lotl-certificates.json";
import {
  TL_TYPES,
  TRUSTED_LIST_MEDIA_TYPE,
  TSL_TAG,
  TrustedListProfile,
} from "../trusted-list/constants";

const readFixture = (name: string) =>
  readFileSync(
    new URL(`../trusted-list/__tests__/fixtures/${name}`, import.meta.url),
    "utf-8",
  );

/**
 * Snapshot of https://ec.europa.eu/tools/lotl/eu-lotl.xml
 * (sequence number 398, issued 2026-11-09T13:00:00Z, next update 2027-05-02T12:00:00Z).
 * It must stay byte-identical, or its signature breaks.
 */
export const euLotlXml = readFixture("eu-lotl.xml");

/**
 * Snapshot of https://trustedlist.pts.se/tlv6/SE-TL.xml, a Member State
 * Trusted List with a QEAA provider. It must stay byte-identical, or its
 * signature breaks.
 */
export const swedishTrustedListXml = readFixture("tsl-se.xml");

/**
 * LOTL-signing certificates published in the Annex of OJEU C/2026/1944
 * (OJEU-LOTL-Certs-Set of ETSI TS 119 615), each matching its published
 * SHA-256 digest. The LOTL snapshot lists no pivot after that publication.
 *
 * @see https://eur-lex.europa.eu/legal-content/EN/TXT/PDF/?uri=OJ:C_202601944
 */
export const ojeuLotlCertificates: string[] = ojeuLotlCertificatesJson;

/** A validation time at which both snapshots are valid. */
export const trustedListSnapshotTime = new Date("2026-11-16T00:00:00Z");

export interface DigitalIdentityOptions {
  certificates?: string[];
  skis?: string[];
  subjectNames?: string[];
}

export interface TrustedListServiceOptions extends DigitalIdentityOptions {
  /** Statuses of the service history instances, each with an empty digital identity. */
  history?: string[];
  status: string;
  type: string;
}

export interface TrustedListXmlOptions {
  listIssueDateTime?: string;
  /** `null` for a closed Trusted List. */
  nextUpdate?: null | string;
  pointers?: {
    certificates: string[];
    location: string;
    mimeType?: string;
    territory: string;
    tslType: string;
  }[];
  providers?: { name: string; services: TrustedListServiceOptions[] }[];
  schemeTerritory?: string;
  schemeTypeCommunityRules?: string[];
  statusDeterminationApproach?: string;
  tslType?: string;
  versionIdentifier?: number;
}

const PROFILE_DEFAULTS: Record<
  TrustedListProfile,
  Required<
    Pick<
      TrustedListXmlOptions,
      | "schemeTerritory"
      | "schemeTypeCommunityRules"
      | "statusDeterminationApproach"
      | "tslType"
    >
  >
> = {
  [TrustedListProfile.EUListOfTrustedLists]: {
    schemeTerritory: "EU",
    schemeTypeCommunityRules: [
      "http://uri.etsi.org/TrstSvc/TrustedList/schemerules/EUlistofthelists",
    ],
    statusDeterminationApproach:
      "http://uri.etsi.org/TrstSvc/TrustedList/StatusDetn/EUlistofthelists",
    tslType: TL_TYPES[TrustedListProfile.EUListOfTrustedLists],
  },
  [TrustedListProfile.EUMemberStateTrustedList]: {
    schemeTerritory: "IT",
    schemeTypeCommunityRules: [
      "http://uri.etsi.org/TrstSvc/TrustedList/schemerules/EUcommon",
      "http://uri.etsi.org/TrstSvc/TrustedList/schemerules/IT",
    ],
    statusDeterminationApproach:
      "http://uri.etsi.org/TrstSvc/TrustedList/StatusDetn/EUappropriate",
    tslType: TL_TYPES[TrustedListProfile.EUMemberStateTrustedList],
  },
};

const names = (...values: string[]) =>
  values.map((value) => `<Name xml:lang="en">${value}</Name>`).join("");

const uris = (...values: string[]) =>
  values.map((value) => `<URI xml:lang="en">${value}</URI>`).join("");

const address = `<PostalAddresses><PostalAddress xml:lang="en"><StreetAddress>Street 1</StreetAddress><Locality>Rome</Locality><CountryName>IT</CountryName></PostalAddress></PostalAddresses><ElectronicAddress>${uris("mailto:operator@example.com")}</ElectronicAddress>`;

const digitalIdentity = ({
  certificates = [],
  skis = [],
  subjectNames = [],
}: DigitalIdentityOptions) =>
  `<ServiceDigitalIdentity>${[
    ...certificates.map((c) => `<X509Certificate>${c}</X509Certificate>`),
    ...subjectNames.map((n) => `<X509SubjectName>${n}</X509SubjectName>`),
    ...skis.map((s) => `<X509SKI>${s}</X509SKI>`),
  ]
    .map((id) => `<DigitalId>${id}</DigitalId>`)
    .join("")}</ServiceDigitalIdentity>`;

const service = ({
  history = [],
  status,
  type,
  ...ids
}: TrustedListServiceOptions) => {
  const serviceHistory = history
    .map(
      (previousStatus) =>
        `<ServiceHistoryInstance><ServiceTypeIdentifier>${type}</ServiceTypeIdentifier><ServiceName>${names("Service")}</ServiceName><ServiceDigitalIdentity/><ServiceStatus>${previousStatus}</ServiceStatus><StatusStartingTime>2025-01-01T00:00:00Z</StatusStartingTime></ServiceHistoryInstance>`,
    )
    .join("");

  return `<TSPService><ServiceInformation><ServiceTypeIdentifier>${type}</ServiceTypeIdentifier><ServiceName>${names("Service")}</ServiceName>${digitalIdentity(ids)}<ServiceStatus>${status}</ServiceStatus><StatusStartingTime>2026-01-01T00:00:00Z</StatusStartingTime></ServiceInformation>${serviceHistory && `<ServiceHistory>${serviceHistory}</ServiceHistory>`}</TSPService>`;
};

/**
 * Creates an unsigned Trusted List document of `profile`, valid unless
 * overridden by `options`. Its `ds:Signature` element is a placeholder, and
 * the `MimeType` pointer qualifiers use a namespace prefix as real lists do.
 */
export function createTrustedListXml(
  profile: TrustedListProfile,
  options: TrustedListXmlOptions = {},
): string {
  const {
    listIssueDateTime = "2026-10-01T00:00:00Z",
    nextUpdate = "2027-01-01T00:00:00Z",
    pointers = [
      {
        certificates: ["bG90bA=="],
        location: "https://ec.europa.eu/tools/lotl/eu-lotl.xml",
        territory: "EU",
        tslType: TL_TYPES[TrustedListProfile.EUListOfTrustedLists],
      },
    ],
    providers = [],
    schemeTerritory,
    schemeTypeCommunityRules,
    statusDeterminationApproach,
    tslType,
    versionIdentifier = 6,
  } = { ...PROFILE_DEFAULTS[profile], ...options };

  const pointersXml = pointers
    .map(
      ({
        certificates,
        location,
        mimeType = TRUSTED_LIST_MEDIA_TYPE,
        territory,
        tslType: pointedTslType,
      }) =>
        `<OtherTSLPointer><ServiceDigitalIdentities>${certificates
          .map((certificate) =>
            digitalIdentity({ certificates: [certificate] }),
          )
          .join(
            "",
          )}</ServiceDigitalIdentities><TSLLocation>${location}</TSLLocation><AdditionalInformation><OtherInformation><TSLType>${pointedTslType}</TSLType></OtherInformation><OtherInformation><SchemeTerritory>${territory}</SchemeTerritory></OtherInformation><OtherInformation><ns3:MimeType>${mimeType}</ns3:MimeType></OtherInformation></AdditionalInformation></OtherTSLPointer>`,
    )
    .join("");

  const providersXml = providers
    .map(
      ({ name, services }) =>
        `<TrustServiceProvider><TSPInformation><TSPName>${names(name)}</TSPName><TSPAddress>${address}</TSPAddress><TSPInformationURI>${uris("https://example.com/tsp")}</TSPInformationURI></TSPInformation><TSPServices>${services.map(service).join("")}</TSPServices></TrustServiceProvider>`,
    )
    .join("");

  return `<?xml version="1.0" encoding="UTF-8"?><TrustServiceStatusList xmlns="http://uri.etsi.org/02231/v2#" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:ns3="http://uri.etsi.org/02231/v2/additionaltypes#" Id="TL" TSLTag="${TSL_TAG}"><SchemeInformation><TSLVersionIdentifier>${versionIdentifier}</TSLVersionIdentifier><TSLSequenceNumber>1</TSLSequenceNumber><TSLType>${tslType}</TSLType><SchemeOperatorName>${names("Scheme Operator")}</SchemeOperatorName><SchemeOperatorAddress>${address}</SchemeOperatorAddress><SchemeName>${names("Scheme")}</SchemeName><SchemeInformationURI>${uris("https://example.com/scheme")}</SchemeInformationURI><StatusDeterminationApproach>${statusDeterminationApproach}</StatusDeterminationApproach><SchemeTypeCommunityRules>${uris(...schemeTypeCommunityRules)}</SchemeTypeCommunityRules><SchemeTerritory>${schemeTerritory}</SchemeTerritory>${pointersXml && `<PointersToOtherTSL>${pointersXml}</PointersToOtherTSL>`}<ListIssueDateTime>${listIssueDateTime}</ListIssueDateTime>${nextUpdate === null ? "<NextUpdate/>" : `<NextUpdate><dateTime>${nextUpdate}</dateTime></NextUpdate>`}</SchemeInformation>${providersXml && `<TrustServiceProviderList>${providersXml}</TrustServiceProviderList>`}<ds:Signature Id="signature"></ds:Signature></TrustServiceStatusList>`;
}
