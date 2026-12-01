import type { VerifyJwtCallback } from "@pagopa/io-wallet-utils";

import { X509Certificate, createHash, createPrivateKey } from "node:crypto";

import type { GetX509CertificateMetadataCallback } from "../../x509";

import { AptitudeLoTEProfile, type AptitudeOJARecord } from "..";
import { signJws, toJwk, verifyJwtWithJwk } from "../../__tests__/jws-fixtures";
import signers from "./fixtures/aptitude-test-signers.json";

export { signers };

export const validationTime = new Date("2026-12-10T00:00:00Z");
export const issueDate = "2026-12-01T00:00:00Z";
export const nextUpdate = "2027-06-01T00:00:00Z";
export const operator = "APTITUDE Fixture Operator";
export const entityIdentifier = "NTRBE-123456789";

// Profile-specific values from the v1.1.1 Trust Artifacts tables.
export const profiles = [
  [
    AptitudeLoTEProfile.EUPIDProvidersList,
    "PIDProvidersList",
    "PIDProvidersList",
    "PIDProvider",
    "PID",
  ],
  [
    AptitudeLoTEProfile.EUWalletProvidersList,
    "WalletProvidersList",
    "WalletProvidersList",
    "WalletProvider",
    "WalletSolution",
  ],
  [
    AptitudeLoTEProfile.EUWRPACProvidersList,
    "WRPACProvidersList",
    "EUWRPACProviders",
    "WRPACProvider",
    "WRPAC",
  ],
  [
    AptitudeLoTEProfile.EUWRPRCProvidersList,
    "WRPRCProvidersList",
    "WRPRCProvidersList",
    "WRPRCProvider",
    "WRPRC",
  ],
  [
    AptitudeLoTEProfile.EUPubEAAProvidersList,
    "PubEAAProvidersList",
    "EUPubEAAProvidersList",
    "PubEAAProvider",
    "PubEAA",
  ],
  [
    AptitudeLoTEProfile.EUQEAAProvidersList,
    "QEAAProvidersList",
    "QEAAProvidersList",
    "QEAAProvider",
    "QEAA",
  ],
  [
    AptitudeLoTEProfile.EUEAAProvidersList,
    "EAAProvidersList",
    "EAAProvidersList",
    "EAAProvider",
    "EAA",
  ],
  [
    AptitudeLoTEProfile.RegistrarsAndRegistersList,
    "RegistrarsAndRegistersList",
    "RegistrarsAndRegistersList",
    "Registrar",
    "Register",
  ],
] as const;

export const localizedURI = (uriValue: string) => ({ lang: "en", uriValue });
const localized = (value: string) => ({ lang: "en", value });
const ets = "http://uri.etsi.org/19602";
const postalAddress = {
  Country: "BE",
  Locality: "Brussels",
  StreetAddress: "1 Fixture Avenue",
  lang: "en",
};
const electronicAddress = [
  localizedURI("mailto:contact@example.test"),
  localizedURI("tel:+3220000000"),
  localizedURI("https://example.test/contact"),
];

export function digitalIdentity(certificates: string[]) {
  return {
    X509Certificates: certificates.map((val) => ({
      encoding: "urn:ietf:rfc:5280",
      specRef: "RFC 5280",
      val,
    })),
  };
}

export function createOJARecord(
  profile: AptitudeLoTEProfile,
  format: "json" | "xml" = "json",
): AptitudeOJARecord {
  return {
    distributionUrl: `https://lote.example.test/${profile}.${format === "xml" ? "xml" : "jwt"}`,
    profile,
    publicationUrl: `https://oja.example.test/${profile}`,
    signingCertificates: [signers.current.certificate],
  };
}

export function createDocument(
  record: AptitudeOJARecord,
  format: "json" | "xml" = "json",
) {
  const tuple = profiles.find(([profile]) => profile === record.profile);
  if (!tuple) throw new Error("Missing fixture profile");
  const [profile, status, community, provider, service] = tuple;
  const isPubEAA = profile === AptitudeLoTEProfile.EUPubEAAProvidersList;
  const isRegistrar =
    profile === AptitudeLoTEProfile.RegistrarsAndRegistersList;
  const loteType = `${ets}/LoTEType/${profile}`;
  const rules = [localizedURI(`${ets}/${community}/schemerules/EU`)];
  const serviceTypes = isRegistrar
    ? [service]
    : [`${service}/Issuance`, `${service}/Revocation`];

  return {
    ListAndSchemeInformation: {
      DistributionPoints: [record.distributionUrl],
      HistoricalInformationPeriod: isPubEAA ? 65535 : undefined,
      ListIssueDateTime: issueDate,
      LoTESequenceNumber: 2,
      LoTEType: loteType,
      LoTEVersionIdentifier: 1,
      NextUpdate: nextUpdate,
      PointersToOtherLoTE: isPubEAA
        ? undefined
        : [
            {
              LoTELocation: record.distributionUrl,
              LoTEQualifiers: [
                {
                  LoTEType: loteType,
                  MimeType:
                    format === "xml" ? "application/xml" : "application/jwt",
                  SchemeOperatorName: [localized(operator)],
                  SchemeTerritory: "EU",
                  SchemeTypeCommunityRules: rules,
                },
              ],
              ServiceDigitalIdentities: [
                digitalIdentity([...record.signingCertificates]),
              ],
            },
          ],
      PolicyOrLegalNotice: [{ LoTELegalNotice: "APTITUDE test policy" }],
      SchemeInformationURI: [
        localizedURI(record.publicationUrl),
        localizedURI(`https://lote.example.test/history/${profile}`),
      ],
      SchemeName: [localized("EU:APTITUDE Fixture Scheme")],
      SchemeOperatorAddress: {
        SchemeOperatorElectronicAddress: electronicAddress,
        SchemeOperatorPostalAddress: [postalAddress],
      },
      SchemeOperatorName: [localized(operator)],
      SchemeTerritory: "EU",
      SchemeTypeCommunityRules: rules,
      StatusDeterminationApproach: `${ets}/${status}/StatusDetn/EU`,
    },
    TrustedEntitiesList: [
      {
        TrustedEntityInformation: {
          TEAddress: {
            TEElectronicAddress: electronicAddress,
            TEPostalAddress: [postalAddress],
          },
          TEInformationURI: [
            localizedURI("https://provider.example.test/policy"),
            localizedURI(`${ets}/ListOfTrustedEntities/${provider}/BE`),
          ],
          TEName: [localized("Fixture Provider")],
          TETradeName: [
            localized(entityIdentifier),
            ...(isPubEAA ? [localized("OJ:BE:2026-TEST")] : []),
          ],
        },
        TrustedEntityServices: serviceTypes.map((serviceType) => ({
          ServiceInformation: {
            ServiceDigitalIdentity: digitalIdentity([signers.anchor]),
            ServiceInformationExtensions:
              profile === AptitudeLoTEProfile.EUWalletProvidersList
                ? [
                    {
                      Critical: false,
                      ServiceUniqueIdentifier: "fixture-wallet-01",
                    },
                  ]
                : undefined,
            ServiceName: [localized("Fixture Service")],
            ServiceStatus: isPubEAA
              ? "http://uri.etsi.org/19602/PubEAAProvidersList/SvcStatus/notified"
              : undefined,
            ServiceSupplyPoints: isRegistrar
              ? [{ uriValue: "https://register.example.test/api" }]
              : undefined,
            ServiceTypeIdentifier: `http://uri.etsi.org/SvcType/${serviceType}`,
            StatusStartingTime: isPubEAA ? issueDate : undefined,
          },
        })),
      },
    ],
  };
}

export function signDocument(
  document: object,
  signer = signers.current,
  extraHeader: Record<string, unknown> = {},
): string {
  return signJws(
    {
      iat: Date.parse(issueDate) / 1000,
      "x5t#S256": createHash("sha256")
        .update(Buffer.from(signer.certificate, "base64"))
        .digest("base64url"),
      ...extraHeader,
    },
    { LoTE: document },
    createPrivateKey({ format: "jwk", key: signer.privateJwk }),
  );
}

export const getX509CertificateMetadata: GetX509CertificateMetadataCallback = (
  certificate,
) => {
  const parsed = new X509Certificate(Buffer.from(certificate, "base64"));
  const subject = parsed.subject.split("\n");
  return {
    country: subject.find((line) => line.startsWith("C="))?.slice(2),
    notAfter: new Date(parsed.validTo),
    notBefore: new Date(parsed.validFrom),
    organizations: subject
      .filter((line) => line.startsWith("O="))
      .map((line) => line.slice(2)),
    publicJwk: toJwk(parsed.publicKey),
    subject: {
      organizationIdentifier: subject
        .find((line) => line.startsWith("organizationIdentifier="))
        ?.slice("organizationIdentifier=".length),
    },
  };
};

export const verifyJwt: VerifyJwtCallback = (signer, jwt) => {
  if (signer.method !== "x5c" || signer.alg !== "ES256" || !signer.x5c[0]) {
    throw new Error("Expected an ES256 X.509 signer");
  }
  const certificate = new X509Certificate(Buffer.from(signer.x5c[0], "base64"));
  return verifyJwtWithJwk(
    { alg: signer.alg, method: "jwk", publicJwk: toJwk(certificate.publicKey) },
    jwt,
  );
};
