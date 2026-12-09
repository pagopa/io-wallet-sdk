import { ValidationError } from "@pagopa/io-wallet-utils";
import { describe, expect, it } from "vitest";

import {
  TrustedListXmlOptions,
  createTrustedListXml,
  euLotlXml,
  swedishTrustedListXml,
} from "../../__tests__/trusted-list-fixtures";
import {
  TL_TYPES,
  TRUSTED_LIST_MEDIA_TYPE,
  TRUSTED_LIST_SERVICE_STATUS,
  TRUSTED_LIST_SERVICE_TYPES,
  TrustedListProfile,
} from "../constants";
import { parseTrustedList } from "../parse-trusted-list";

const { EUListOfTrustedLists, EUMemberStateTrustedList } = TrustedListProfile;

const parseMemberStateList = (options?: TrustedListXmlOptions) =>
  parseTrustedList({
    profile: EUMemberStateTrustedList,
    xml: createTrustedListXml(EUMemberStateTrustedList, options),
  }).trustedList;

const qeaaProvider = {
  name: "QEAA Provider",
  services: [
    {
      certificates: ["c2VhbA=="],
      status: TRUSTED_LIST_SERVICE_STATUS.granted,
      type: TRUSTED_LIST_SERVICE_TYPES.QEAAIssuance,
    },
  ],
};

describe("parseTrustedList", () => {
  it("parses the EU List of Trusted Lists", () => {
    const { trustedList: lotl } = parseTrustedList({
      profile: EUListOfTrustedLists,
      xml: euLotlXml,
    });

    expect(lotl.SchemeInformation).toMatchObject({
      NextUpdate: "2027-05-02T12:00:00Z",
      SchemeTerritory: "EU",
      TSLSequenceNumber: 398,
      TSLType: TL_TYPES[EUListOfTrustedLists],
      TSLVersionIdentifier: 6,
    });
    expect(lotl.TrustServiceProviderList).toBeUndefined();
    expect(lotl.SchemeInformation.PointersToOtherTSL).toContainEqual(
      expect.objectContaining({
        AdditionalInformation: expect.objectContaining({
          MimeType: TRUSTED_LIST_MEDIA_TYPE,
          SchemeTerritory: "SE",
          TSLType: TL_TYPES[EUMemberStateTrustedList],
        }),
        TSLLocation: "https://trustedlist.pts.se/tlv6/SE-TL.xml",
      }),
    );
  });

  it("parses a Member State Trusted List with a QEAA provider", () => {
    const { trustedList } = parseTrustedList({
      profile: EUMemberStateTrustedList,
      xml: swedishTrustedListXml,
    });

    const qeaaServices = (trustedList.TrustServiceProviderList ?? [])
      .flatMap(({ TSPServices }) => TSPServices)
      .map(({ ServiceInformation }) => ServiceInformation)
      .filter(
        ({ ServiceTypeIdentifier }) =>
          ServiceTypeIdentifier === TRUSTED_LIST_SERVICE_TYPES.QEAAIssuance,
      );

    expect(trustedList.SchemeInformation.SchemeTerritory).toBe("SE");
    expect(qeaaServices).toHaveLength(1);
    expect(qeaaServices[0]).toMatchObject({
      ServiceDigitalIdentity: expect.arrayContaining([
        { X509Certificate: expect.stringMatching(/^MII[A-Za-z0-9+/=]+$/) },
        { X509SKI: "2bpVyJxXDxoUYR39E+ZwDi1Egps=" },
      ]),
      ServiceStatus: TRUSTED_LIST_SERVICE_STATUS.granted,
    });
  });

  it("flattens single repeatable elements to arrays", () => {
    const trustedList = parseMemberStateList({ providers: [qeaaProvider] });

    expect(trustedList.TrustServiceProviderList).toEqual([
      expect.objectContaining({
        TSPInformation: expect.objectContaining({
          TSPName: [{ lang: "en", value: "QEAA Provider" }],
        }),
        TSPServices: [
          {
            ServiceInformation: expect.objectContaining({
              ServiceDigitalIdentity: [{ X509Certificate: "c2VhbA==" }],
            }),
          },
        ],
      }),
    ]);
    expect(trustedList.SchemeInformation.PointersToOtherTSL).toEqual([
      {
        AdditionalInformation: {
          MimeType: TRUSTED_LIST_MEDIA_TYPE,
          SchemeTerritory: "EU",
          TSLType: TL_TYPES[EUListOfTrustedLists],
        },
        ServiceDigitalIdentities: [[{ X509Certificate: "bG90bA==" }]],
        TSLLocation: "https://ec.europa.eu/tools/lotl/eu-lotl.xml",
      },
    ]);
  });

  it("parses a closed Trusted List", () => {
    expect(
      parseMemberStateList({ nextUpdate: null }).SchemeInformation.NextUpdate,
    ).toBeNull();
  });

  it("accepts a service history instance without digital identity", () => {
    const trustedList = parseMemberStateList({
      providers: [
        {
          ...qeaaProvider,
          services: qeaaProvider.services.map((qeaaService) => ({
            ...qeaaService,
            history: [TRUSTED_LIST_SERVICE_STATUS.withdrawn],
          })),
        },
      ],
    });

    expect(
      trustedList.TrustServiceProviderList?.[0]?.TSPServices[0]?.ServiceHistory,
    ).toEqual([
      expect.objectContaining({
        ServiceDigitalIdentity: [],
        ServiceStatus: TRUSTED_LIST_SERVICE_STATUS.withdrawn,
      }),
    ]);
  });
});

describe("parseTrustedList profile checks", () => {
  it("accepts the scheme rules in any order", () => {
    expect(() =>
      parseMemberStateList({
        schemeTypeCommunityRules: [
          "http://uri.etsi.org/TrstSvc/TrustedList/schemerules/IT",
          "http://uri.etsi.org/TrstSvc/TrustedList/schemerules/EUcommon",
        ],
      }),
    ).not.toThrow();
  });

  it("accepts a NextUpdate one hour later than six months", () => {
    expect(() =>
      parseMemberStateList({
        listIssueDateTime: "2026-09-14T13:30:00Z",
        nextUpdate: "2027-03-14T14:30:00Z",
      }),
    ).not.toThrow();
  });

  it.each<[string, TrustedListXmlOptions]>([
    [
      "a NextUpdate later than six months",
      {
        listIssueDateTime: "2026-09-14T13:30:00Z",
        nextUpdate: "2027-03-14T14:30:01Z",
      },
    ],
    [
      "a missing national scheme rule",
      {
        schemeTypeCommunityRules: [
          "http://uri.etsi.org/TrstSvc/TrustedList/schemerules/EUcommon",
        ],
      },
    ],
    [
      "an unexpected status determination approach",
      {
        statusDeterminationApproach:
          "http://uri.etsi.org/TrstSvc/TrustedList/StatusDetn/EUlistofthelists",
      },
    ],
    ["an unexpected TSL type", { tslType: TL_TYPES[EUListOfTrustedLists] }],
    ["an unsupported TSL version", { versionIdentifier: 5 }],
    ["missing pointers to other Trusted Lists", { pointers: [] }],
    [
      "a service without digital identity",
      {
        providers: [
          {
            ...qeaaProvider,
            services: qeaaProvider.services.map((qeaaService) => ({
              ...qeaaService,
              certificates: [],
            })),
          },
        ],
      },
    ],
  ])("rejects a Member State Trusted List with %s", (_, options) => {
    expect(() => parseMemberStateList(options)).toThrow(ValidationError);
  });

  it.each<[string, TrustedListXmlOptions]>([
    ["a Trust Service Provider", { providers: [qeaaProvider] }],
    ["a scheme territory other than EU", { schemeTerritory: "IT" }],
  ])("rejects a List of Trusted Lists with %s", (_, options) => {
    expect(() =>
      parseTrustedList({
        profile: EUListOfTrustedLists,
        xml: createTrustedListXml(EUListOfTrustedLists, options),
      }),
    ).toThrow(ValidationError);
  });

  it("rejects a Trusted List of another profile", () => {
    expect(() =>
      parseTrustedList({ profile: EUMemberStateTrustedList, xml: euLotlXml }),
    ).toThrow(ValidationError);
  });

  it("rejects a Trusted List without the TSL tag", () => {
    const xml = createTrustedListXml(EUMemberStateTrustedList).replace(
      /TSLTag="[^"]*"/,
      'TSLTag="http://example.com/tag"',
    );

    expect(() =>
      parseTrustedList({ profile: EUMemberStateTrustedList, xml }),
    ).toThrow(ValidationError);
  });

  it("rejects a root element in another namespace", () => {
    const xml = createTrustedListXml(EUMemberStateTrustedList).replace(
      'xmlns="http://uri.etsi.org/02231/v2#"',
      'xmlns="http://example.com/tsl#"',
    );

    expect(() =>
      parseTrustedList({ profile: EUMemberStateTrustedList, xml }),
    ).toThrow("root element must be TrustServiceStatusList");
  });

  it("rejects a document type declaration", () => {
    const xml = createTrustedListXml(EUMemberStateTrustedList).replace(
      "?>",
      '?><!DOCTYPE TrustServiceStatusList [<!ENTITY a "a">]>',
    );

    expect(() =>
      parseTrustedList({ profile: EUMemberStateTrustedList, xml }),
    ).toThrow("must not contain a document type declaration");
  });

  it("rejects a malformed XML document", () => {
    const xml = createTrustedListXml(EUMemberStateTrustedList).replace(
      "</SchemeInformation>",
      "",
    );

    expect(() =>
      parseTrustedList({ profile: EUMemberStateTrustedList, xml }),
    ).toThrow("not well-formed");
  });
});
