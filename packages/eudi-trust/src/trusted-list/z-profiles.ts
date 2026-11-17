/**
 * Trusted List Profiles
 *
 * @see https://www.etsi.org/deliver/etsi_ts/119600_119699/119612/02.04.01_60/ts_119612v020401p.pdf
 */

import type z from "zod";

import {
  LOTL_SCHEME_TERRITORY,
  TL_TYPES,
  TSL_VERSION_IDENTIFIER,
  TrustedListProfile,
} from "./constants";
import { TrustedListDocument, zTrustedListDocument } from "./z-trusted-list";

/** ETSI TS 119 612 clause 5.3.15. */
const MAX_VALIDITY_MONTHS = 6;

/**
 * ETSI SPEC-DEVIATION
 *
 * ETSI TS 119 612 clause 5.3.15 states that NextUpdate shall not exceed
 * ListIssueDateTime by more than six months. Several EU Member State Trusted
 * Lists exceed it by exactly one hour, as they add six months in local time
 * across a daylight saving time change.
 */
const VALIDITY_TOLERANCE_MS = 60 * 60 * 1000;

const addUtcMonths = (date: Date, months: number) => {
  const result = new Date(date);
  result.setUTCMonth(result.getUTCMonth() + months);
  return result;
};

interface SchemeInformationRefinerOptions {
  requireNoTrustServiceProviders?: boolean;
  schemeTerritory?: string;
  /** Required values of `SchemeTypeCommunityRules`, in any order. */
  schemeTypeCommunityRulesUris: (schemeTerritory: string) => string[];
  statusDeterminationApproach: string;
  tslType: string;
}

const schemeInformationRefiner =
  ({
    requireNoTrustServiceProviders,
    schemeTerritory,
    schemeTypeCommunityRulesUris,
    statusDeterminationApproach,
    tslType,
  }: SchemeInformationRefinerOptions) =>
  (
    { TrustServiceStatusList }: TrustedListDocument,
    ctx: z.RefinementCtx<TrustedListDocument>,
  ) => {
    const info = TrustServiceStatusList.SchemeInformation;
    const path = ["TrustServiceStatusList", "SchemeInformation"];

    if (info.TSLType !== tslType) {
      ctx.addIssue({
        code: "invalid_value",
        message: `TSLType must be ${tslType}`,
        path: [...path, "TSLType"],
        values: [tslType],
      });
    }

    if (info.TSLVersionIdentifier !== TSL_VERSION_IDENTIFIER) {
      ctx.addIssue({
        code: "invalid_value",
        message: `TSLVersionIdentifier must be ${TSL_VERSION_IDENTIFIER}`,
        path: [...path, "TSLVersionIdentifier"],
        values: [TSL_VERSION_IDENTIFIER],
      });
    }

    if (info.StatusDeterminationApproach !== statusDeterminationApproach) {
      ctx.addIssue({
        code: "invalid_value",
        message: `StatusDeterminationApproach must be ${statusDeterminationApproach}`,
        path: [...path, "StatusDeterminationApproach"],
        values: [statusDeterminationApproach],
      });
    }

    if (schemeTerritory && info.SchemeTerritory !== schemeTerritory) {
      ctx.addIssue({
        code: "invalid_value",
        message: `SchemeTerritory must be ${schemeTerritory}`,
        path: [...path, "SchemeTerritory"],
        values: [schemeTerritory],
      });
    }

    const rules = info.SchemeTypeCommunityRules.map(({ value }) => value);
    const missingRules = schemeTypeCommunityRulesUris(
      info.SchemeTerritory,
    ).filter((uri) => !rules.includes(uri));
    if (missingRules.length > 0) {
      ctx.addIssue({
        code: "custom",
        message: `SchemeTypeCommunityRules must contain ${missingRules.join(", ")}`,
        path: [...path, "SchemeTypeCommunityRules"],
      });
    }

    if (!info.PointersToOtherTSL) {
      ctx.addIssue({
        code: "invalid_type",
        expected: "array",
        message: "PointersToOtherTSL must be present",
        path: [...path, "PointersToOtherTSL"],
      });
    }

    if (
      requireNoTrustServiceProviders &&
      typeof TrustServiceStatusList.TrustServiceProviderList !== "undefined"
    ) {
      ctx.addIssue({
        code: "invalid_type",
        expected: "undefined",
        message: "TrustServiceProviderList must not be present",
        path: ["TrustServiceStatusList", "TrustServiceProviderList"],
      });
    }

    if (
      info.NextUpdate !== null &&
      new Date(info.NextUpdate).getTime() >
        addUtcMonths(
          new Date(info.ListIssueDateTime),
          MAX_VALIDITY_MONTHS,
        ).getTime() +
          VALIDITY_TOLERANCE_MS
    ) {
      ctx.addIssue({
        code: "custom",
        message: `NextUpdate must be within ${MAX_VALIDITY_MONTHS} months of ListIssueDateTime`,
        path: [...path, "NextUpdate"],
      });
    }
  };

// ETSI TS 119 612 clauses 5.3.3, 5.3.8 and 5.3.9, Annex D.5
export const zEUListOfTrustedLists = zTrustedListDocument.superRefine(
  schemeInformationRefiner({
    requireNoTrustServiceProviders: true,
    schemeTerritory: LOTL_SCHEME_TERRITORY,
    schemeTypeCommunityRulesUris: () => [
      "http://uri.etsi.org/TrstSvc/TrustedList/schemerules/EUlistofthelists",
    ],
    statusDeterminationApproach:
      "http://uri.etsi.org/TrstSvc/TrustedList/StatusDetn/EUlistofthelists",
    tslType: TL_TYPES[TrustedListProfile.EUListOfTrustedLists],
  }),
);

// ETSI TS 119 612 clauses 5.3.3, 5.3.8 and 5.3.9, Annexes D.4 and D.5
export const zEUMemberStateTrustedList = zTrustedListDocument.superRefine(
  schemeInformationRefiner({
    schemeTypeCommunityRulesUris: (schemeTerritory) => [
      "http://uri.etsi.org/TrstSvc/TrustedList/schemerules/EUcommon",
      `http://uri.etsi.org/TrstSvc/TrustedList/schemerules/${schemeTerritory}`,
    ],
    statusDeterminationApproach:
      "http://uri.etsi.org/TrstSvc/TrustedList/StatusDetn/EUappropriate",
    tslType: TL_TYPES[TrustedListProfile.EUMemberStateTrustedList],
  }),
);
