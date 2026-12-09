import { TrustedListError } from "../errors";
import { TrustedList } from "./z-trusted-list";

export interface TrustedListPointer {
  /** DER certificates encoded in base64 that may sign the pointed Trusted List. */
  certificates: string[];
  /** The URL of the pointed Trusted List. */
  location: string;
}

const XML_MIME_TYPE = /[/+]xml$/;

/**
 * Returns the pointer of `lotl` to the XML Trusted List of `schemeTerritory`,
 * as per ETSI TS 119 615 PRO-4.2.4-03 and PRO-4.2.4-05. With
 * `schemeTerritory` "EU" it is the pointer of the LOTL to itself.
 *
 * @throws {TrustedListError} if `lotl` has no such pointer.
 */
export function getTrustedListPointer(
  lotl: TrustedList,
  schemeTerritory: string,
): TrustedListPointer {
  const pointer = lotl.SchemeInformation.PointersToOtherTSL?.find(
    ({ AdditionalInformation }) =>
      AdditionalInformation.SchemeTerritory === schemeTerritory &&
      XML_MIME_TYPE.test(AdditionalInformation.MimeType ?? ""),
  );

  if (!pointer) {
    throw new TrustedListError(
      `No XML Trusted List pointer found for ${schemeTerritory}`,
      { code: "TRUSTED_LIST_POINTER_NOT_FOUND" },
    );
  }

  return {
    certificates: pointer.ServiceDigitalIdentities.flat().flatMap(
      ({ X509Certificate }) => (X509Certificate ? [X509Certificate] : []),
    ),
    location: pointer.TSLLocation,
  };
}
