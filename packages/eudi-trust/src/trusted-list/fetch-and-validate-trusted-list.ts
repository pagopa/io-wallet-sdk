import {
  CallbackContext,
  createFetcher,
  hasStatusOrThrow,
} from "@pagopa/io-wallet-utils";

import { TrustedListError, TrustedListErrorCode } from "../errors";
import { includesCertificate } from "../x509/certificate";
import { GetX509CertificateMetadataCallback } from "../x509/types";
import { VerifySignatureCallback } from "../xades/types";
import { verifyXAdESSignature } from "../xades/verify-xades-signature";
import {
  LOTL_SCHEME_TERRITORY,
  TL_TYPES,
  TRUSTED_LIST_MEDIA_TYPE,
  TrustedListProfile,
} from "./constants";
import { getTrustedListPointer } from "./get-trusted-list-pointer";
import { parseTrustedList } from "./parse-trusted-list";
import { TrustedList } from "./z-trusted-list";

export interface FetchTrustedListOptions {
  callbacks: Pick<CallbackContext, "fetch">;
  /** The URL to download the Trusted List from. */
  trustedListUrl: string;
}

export interface ValidateTrustedListOptions {
  callbacks: {
    getX509CertificateMetadata: GetX509CertificateMetadataCallback;
    verifySignature: VerifySignatureCallback;
  } & Pick<CallbackContext, "hash">;
  /** Validation time. Defaults to the current time. */
  now?: Date;
  /** The expected Trusted List profile, which selects the schema the Trusted List must follow. */
  profile: TrustedListProfile;
  /**
   * DER certificates encoded in base64 that may sign the Trusted List: the
   * OJEU certificates for the LOTL, the certificates of the LOTL pointer for a
   * Member State Trusted List.
   */
  trustedCertificates: string[];
  /** The signed Trusted List XML document. */
  xml: string;
}

export interface FetchAndValidateLOTLOptions {
  callbacks: {
    getX509CertificateMetadata: GetX509CertificateMetadataCallback;
    verifySignature: VerifySignatureCallback;
  } & Pick<CallbackContext, "fetch" | "hash">;
  /** The LOTL location published in the OJEU (OJEU-LOTL-Loc of ETSI TS 119 615). */
  lotlUrl: string;
  /** Validation time. Defaults to the current time. */
  now?: Date;
  /**
   * The URL to the latest Official Journal of the European Union publication
   * (OJEU-Loc of ETSI TS 119 615). Not used yet: LOTL pivots are not supported.
   */
  ojeuUrl?: string;
  /**
   * DER certificates encoded in base64 that may sign the LOTL, as published in
   * the OJEU (OJEU-LOTL-Certs-Set of ETSI TS 119 615).
   */
  trustedCertificates: string[];
}

export interface FetchAndValidateTrustedListOptions {
  callbacks: {
    getX509CertificateMetadata: GetX509CertificateMetadataCallback;
    verifySignature: VerifySignatureCallback;
  } & Pick<CallbackContext, "fetch" | "hash">;
  /** The LOTL authenticated with {@link fetchAndValidateLOTL}. */
  lotl: ParsedTrustedList;
  /** Validation time. Defaults to the current time. */
  now?: Date;
  /** ISO 3166-1 alpha-2 code of the Member State, e.g. "IT". */
  schemeTerritory: string;
}

export type TrustedListWarningCode = "WARNING_EUTL_NEXTUPDATE_PASSED";

export interface ParsedTrustedList {
  document: TrustedList;
  /** The DER signer certificate, encoded in base64. */
  signerCertificate: string;
  /** Non-blocking findings of ETSI TS 119 615 clause 4.2. */
  warnings: TrustedListWarningCode[];
  xml: string;
}

/**
 * Prefers the ETSI media type (implicit weight q=1) and accepts any other with
 * a low weight: some Member State servers answer 406 when accepting only the ETSI media type.
 *
 * @see https://www.etsi.org/deliver/etsi_ts/119600_119699/119612/02.04.01_60/ts_119612v020401p.pdf clause 6.2.1.1
 */
const ACCEPT_HEADER = `${TRUSTED_LIST_MEDIA_TYPE}, */*;q=0.1`;

const ERROR_CODES: Record<
  TrustedListProfile,
  Record<"signature" | "untrustedSigner", TrustedListErrorCode>
> = {
  [TrustedListProfile.EUListOfTrustedLists]: {
    signature: "LOTL_SIGNATURE_VERIFICATION_FAILED",
    untrustedSigner: "PIVOT_n_LOTLSO_SIGNER_CERT_NOT_AUTHENTICATED_BY_OJEU",
  },
  [TrustedListProfile.EUMemberStateTrustedList]: {
    signature: "EUTL_SIGNATURE_VERIFICATION_FAILED",
    untrustedSigner: "EUTLSO_SIGNER_CERT_NOT_AUTHENTICATED_BY_LOTL",
  },
};

/**
 * Downloads a signed Trusted List without validating it: use
 * {@link validateTrustedList} before trusting its content.
 *
 * @returns The Trusted List XML document.
 * @throws {UnexpectedStatusCodeError} if the response status is not 200.
 */
export async function fetchTrustedList(
  options: FetchTrustedListOptions,
): Promise<string> {
  const fetch = createFetcher(options.callbacks.fetch);

  const response = await fetch(options.trustedListUrl, {
    headers: { Accept: ACCEPT_HEADER },
  });
  await hasStatusOrThrow(200)(response);

  return response.text();
}

/**
 * Authenticates a Trusted List (ETSI TS 119 612) as per ETSI TS 119 615
 * clauses 4.1 and 4.2: its XAdES signature must be valid and its signer one of
 * `trustedCertificates`. The signer of the LOTL must also be listed in the
 * pointer of the LOTL to itself. Pivots are not supported.
 *
 * An expired LOTL is rejected, while an expired Member State Trusted List is
 * returned with the `WARNING_EUTL_NEXTUPDATE_PASSED` warning (PRO-4.2.4-10).
 * A closed Trusted List, without `NextUpdate`, is always rejected.
 *
 * A validated LOTL can be reused until its `NextUpdate`.
 *
 * @returns The parsed Trusted List, its signer certificate and the warnings.
 * @throws {ValidationError} if the Trusted List is malformed.
 * @throws {XAdESError} if the signature is invalid.
 * @throws {TrustedListError} if the Trusted List cannot be trusted, or is
 * closed or not yet valid, or if the LOTL is expired.
 *
 * @see https://italia.github.io/eid-wallet-it-docs/releases/1.5.0/en/trust-evaluation.html#trusted-list-validation
 * @see https://www.etsi.org/deliver/etsi_ts/119600_119699/119615/01.03.01_60/ts_119615v010301p.pdf
 */
export async function validateTrustedList(
  options: ValidateTrustedListOptions,
): Promise<ParsedTrustedList> {
  const { callbacks, profile, trustedCertificates, xml } = options;

  const now = options.now ?? new Date();
  const errorCodes = ERROR_CODES[profile];
  const isLOTL = profile === TrustedListProfile.EUListOfTrustedLists;
  const warnings: TrustedListWarningCode[] = [];

  const { document, trustedList } = parseTrustedList({ profile, xml });
  const { ListIssueDateTime, NextUpdate } = trustedList.SchemeInformation;

  if (now < new Date(ListIssueDateTime)) {
    throw new TrustedListError("Trusted List is not yet valid", {
      code: "TRUSTED_LIST_NOT_YET_VALID",
    });
  }
  if (NextUpdate === null) {
    throw new TrustedListError("Trusted List is closed", {
      code: "TRUSTED_LIST_CLOSED",
    });
  }
  if (now >= new Date(NextUpdate)) {
    if (isLOTL) {
      throw new TrustedListError("LOTL has expired", {
        code: "LOTL_NEXTUPDATE_PASSED",
      });
    }
    warnings.push("WARNING_EUTL_NEXTUPDATE_PASSED");
  }

  const { signerCertificate } = await verifyXAdESSignature({
    callbacks,
    document,
    errorMessagePrefix: "Trusted List signature verification failed:",
    now,
  });

  const { notAfter, notBefore } =
    await callbacks.getX509CertificateMetadata(signerCertificate);

  if ((notBefore && now < notBefore) || (notAfter && now > notAfter)) {
    throw new TrustedListError(
      "Trusted List signer certificate is not valid at this time",
      { code: errorCodes.signature },
    );
  }

  if (
    isLOTL &&
    !includesCertificate(
      getTrustedListPointer(trustedList, LOTL_SCHEME_TERRITORY).certificates,
      signerCertificate,
    )
  ) {
    throw new TrustedListError(
      "LOTL signer certificate is not listed in the LOTL pointer to itself",
      { code: "LOTL_SIGNER_CERT_NOT_AUTHENTICATED_BY_LOTL" },
    );
  }

  if (!includesCertificate(trustedCertificates, signerCertificate)) {
    throw new TrustedListError(
      "Trusted List signer certificate is not trusted",
      { code: errorCodes.untrustedSigner },
    );
  }

  return { document: trustedList, signerCertificate, warnings, xml };
}

/**
 * Downloads the EU List of Trusted Lists and authenticates it against the OJEU
 * certificates with {@link validateTrustedList}, as per ETSI TS 119 615
 * clause 4.1. The LOTL is assumed to have no pivots.
 *
 * When the pointer of the LOTL to itself has another location than `lotlUrl`,
 * the LOTL published there must be identical (PRO-4.1.4-05).
 *
 * @returns The authenticated LOTL.
 * @throws {TrustedListError}
 */
export async function fetchAndValidateLOTL(
  options: FetchAndValidateLOTLOptions,
): Promise<ParsedTrustedList> {
  const xml = await fetchTrustedList({
    callbacks: options.callbacks,
    trustedListUrl: options.lotlUrl,
  });

  const lotl = await validateTrustedList({
    ...options,
    profile: TrustedListProfile.EUListOfTrustedLists,
    xml,
  });

  const { location } = getTrustedListPointer(
    lotl.document,
    LOTL_SCHEME_TERRITORY,
  );

  if (location !== options.lotlUrl) {
    const lotlAtLocation = await fetchTrustedList({
      callbacks: options.callbacks,
      trustedListUrl: location,
    });
    if (lotlAtLocation !== xml) {
      throw new TrustedListError(
        `LOTL at ${options.lotlUrl} differs from the LOTL at ${location}`,
        { code: "LOTL_FILE_CONFLICT" },
      );
    }
  }

  return lotl;
}

/**
 * Downloads the Trusted List of a Member State and authenticates it with the
 * certificates of its pointer in the LOTL, as per ETSI TS 119 615 clause 4.2.
 *
 * @returns The authenticated Member State Trusted List.
 * @throws {TrustedListError} if `lotl` is not a LOTL, or has no pointer to the
 * Trusted List of `schemeTerritory`, and as {@link validateTrustedList}.
 */
export async function fetchAndValidateTrustedList(
  options: FetchAndValidateTrustedListOptions,
): Promise<ParsedTrustedList> {
  const { lotl, schemeTerritory } = options;

  if (
    lotl.document.SchemeInformation.TSLType !==
    TL_TYPES[TrustedListProfile.EUListOfTrustedLists]
  ) {
    throw new TrustedListError("Expected the EU List of Trusted Lists", {
      code: "UNEXPECTED_TRUSTED_LIST_TYPE",
    });
  }

  const { certificates, location } = getTrustedListPointer(
    lotl.document,
    schemeTerritory,
  );

  const xml = await fetchTrustedList({
    callbacks: options.callbacks,
    trustedListUrl: location,
  });

  return validateTrustedList({
    ...options,
    profile: TrustedListProfile.EUMemberStateTrustedList,
    trustedCertificates: certificates,
    xml,
  });
}
